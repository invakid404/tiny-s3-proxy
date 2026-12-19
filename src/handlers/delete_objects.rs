use super::{AppState, invalidate_cache_key, passthrough};
use crate::{
    backend::Backend,
    cache::{CacheStore, key::CacheKey},
    s3::{checksum::ChecksumAlgorithm, errors::S3Error},
};
use axum::body::{Body, to_bytes};
use http::{HeaderMap, Response};
use md5::{Digest, Md5};
use std::sync::Arc;

// Allow 1000 1024-byte keys even with XML escaping.
pub(super) const MAX_BODY: usize = 8 * 1024 * 1024;

pub(super) async fn handle<B: Backend + 'static, C: CacheStore + 'static>(
    state: Arc<AppState<B, C>>,
    headers: &HeaderMap,
    body: Body,
    id: String,
) -> Response<Body> {
    let limit = MAX_BODY.min(state.config.max_request_body_bytes as usize);
    let bytes = match to_bytes(body, limit).await {
        Ok(b) => b,
        Err(e) => return S3Error::from_body_error(&e, &id).to_response(),
    };
    let Some(batch) = parse_delete(&bytes, false) else {
        return S3Error::malformed_xml("Expected Delete with 1 to 1000 Objects", &id).to_response();
    };
    // Validate supplied digests before replacing them. Only forward headers
    // meaningful to this operation, never SDK telemetry or client auth.
    let md5 = aws_smithy_types::base64::encode(Md5::digest(&bytes));
    let mut upstream = HeaderMap::new();
    for (name, value) in headers {
        let expected = match name.as_str() {
            "content-md5" => md5.clone(),
            "x-amz-checksum-sha512" => {
                aws_smithy_types::base64::encode(sha2::Sha512::digest(&bytes))
            }
            "x-amz-mfa"
            | "x-amz-request-payer"
            | "x-amz-expected-bucket-owner"
            | "x-amz-bypass-governance-retention" => {
                upstream.append(name.clone(), value.clone());
                continue;
            }
            n if n.starts_with("x-amz-checksum-") => {
                let Some(algorithm) = ChecksumAlgorithm::from_header_name(n) else {
                    return S3Error::invalid_argument("Unsupported checksum", &id).to_response();
                };
                let mut hash = algorithm.into_smithy_impl();
                hash.update(&bytes);
                aws_smithy_types::base64::encode(aws_smithy_checksums::Checksum::finalize(hash))
            }
            _ => continue,
        };
        if value.as_bytes() != expected.as_bytes() {
            return S3Error::bad_digest("Delete checksum mismatch", &id).to_response();
        }
    }
    upstream.insert("content-length", bytes.len().into());
    upstream.insert("content-md5", md5.parse().unwrap());
    upstream.insert("content-type", "application/xml".parse().unwrap());
    // Own the send and cleanup together so client disconnects cannot cancel
    // invalidation after a possibly committed write. Never replay this POST.
    let task_id = id.clone();
    tokio::spawn(send_and_invalidate(state, batch, upstream, bytes, task_id))
        .await
        .unwrap_or_else(|_| S3Error::internal_error("DeleteObjects failed", &id).to_response())
}

async fn send_and_invalidate<B: Backend, C: CacheStore>(
    state: Arc<AppState<B, C>>,
    batch: DeleteXml,
    upstream: HeaderMap,
    bytes: bytes::Bytes,
    task_id: String,
) -> Response<Body> {
    let keys: Vec<_> = batch
        .objects
        .iter()
        .map(|(key, _)| CacheKey::new(&*state.backend_bucket, key))
        .collect();
    let pending = if let Some(store) = state.cache.pending_deletes() {
        match store.begin(&keys).await {
            Ok(batch) => Some((store, batch)),
            Err(e) => {
                tracing::error!(error=%e,"cannot fence batch delete");
                return S3Error::internal_error("Cannot protect cached objects", &task_id)
                    .to_response();
            }
        }
    } else {
        None
    };
    let path = format!("/{}/", state.backend_bucket);
    let response = passthrough::handle_passthrough(
        &state,
        "POST",
        &path,
        Some("delete="),
        &upstream,
        Body::from(bytes),
        &task_id,
    )
    .await;
    // A 200 header alone does not establish that the operation finished.
    let (parts, body) = response.into_parts();
    let result = to_bytes(body, 2 * MAX_BODY).await;
    let mut purged = true;
    for key in &keys {
        purged &= invalidate_cache_key(
            &state.cache,
            &state.singleflight,
            key,
            "DeleteObjects",
            &key.object_key,
            &task_id,
        )
        .await;
    }
    let Ok(bytes) = result else {
        tracing::warn!(request_id=%task_id,"incomplete DeleteObjects response; retaining cache fence");
        return S3Error::from_proxy_error(
            &crate::error::ProxyError::Backend {
                operation: "DeleteObjects".into(),
                source: "Incomplete upstream response".into(),
            },
            &task_id,
            None,
        )
        .to_response();
    };
    if let Some((store, fence)) = pending {
        // An explicit rejection did not execute the delete. Treat timeout
        // and client-disconnect statuses conservatively, even on a clean EOF.
        let rejected =
            parts.status.is_client_error() && !matches!(parts.status.as_u16(), 408 | 499);
        let unsent = matches!(
            parts.extensions.get::<passthrough::Delivery>(),
            Some(passthrough::Delivery::NotSent)
        );
        if purged && (unsent || rejected || (parts.status == 200 && batch.complete_result(&bytes)))
        {
            if let Err(e) = store.finish(fence).await {
                tracing::error!(error=%e,"could not release batch delete fence");
            }
        } else {
            tracing::warn!(request_id=%task_id,"unresolved DeleteObjects; retaining cache fence");
        }
    }
    Response::from_parts(parts, Body::from(bytes))
}

#[derive(Default)]
struct DeleteXml {
    objects: Vec<(String, Option<String>)>,
    quiet: bool,
}

impl DeleteXml {
    fn complete_result(&self, bytes: &[u8]) -> bool {
        let Some(result) = parse_delete(bytes, true) else {
            return false;
        };
        if self.quiet {
            return true;
        }
        // Match explicit versions first. Unversioned deletes may receive
        // generated version IDs. Count duplicates independently.
        let mut reported = result.objects;
        for (key, version) in self
            .objects
            .iter()
            .filter(|(_, v)| v.is_some())
            .chain(self.objects.iter().filter(|(_, v)| v.is_none()))
        {
            let Some(index) = reported
                .iter()
                .position(|(k, v)| k == key && (version.is_none() || version == v))
            else {
                return false;
            };
            reported.swap_remove(index);
        }
        true
    }
}

// Preserve key whitespace. Entities are separate events in quick-xml, so a
// single key may span many text, reference and CDATA events.
fn parse_delete(bytes: &[u8], result: bool) -> Option<DeleteXml> {
    use quick_xml::{Reader, events::Event};
    let mut reader = Reader::from_str(std::str::from_utf8(bytes).ok()?);
    reader.config_mut().expand_empty_elements = true;
    let root_name = if result { "DeleteResult" } else { "Delete" };
    let mut parsed = DeleteXml::default();
    let mut version = None;
    let mut stack: Vec<String> = Vec::new();
    let mut declaration = false;
    let mut fields = std::collections::HashSet::new();
    let mut root = false;
    let mut quiet = false;
    let mut key = None;
    let mut text = String::new();
    loop {
        let leaf = if result {
            !stack.is_empty()
        } else {
            stack.len() == 3 || stack.last().is_some_and(|s| s == "Quiet")
        };
        match reader.read_event().ok()? {
            Event::Start(e) => {
                let name = e.name().as_ref().to_owned();
                for attr in e.attributes() {
                    let a = attr.ok()?;
                    if !result && (name != root_name || a.key.as_ref() != "xmlns") {
                        return None;
                    }
                    quick_xml::escape::unescape(a.value.as_ref()).ok()?;
                }
                // Backend extensions may have additional fields and attributes.
                // Only direct Deleted/Error records count toward coverage.
                if result && !stack.is_empty() {
                    // Discard formatting whitespace outside the field. Key
                    // and version values themselves must be character data.
                    if stack.len() >= 64
                        || (stack.len() == 3 && matches!(stack[2].as_str(), "Key" | "VersionId"))
                    {
                        return None;
                    }
                    text.clear();
                    if stack.len() == 1 {
                        fields.clear();
                    }
                    if stack.len() == 2
                        && matches!(name.as_str(), "Key" | "VersionId")
                        && !fields.insert(name.clone())
                    {
                        return None;
                    }
                    stack.push(name);
                    continue;
                }
                match (stack.last().map(String::as_str), name.as_str()) {
                    (None, n) if !root && n == root_name => root = true,
                    (Some("Delete"), "Object") if parsed.objects.len() < 1000 => {
                        fields.clear();
                    }
                    (Some("Delete"), "Quiet") if !quiet => quiet = true,
                    (
                        Some("Object"),
                        "Key" | "VersionId" | "ETag" | "Size" | "LastModifiedTime",
                    ) if fields.insert(name.clone()) => {}
                    _ => return None,
                }
                stack.push(name);
            }
            Event::Text(t) => {
                let value = t.xml10_content();
                if leaf {
                    text.push_str(&value)
                } else if !value.trim().is_empty() {
                    return None;
                }
            }
            Event::CData(t) if leaf => text.push_str(&t.xml10_content()),
            Event::GeneralRef(r) if leaf => {
                if let Some(ch) = r.resolve_char_ref().ok()? {
                    text.push(ch)
                } else {
                    text.push_str(quick_xml::escape::resolve_xml_entity(r.as_ref())?)
                }
            }
            Event::End(_) => {
                let name = stack.pop()?;
                if result {
                    match (stack.len(), name.as_str()) {
                        (2, "Key") => key = Some(std::mem::take(&mut text)),
                        (2, "VersionId") => version = Some(std::mem::take(&mut text)),
                        (1, "Deleted" | "Error") => {
                            if let Some(k) = key.take() {
                                parsed.objects.push((k, version.take()));
                            }
                        }
                        _ => (),
                    }
                    if stack.len() == 1 {
                        key = None;
                        version = None;
                    }
                    text.clear();
                    continue;
                }
                match name.as_str() {
                    "Key" if text.is_empty() || text.len() > 1024 => return None,
                    "Key" => key = Some(std::mem::take(&mut text)),
                    "VersionId" if text.is_empty() => return None,
                    "VersionId" => version = Some(std::mem::take(&mut text)),
                    "Object" => parsed.objects.push((key.take()?, version.take())),
                    "Quiet" => {
                        parsed.quiet = match text.trim() {
                            "true" | "1" => true,
                            "false" | "0" => false,
                            _ => return None,
                        }
                    }
                    _ => (),
                }
                text.clear();
            }
            Event::Decl(d) if !root && !declaration => {
                declaration = true;
                if d.version().ok()? != "1.0"
                    || d.encoding()
                        .transpose()
                        .ok()?
                        .is_some_and(|enc| !enc.eq_ignore_ascii_case("UTF-8"))
                {
                    return None;
                }
            }
            Event::Comment(_) => (),
            Event::Eof => {
                return (root && stack.is_empty() && (result || !parsed.objects.is_empty()))
                    .then_some(parsed);
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::{handle_s3_request, test_utils::*};
    use axum::extract::State;
    use http::Request;

    fn parse_keys(bytes: &[u8]) -> Option<Vec<String>> {
        Some(
            parse_delete(bytes, false)?
                .objects
                .into_iter()
                .map(|(key, _)| key)
                .collect(),
        )
    }

    #[test]
    fn quiet_and_verbose_completion() {
        let object = "<Object><Key>a&amp;b</Key><VersionId>v1</VersionId></Object>";
        let parse = |quiet: &str| {
            parse_delete(
                format!("<Delete>{object}<Quiet>{quiet}</Quiet></Delete>").as_bytes(),
                false,
            )
        };
        for quiet in ["tr&#117;e", "<![CDATA[true]]>"] {
            let request = parse(quiet).unwrap();
            assert!(request.complete_result(b"<DeleteResult/>"));
            assert!(request.complete_result(
                br#"<DeleteResult extra="ok"><Other>future</Other></DeleteResult>"#
            ));
            assert!(
                !request.complete_result(
                    b"<DeleteResult><Error><Key>&foo;</Key></Error></DeleteResult>"
                )
            );
        }
        assert!(parse("<![CDATA[maybe]]>").is_none());
        let request = parse("fa&#108;se").unwrap();
        assert!(!request.complete_result(b"<DeleteResult/>"));
        assert!(request.complete_result(b"<DeleteResult>\n<Deleted>\n<Key>a&amp;b</Key>\n<VersionId>v1</VersionId></Deleted></DeleteResult>"));
        for (version, expected) in [("v1", true), ("v2", false)] {
            let response = format!(
                "<DeleteResult><Error><Key>a&#38;b</Key><VersionId>{version}</VersionId><Message>&quot;&apos;&lt;&gt;&amp;</Message></Error></DeleteResult>"
            );
            assert_eq!(request.complete_result(response.as_bytes()), expected);
        }
    }

    const XML: &str = "<Delete><Object><Key> a&amp;&#x3C;&#13;雪<![CDATA[+]]> </Key></Object><Object><Key>b</Key></Object></Delete>";
    #[test]
    fn parse_exact_keys() {
        assert_eq!(parse_keys(XML.as_bytes()).unwrap(), [" a&<\r雪+ ", "b"]);
        assert_eq!(
            parse_keys(
                format!(
                    "<Delete>{}</Delete>",
                    "<Object><Key>a</Key></Object>".repeat(1000)
                )
                .as_bytes()
            )
            .unwrap()
            .len(),
            1000
        );
        for invalid in [
            "<Delete/>",
            "<Delete><Object><Key>x</Key><VersionId/></Object></Delete>",
            "<Delete><Object><Key>oops</Key></Object>",
            "<Delete><Object><Key>&bogus;</Key></Object></Delete>",
            "<Delete><Object><Key>a</Key><Key>b</Key></Object></Delete>",
        ] {
            assert!(parse_keys(invalid.as_bytes()).is_none())
        }
    }
    #[test]
    fn xml_versions_and_key_boundaries() {
        let objects = "<Object><Key>a%2Fb+</Key><VersionId>1</VersionId></Object><Object><Key>a%2Fb+</Key><VersionId>2</VersionId></Object><Object><Key>a/b+</Key></Object>";
        assert_eq!(
            parse_keys(format!("<Delete>{objects}</Delete>").as_bytes()).unwrap(),
            ["a%2Fb+", "a%2Fb+", "a/b+"]
        );
        for decl in [
            r#"<?xml version="1.1"?>"#,
            r#"<?xml version="1.0" encoding="ISO-8859-1"?>"#,
        ] {
            assert!(parse_keys(format!("{decl}{XML}").as_bytes()).is_none());
        }
        assert!(parse_keys(b"<Delete><Object><Key>x</Key><VersionId>1</VersionId><VersionId>2</VersionId></Object></Delete>").is_none());
        for n in [1024, 1025] {
            let xml = format!(
                "<Delete><Object><Key>{}</Key></Object></Delete>",
                "x".repeat(n)
            );
            assert_eq!(parse_keys(xml.as_bytes()).is_some(), n == 1024);
        }
    }
    #[tokio::test]
    async fn reject_before_backend() {
        let state = build_app_state(MockBackend::new(), MockCache::new(), MockAuth::allow_all());
        for body in [
            "<Delete>".into(),
            format!(
                "<Delete>{}</Delete>",
                "<Object><Key>a</Key></Object>".repeat(1001)
            ),
            "x".repeat(MAX_BODY + 1),
        ] {
            let req = Request::post("/test-frontend?delete")
                .body(Body::from(body))
                .unwrap();
            assert_eq!(
                handle_s3_request(State(state.clone()), req).await.status(),
                400
            );
        }
        let req = Request::post("/test-frontend/?delete")
            .header("x-amz-checksum-crc32", "AAAAAA==")
            .body(Body::from(XML))
            .unwrap();
        assert_eq!(handle_s3_request(State(state), req).await.status(), 400);
        let denied = build_app_state(MockBackend::new(), MockCache::new(), MockAuth::deny_all());
        let req = Request::post("/test-frontend/?delete")
            .body(Body::from(XML))
            .unwrap();
        assert_eq!(handle_s3_request(State(denied), req).await.status(), 403);
    }
    #[tokio::test]
    async fn evict_all_on_partial_result_or_transport_failure() {
        for expected in [200, 502, 504] {
            let mut cache = MockCache::new();
            let keys = [" a&<\r雪+ ", "b"].map(|key| CacheKey::new("test-backend", key));
            for k in &keys {
                cache = cache.with_entry(
                    k,
                    b"old",
                    test_cache_meta("test-backend", &k.object_key, b"old"),
                );
            }
            let mut state = build_app_state(MockBackend::new(), cache, MockAuth::allow_all());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            if expected == 504 {
                Arc::get_mut(&mut state).unwrap().http_client = reqwest::Client::builder()
                    .read_timeout(std::time::Duration::from_millis(100))
                    .build()
                    .unwrap();
            }
            Arc::make_mut(&mut Arc::get_mut(&mut state).unwrap().config).backend_endpoint =
                format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0; 4096];
                let _ = socket.read(&mut buf).await.unwrap();
                if expected == 504 {
                    std::future::pending::<()>().await;
                }
                if expected == 200 {
                    socket.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n<DeleteResult><Error><Key>b</Key><Code>AccessDenied</Code></Error></DeleteResult>").await.unwrap();
                }
            });
            let req = Request::post("/test-frontend/?delete")
                .body(Body::from(XML))
                .unwrap();
            assert_eq!(
                handle_s3_request(State(state.clone()), req).await.status(),
                expected
            );
            for k in keys {
                assert!(state.cache.lookup(&k).await.unwrap().is_none())
            }
        }
    }
}
