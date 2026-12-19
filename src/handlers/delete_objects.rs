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
    let Some(keys) = parse_keys(&bytes) else {
        return S3Error::malformed_xml("Expected Delete with 1 to 1000 Objects", &id).to_response();
    };
    // Validate supplied digests before replacing them. Only forward headers
    // meaningful to this operation, never SDK telemetry or client auth.
    let md5 = aws_smithy_types::base64::encode(Md5::digest(&bytes));
    let mut upstream = HeaderMap::new();
    for (name, value) in headers {
        let expected = match name.as_str() {
            "content-md5" => md5.clone(),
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
    tokio::spawn(async move {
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
        for key in keys {
            let cache_key = CacheKey::new(&*state.backend_bucket, &key);
            invalidate_cache_key(
                &state.cache,
                &state.singleflight,
                &cache_key,
                "DeleteObjects",
                &key,
                &task_id,
            )
            .await;
        }
        response
    })
    .await
    .unwrap_or_else(|_| S3Error::internal_error("DeleteObjects failed", &id).to_response())
}

// Preserve key whitespace. Entities are separate events in quick-xml, so a
// single key may span many text, reference and CDATA events.
fn parse_keys(bytes: &[u8]) -> Option<Vec<String>> {
    use quick_xml::{Reader, events::Event};
    let mut reader = Reader::from_str(std::str::from_utf8(bytes).ok()?);
    let mut keys = Vec::new();
    let mut stack = Vec::new();
    let mut root = false;
    let mut quiet = false;
    let mut key = None;
    let mut text = String::new();
    loop {
        match reader.read_event().ok()? {
            Event::Start(e) => {
                let name = e.name().as_ref().to_owned();
                for attr in e.attributes() {
                    let a = attr.ok()?;
                    if name != "Delete" || a.key.as_ref() != "xmlns" {
                        return None;
                    }
                    quick_xml::escape::unescape(a.value.as_ref()).ok()?;
                }
                match (stack.last().map(String::as_str), name.as_str()) {
                    (None, "Delete") if !root => root = true,
                    (Some("Delete"), "Object") if keys.len() < 1000 => key = None,
                    (Some("Delete"), "Quiet") if !quiet => quiet = true,
                    (Some("Object"), "Key") if key.is_none() => (),
                    (Some("Object"), "VersionId" | "ETag" | "Size" | "LastModifiedTime") => (),
                    _ => return None,
                }
                stack.push(name);
            }
            Event::Text(t) => {
                let value = t.xml10_content();
                if stack.len() == 3 || stack.last().is_some_and(|s| s == "Quiet") {
                    text.push_str(&value)
                } else if !value.trim().is_empty() {
                    return None;
                }
            }
            Event::CData(t) if stack.len() == 3 => text.push_str(&t.xml10_content()),
            Event::GeneralRef(r) if stack.len() == 3 => {
                if let Some(ch) = r.resolve_char_ref().ok()? {
                    text.push(ch)
                } else {
                    text.push_str(quick_xml::escape::resolve_predefined_entity(r.as_ref())?)
                }
            }
            Event::End(_) => {
                match stack.pop()?.as_str() {
                    "Key" if text.is_empty() || text.len() > 1024 => return None,
                    "Key" => key = Some(std::mem::take(&mut text)),
                    "Object" => keys.push(key.take()?),
                    "Quiet" if !matches!(text.trim(), "true" | "false" | "1" | "0") => return None,
                    _ => (),
                }
                text.clear();
            }
            Event::Decl(d) if !root => {
                d.version().ok()?;
            }
            Event::Comment(_) => (),
            Event::Eof => return (stack.is_empty() && !keys.is_empty()).then_some(keys),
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
            "<Delete><Object><Key>oops</Key></Object>",
            "<Delete><Object><Key>&bogus;</Key></Object></Delete>",
            "<Delete><Object><Key>a</Key><Key>b</Key></Object></Delete>",
        ] {
            assert!(parse_keys(invalid.as_bytes()).is_none())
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
