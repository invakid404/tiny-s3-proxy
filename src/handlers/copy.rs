use super::{AppState, invalidate_cache_key, passthrough};
use crate::{
    auth::sigv4::canonical::aws_uri_encode_bytes,
    backend::Backend,
    cache::{CacheStore, key::CacheKey},
    s3::errors::S3Error,
};
use axum::body::{Body, to_bytes};
use http::{HeaderValue, Response, request::Parts};
use std::{sync::Arc, time::SystemTime};

const SOURCE: &str = "x-amz-copy-source";

// Validate the decoded key, including separators hidden by %2F. Retain the
// original escaping for transport: %3F is key data, not a version delimiter.
fn valid_key(raw: &str) -> bool {
    let Ok(key) = percent_encoding::percent_decode_str(raw).decode_utf8() else {
        return false;
    };
    !key.is_empty() && !key.contains('\\') && !key.split('/').any(|s| matches!(s, "." | ".."))
}

pub(super) struct MappedSource(HeaderValue);
impl MappedSource {
    fn parse(value: &HeaderValue, frontend: &str, backend: &str) -> Option<Self> {
        let raw = value.to_str().ok()?;
        let (bucket, tail) = raw.strip_prefix('/').unwrap_or(raw).split_once('/')?;
        if bucket.is_empty() || bucket != frontend || bucket.contains(['%', '\\']) {
            return None;
        }
        let key = if let Some((key, q)) = tail.split_once('?') {
            let version = q.strip_prefix("versionId=")?;
            if version.is_empty() || version.contains(['&', '?', '\\']) {
                return None;
            }
            key
        } else {
            tail
        };
        if !valid_key(key) {
            return None;
        }
        Some(Self(format!("/{backend}/{tail}").parse().ok()?))
    }
    pub(super) fn into_header(self) -> HeaderValue {
        self.0
    }
}

// Rebuild only operation parameters: never forward client presign fields.
fn part_query(raw: &str) -> Option<String> {
    let mut number = None;
    let mut upload = None;
    for field in raw.split('&') {
        let (k, v) = field.split_once('=').unwrap_or((field, ""));
        match percent_encoding::percent_decode_str(k)
            .decode_utf8()
            .ok()?
            .as_ref()
        {
            "partNumber" if number.is_none() => {
                number = Some(
                    percent_encoding::percent_decode_str(v)
                        .decode_utf8()
                        .ok()?
                        .parse::<u16>()
                        .ok()?,
                )
            }
            "uploadId" if upload.is_none() && !v.is_empty() => {
                upload = Some(aws_uri_encode_bytes(
                    &percent_encoding::percent_decode_str(v).collect::<Vec<_>>(),
                ))
            }
            "partNumber" | "uploadId" => return None,
            _ => (),
        }
    }
    let n = number?;
    (1..=10000)
        .contains(&n)
        .then_some(format!("partNumber={n}&uploadId={}", upload?))
}

pub(super) async fn handle<B: Backend + 'static, C: CacheStore + 'static>(
    state: Arc<AppState<B, C>>,
    mut parts: Parts,
    body: Body,
    key: &str,
    operation: &'static str,
    id: String,
) -> Response<Body> {
    let is_part = operation == "UploadPartCopy";
    let raw_key = parts.uri.path()[1..]
        .split_once('/')
        .map_or("", |(_, key)| key);
    let mapped = parts
        .headers
        .get(SOURCE)
        .and_then(|v| MappedSource::parse(v, &state.frontend_bucket, &state.backend_bucket));
    let Some(source) = mapped.filter(|_| {
        valid_key(raw_key)
            && parts.headers.get_all(SOURCE).iter().count() == 1
            // The transport strips Connection-nominated headers. Never let
            // that turn a conditional copy into an unconditional overwrite.
            && !passthrough::collect_connection_nominated(&parts.headers)
                .iter()
                .any(|name| {
                    name.starts_with("x-amz-")
                        || name.starts_with("cf-copy-destination-if-")
                        || matches!(
                            name.as_str(),
                            "if-match" | "if-none-match" | "if-modified-since" | "if-unmodified-since"
                        )
                })
    }) else {
        let source_bucket = passthrough::source_bucket(&parts.headers);
        let query_names = if is_part { "partNumber,uploadId" } else { "" };
        tracing::warn!(request_id=%id,operation,copy_source=true,query_names,?source_bucket,destination_bucket=%state.frontend_bucket,backend_bucket=%state.backend_bucket,backend_status="none","copy refused");
        return S3Error::access_denied(&id).to_response();
    };
    let query = if is_part {
        let Some(q) = part_query(parts.uri.query().unwrap_or_default()) else {
            return S3Error::invalid_request("Invalid multipart copy parameters", &id)
                .to_response();
        };
        Some(q)
    } else {
        None
    };
    if to_bytes(body, 0).await.is_err() {
        return S3Error::invalid_request("Copy requires an empty body", &id).to_response();
    }
    parts.headers.remove(SOURCE);
    parts
        .headers
        .insert("content-length", HeaderValue::from_static("0"));
    let path = format!("/{}/{raw_key}", state.backend_bucket);
    let dest = CacheKey::new(&*state.backend_bucket, key);
    let task_id = id.clone();
    // Keep cleanup alive across client disconnects. S3 may send a 200 before
    // completing the copy, so consume the result before the final purge.
    tokio::spawn(async move {
        let send = passthrough::send_signed(
            &state,
            "PUT",
            &path,
            query.as_deref(),
            &parts.headers,
            Body::empty(),
            &task_id,
            Some(source),
            SystemTime::now,
        );
        finish_copy(&state, dest, operation, &task_id, send).await
    })
    .await
    .unwrap_or_else(|_| S3Error::internal_error("Copy failed", &id).to_response())
}

// The transport future is first polled after the destination is fenced.
async fn finish_copy<B: Backend, C: CacheStore>(
    state: &AppState<B, C>,
    dest: CacheKey,
    operation: &str,
    task_id: &str,
    send: impl Future<Output = Response<Body>>,
) -> Response<Body> {
    let is_part = operation == "UploadPartCopy";
    // A part is staged, not visible at the destination until completion.
    // Purge either way, but only a full copy can commit late on its own.
    let fence = if !is_part && let Some(store) = state.cache.pending_deletes() {
        match store.begin(std::slice::from_ref(&dest)).await {
            Ok(batch) => Some((store, batch)),
            Err(_) => {
                return S3Error::internal_error("Cannot protect cached destination", task_id)
                    .to_response();
            }
        }
    } else {
        None
    };
    let response = send.await;
    let (parts, body) = response.into_parts();
    let delivery = parts.extensions.get::<passthrough::Delivery>();
    let backend_status = match delivery {
        Some(passthrough::Delivery::Response(s)) => Some(*s),
        _ => None,
    };
    let span = tracing::warn_span!("copy",request_id=task_id, operation,
        source_bucket=%state.frontend_bucket, destination_bucket=%state.frontend_bucket,
        backend_source_bucket=%state.backend_bucket, backend_destination_bucket=%state.backend_bucket,
    );
    span.in_scope(|| match backend_status {
        Some(status) if status < 400 => tracing::info!(backend_status = status, "copy response"),
        Some(status) => tracing::warn!(backend_status = status, "copy failed"),
        None => tracing::warn!(backend_status = "none", "copy transport failed"),
    });
    let result = to_bytes(body, 1024 * 1024).await;
    let purged = invalidate_cache_key(
        &state.cache,
        &state.singleflight,
        &dest,
        operation,
        "[redacted]",
        task_id,
    )
    .await;
    let Ok(bytes) = result else {
        tracing::warn!(
            request_id = task_id,
            operation,
            backend_status,
            "incomplete copy response; retaining any destination fence"
        );
        return S3Error::internal_error("Incomplete copy response", task_id).to_response();
    };
    let complete = is_part
        || matches!(delivery, Some(passthrough::Delivery::NotSent))
        || (parts.status.is_client_error() && !matches!(parts.status.as_u16(), 408 | 499))
        || (parts.status == 200 && complete_copy(&bytes));
    if let Some((store, batch)) = fence {
        if !purged || !complete {
            tracing::warn!(
                request_id = task_id,
                operation,
                backend_status,
                purged,
                complete,
                "retaining unresolved copy cache fence"
            );
        } else if store.finish(batch).await.is_err() {
            tracing::warn!(request_id = task_id, "failed to release copy cache fence");
        }
    }
    Response::from_parts(parts, Body::from(bytes))
}

// A clean EOF (or even a 200) is not sufficient: S3 can report errors
// inside the response. Accept only the flat S3 result with a single ETag.
// This affects cache eligibility only; the SDK receives the original XML.
fn complete_copy(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(copy_etag)
        .is_some()
}

fn xml_char(c: char) -> bool {
    matches!(c,'\t'|'\r'|'\n'|' '..='\u{d7ff}'|'\u{e000}'..='\u{fffd}'|'\u{10000}'..='\u{10ffff}')
}

// NsReader resolves aliases without checking their syntax. An XML NCName
// uses the XML Name productions with colons excluded, including after the start.
fn is_ncname(name: &str) -> bool {
    use xmlparser::XmlCharExt;
    let mut chars = name.chars();
    !name.contains(':')
        && chars.next().is_some_and(|c| c.is_xml_name_start())
        && chars.all(|c| c.is_xml_name())
}

fn copy_etag(xml: &str) -> Option<String> {
    use quick_xml::{
        events::Event,
        name::{Namespace, PrefixDeclaration, ResolveResult},
        reader::NsReader,
    };
    const S3_NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";
    if !xml.chars().all(xml_char) {
        return None;
    }
    let mut reader = NsReader::from_str(xml);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_comments = true;
    let mut root_ns = None;
    let mut closed = false;
    let mut field = None;
    let mut fields = std::collections::HashSet::new();
    let mut text = String::new();
    let mut etag = None;
    loop {
        let first = reader.buffer_position() == 0;
        let (namespace, event) = reader.read_resolved_event().ok()?;
        match event {
            Event::Comment(_) => (),
            Event::Decl(d) if first => {
                let decl = quick_xml::events::BytesStart::from_content(d.as_ref(), 3);
                let mut attrs = decl.attributes();
                let version = attrs.next()?.ok()?;
                if version.key.as_ref() != "version" || version.value.as_ref() != "1.0" {
                    return None;
                }
                let mut standalone = false;
                for attr in attrs {
                    let a = attr.ok()?;
                    match a.key.as_ref() {
                        "encoding" if !standalone && a.value.eq_ignore_ascii_case("UTF-8") => (),
                        "standalone" if matches!(a.value.as_ref(), "yes" | "no") => {
                            standalone = true
                        }
                        _ => return None,
                    }
                }
            }
            Event::Start(e) if !closed && field.is_none() => {
                // Accept the legacy namespace-free form or the S3 namespace
                // throughout. Aliases may change, but the namespace may not.
                let ns = match namespace {
                    ResolveResult::Unbound => None,
                    ResolveResult::Bound(Namespace(S3_NS)) => Some(S3_NS),
                    _ => return None,
                };
                if e.name().prefix().is_some_and(|p| !is_ncname(p.as_ref())) {
                    return None;
                }
                for attr in e.attributes() {
                    let a = attr.ok()?;
                    // Unused declarations (e.g. xmlns:xsi) don't change the
                    // element's resolved name. Still reject malformed values.
                    let binding = a.key.as_namespace_binding()?;
                    let uri = quick_xml::escape::unescape(&a.value).ok()?;
                    if a.value.contains('<') || !uri.chars().all(xml_char) {
                        return None;
                    }
                    if let PrefixDeclaration::Named(prefix) = binding
                        && (!is_ncname(prefix) || uri.is_empty())
                    {
                        return None;
                    }
                }
                let name = e.local_name().as_ref().to_owned();
                let Some(root) = root_ns else {
                    if name != "CopyObjectResult" {
                        return None;
                    }
                    root_ns = Some(ns);
                    continue;
                };
                if ns != root {
                    return None;
                }
                if !matches!(
                    name.as_str(),
                    "ETag"
                        | "LastModified"
                        | "ChecksumType"
                        | "ChecksumCRC32"
                        | "ChecksumCRC32C"
                        | "ChecksumCRC64NVME"
                        | "ChecksumSHA1"
                        | "ChecksumSHA256"
                        | "ChecksumSHA512"
                        | "ChecksumMD5"
                        | "ChecksumXXHASH64"
                        | "ChecksumXXHASH3"
                        | "ChecksumXXHASH128"
                ) || !fields.insert(name.clone())
                {
                    return None;
                }
                field = Some(name);
                text.clear();
            }
            Event::Text(t) if field.is_some() && !t.as_ref().contains("]]>") => {
                text.push_str(t.as_ref())
            }
            Event::Text(t)
                if field.is_none()
                    && t.as_ref()
                        .bytes()
                        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) => {}
            Event::CData(t) if field.is_some() => text.push_str(t.as_ref()),
            Event::GeneralRef(r) if field.is_some() => {
                if let Some(ch) = r.resolve_char_ref().ok()? {
                    if !xml_char(ch) {
                        return None;
                    }
                    text.push(ch);
                } else {
                    text.push_str(quick_xml::escape::resolve_xml_entity(r.as_ref())?);
                }
            }
            Event::End(_) if field.is_some() => {
                if field.take()?.as_str() == "ETag" {
                    if text.trim().trim_matches('"').trim().is_empty() {
                        return None;
                    }
                    etag = Some(std::mem::take(&mut text));
                }
            }
            Event::End(_) if root_ns.is_some() && !closed => closed = true,
            Event::Eof if closed => return etag,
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

    #[test]
    fn complete_copy_requires_one_usable_etag() {
        let valid = r#"<?xml version="1.0" encoding="UTF-8"?><CopyObjectResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ETag>&quot;abc&#x31;&quot;</ETag><LastModified>2026-12-19</LastModified></CopyObjectResult>"#;
        assert!(complete_copy(valid.as_bytes()));
        for invalid in [
            "<ETag/>",
            "<ETag>&#0;</ETag>",
            "<ETag>a</ETag><ETag>b</ETag>",
            "<ETag> </ETag>",
            "<ETag><Error/></ETag>",
            "<ETag>ok</ETag><LastModified>&bogus;</LastModified>",
        ] {
            assert!(!complete_copy(
                format!("<CopyObjectResult>{invalid}</CopyObjectResult>").as_bytes()
            ));
        }
    }

    #[test]
    fn copy_result_resolves_s3_namespaces() {
        let ns = "http://s3.amazonaws.com/doc/2006-03-01/";
        for xml in [
            format!(
                r#"<s:CopyObjectResult xmlns:s="{ns}" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><s:ETag>abc</s:ETag></s:CopyObjectResult>"#
            ),
            format!(
                r#"<CopyObjectResult xmlns="{ns}"><x:ETag xmlns:x="{ns}">abc</x:ETag></CopyObjectResult>"#
            ),
        ] {
            assert_eq!(copy_etag(&xml).as_deref(), Some("abc"));
        }
        for xml in [
            format!(
                r#"<s:CopyObjectResult xmlns:s="{ns}"><s:ETag xmlns:s="urn:other">abc</s:ETag></s:CopyObjectResult>"#
            ),
            format!(
                r#"<CopyObjectResult xmlns="{ns}"><ETag xmlns="">abc</ETag></CopyObjectResult>"#
            ),
            format!(
                r#"<CopyObjectResult xmlns="{ns}"><ETag>a</ETag><s:ETag xmlns:s="{ns}">b</s:ETag></CopyObjectResult>"#
            ),
            r#"<s:CopyObjectResult xmlns:s="urn:other"><s:ETag>abc</s:ETag></s:CopyObjectResult>"#
                .into(),
            "<CopyObjectResult><s:ETag>abc</s:ETag></CopyObjectResult>".into(),
            r#"<CopyObjectResult xmlns:x="&bogus;"><ETag>abc</ETag></CopyObjectResult>"#.into(),
        ] {
            assert!(!complete_copy(xml.as_bytes()));
        }
    }

    #[test]
    fn copy_result_requires_ncname_prefixes() {
        let ns = "http://s3.amazonaws.com/doc/2006-03-01/";
        for (prefix, valid) in [
            ("1", false),
            ("-x", false),
            (".foo", false),
            ("\u{301}x", false),
            ("s!", false),
            ("s:x", false),
            ("_s3.v-1", true),
            ("λ\u{301}", true),
        ] {
            for xml in [
                format!(
                    r#"<{prefix}:CopyObjectResult xmlns:{prefix}="{ns}"><{prefix}:ETag>ok</{prefix}:ETag></{prefix}:CopyObjectResult>"#
                ),
                format!(
                    r#"<CopyObjectResult xmlns="{ns}"><{prefix}:ETag xmlns:{prefix}="{ns}">ok</{prefix}:ETag></CopyObjectResult>"#
                ),
                format!(
                    r#"<CopyObjectResult xmlns:{prefix}="{ns}"><ETag>ok</ETag></CopyObjectResult>"#
                ),
            ] {
                assert_eq!(complete_copy(xml.as_bytes()), valid, "{xml}");
            }
        }
    }

    #[test]
    fn copy_result_ignores_only_valid_comments() {
        let xml = "<!--before--><CopyObjectResult><!--field--><ETag>a<!--ignored-->bc</ETag></CopyObjectResult><!--after-->";
        assert_eq!(copy_etag(xml).as_deref(), Some("abc"));
        for invalid in [
            "<!--bad--comment--><CopyObjectResult><ETag>abc</ETag></CopyObjectResult>",
            "<CopyObjectResult><ETag><!--abc--></ETag></CopyObjectResult>",
            "<CopyObjectResult><!--<ETag>abc</ETag>--></CopyObjectResult>",
            "<CopyObjectResult><ETag>abc</ETag><!--ok--><Error/></CopyObjectResult>",
        ] {
            assert!(!complete_copy(invalid.as_bytes()));
        }
    }

    #[tokio::test]
    async fn reject_conflicting_copy_authorities() {
        let state = build_app_state(MockBackend::new(), MockCache::new(), MockAuth::allow_all());
        for suffix in ["", "?partNumber=1&uploadId=id"] {
            let nonempty = Request::put(format!("/test-frontend/dst{suffix}"))
                .header(SOURCE, "test-frontend/src")
                .body(Body::from("unexpected"))
                .unwrap();
            assert_eq!(
                handle_s3_request(State(state.clone()), nonempty)
                    .await
                    .status(),
                400
            );
            let req = Request::put(format!(
                "http://test-frontend.proxy.test/test-frontend/dst{suffix}"
            ))
            .header("host", "proxy.test")
            .header(SOURCE, "test-frontend/src")
            .body(Body::empty())
            .unwrap();
            assert_eq!(
                handle_s3_request(State(state.clone()), req).await.status(),
                403
            );
        }
    }

    #[tokio::test]
    async fn copy_unsafe_inputs_denied() {
        let state = build_app_state(MockBackend::new(), MockCache::new(), MockAuth::allow_all());
        for source in [
            "other/k",
            "test-backend/k",
            "test%2Dfrontend/k",
            "//test-frontend/k",
            "/k",
            "/test-frontend/",
            "test-frontend/?versionId=v",
            "test-frontend/.",
            "/test-frontend/a/../b",
            "test-frontend/a%2F%2E%2E%2Fb",
            "test-frontend/a\\b",
            "test-frontend/a%5cb",
            "test-frontend/k?versionId=v&x=y",
        ] {
            for suffix in ["", "?partNumber=2&uploadId=abc"] {
                let req = Request::put(format!("/test-frontend/d{suffix}"))
                    .header(SOURCE, source)
                    .body(Body::empty())
                    .unwrap();
                let response = handle_s3_request(State(state.clone()), req).await;
                assert_eq!(response.status(), 403);
                assert!(
                    String::from_utf8_lossy(&to_bytes(response.into_body(), 4096).await.unwrap())
                        .contains("AccessDenied")
                );
            }
        }
        for req in [
            Request::put("/test-frontend/a%2f..%2fb"),
            Request::put("/test-frontend/d").header(SOURCE, "other/k"),
            Request::put("/test-frontend/d").header("connection", SOURCE),
            Request::put("/test-frontend/d?acl"),
            Request::put("/test-frontend/d?uploadId=u"),
        ] {
            let req = req
                .header(SOURCE, "test-frontend/k")
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                handle_s3_request(State(state.clone()), req).await.status(),
                403
            );
        }
    }
}
