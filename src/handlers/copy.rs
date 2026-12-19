use super::{AppState, invalidate_cache_key, passthrough};
use crate::{
    auth::sigv4::canonical::aws_uri_encode_bytes,
    backend::Backend,
    cache::{CacheStore, key::CacheKey},
    s3::errors::S3Error,
};
use axum::body::{Body, to_bytes};
use http::{HeaderValue, Request, Response, request::Parts};
use std::{sync::Arc, time::SystemTime};

const SOURCE: &str = "x-amz-copy-source";

pub(super) fn destination_path(req: &Request<()>, frontend: &str) -> Option<String> {
    if req.method() != http::Method::PUT || !req.headers().contains_key(SOURCE) {
        return None;
    }
    let host = req
        .uri()
        .host()
        .or_else(|| req.headers().get("host")?.to_str().ok()?.split(':').next());
    let path = req.uri().path();
    Some(
        if host.is_some_and(|h| {
            h.strip_prefix(frontend)
                .is_some_and(|suffix| suffix.starts_with('.'))
        }) {
            format!("/{frontend}{path}")
        } else {
            path.to_owned()
        },
    )
}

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
    path: String,
    key: &str,
    operation: &'static str,
    id: String,
) -> Response<Body> {
    let is_part = operation == "UploadPartCopy";
    let raw_key = path[1..].split_once('/').map_or("", |(_, key)| key);
    let mapped = parts
        .headers
        .get(SOURCE)
        .and_then(|v| MappedSource::parse(v, &state.frontend_bucket, &state.backend_bucket));
    let Some(source) = mapped.filter(|_| {
        valid_key(raw_key)
            && parts.headers.get_all(SOURCE).iter().count() == 1
            && !passthrough::collect_connection_nominated(&parts.headers)
                .iter()
                .any(|name| name.starts_with("x-amz-"))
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
        return S3Error::internal_error("Incomplete copy response", task_id).to_response();
    };
    let complete = is_part
        || matches!(delivery, Some(passthrough::Delivery::NotSent))
        || (parts.status.is_client_error() && !matches!(parts.status.as_u16(), 408 | 499))
        || (parts.status == 200 && complete_copy(&bytes));
    if purged
        && complete
        && let Some((store, batch)) = fence
        && store.finish(batch).await.is_err()
    {
        tracing::warn!(request_id=%task_id,"failed to release copy cache fence");
    }
    Response::from_parts(parts, Body::from(bytes))
}

fn complete_copy(bytes: &[u8]) -> bool {
    use quick_xml::{Reader, events::Event};
    let Ok(xml) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut reader = Reader::from_str(xml);
    reader.config_mut().expand_empty_elements = true;
    let expected = "CopyObjectResult";
    let mut depth = 0;
    let mut seen = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if depth == 0 {
                    if seen || e.local_name().as_ref() != expected {
                        return false;
                    }
                    seen = true;
                }
                depth += 1;
            }
            Ok(Event::End(_)) if depth > 0 => depth -= 1,
            Ok(Event::Eof) => return depth == 0 && seen,
            Ok(Event::Decl(_)) if !seen => (),
            Ok(Event::Text(t)) if depth > 0 || t.as_ref().trim().is_empty() => (),
            Ok(_) if depth > 0 => (),
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::{handle_s3_request, test_utils::*};
    use axum::extract::State;

    #[test]
    fn copy_virtual_host_keeps_bucket_prefix_in_key() {
        let req = Request::put("/front/k")
            .header("host", "front.proxy.test")
            .header(SOURCE, "front/source")
            .body(())
            .unwrap();
        assert_eq!(
            destination_path(&req, "front").as_deref(),
            Some("/front/front/k")
        );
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
