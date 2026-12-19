use std::sync::Arc;
use std::time::SystemTime;

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign};
use aws_sigv4::sign::v4::SigningParams;
use axum::body::Body;
use http::Response;

use crate::backend::Backend;
use crate::cache::CacheStore;
use crate::handlers::AppState;
use crate::s3::errors::S3Error;
use crate::s3::headers::common_headers;

/// Standard HTTP hop-by-hop headers (RFC 9110, Section 7.6.1) that MUST be
/// consumed by an intermediary and MUST NOT be forwarded end-to-end.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Only sign and forward S3 operation inputs. Transport headers may change
/// in transit, and forwarding other x-amz-* fields unsigned isn't safe.
/// The signer and HTTP client supply auth, host and framing. Only the copy
/// handler can supply x-amz-copy-source itself, after bucket mapping.
fn is_s3_request_header(name: &str) -> bool {
    super::modifiers::WRITE_MODIFYING_BASE.contains(&name)
        || name.starts_with("x-amz-meta-")
        || name.starts_with("x-amz-checksum-")
        || matches!(
            name,
            "cache-control"
                | "content-disposition"
                | "content-encoding"
                | "content-language"
                | "content-md5"
                | "content-type"
                | "expires"
                | "if-match"
                | "if-modified-since"
                | "if-none-match"
                | "if-range"
                | "if-unmodified-since"
                | "origin" // The backend evaluates bucket CORS rules.
                | "range"
                | "x-amz-sdk-checksum-algorithm"
                | "x-amz-decoded-content-length"
                | "x-amz-trailer"
                | "x-amz-copy-source-if-match"
                | "x-amz-copy-source-if-modified-since"
                | "x-amz-copy-source-if-none-match"
                | "x-amz-copy-source-if-unmodified-since"
                | "x-amz-copy-source-range"
                | "x-amz-copy-source-server-side-encryption-customer-algorithm"
                | "x-amz-copy-source-server-side-encryption-customer-key"
                | "x-amz-copy-source-server-side-encryption-customer-key-md5"
                | "x-amz-source-expected-bucket-owner"
                | "x-amz-metadata-directive"
                | "x-amz-tagging-directive"
                | "x-amz-object-annotation-directive"
                | "x-amz-object-attributes"
                | "x-amz-object-if-match"
                | "x-amz-object-lock-event-hold"
                | "x-amz-object-lock-event-hold-duration-days"
                | "x-amz-object-lock-event-hold-duration-years"
                | "x-amz-optional-object-attributes"
                | "x-amz-max-parts"
                | "x-amz-part-number-marker"
                | "x-amz-grant-write"
                | "x-amz-bucket-namespace"
                | "x-amz-bucket-object-lock-enabled"
                | "x-amz-bucket-object-lock-token"
                | "x-amz-confirm-remove-self-bucket-access"
                | "x-amz-object-ownership"
                | "x-amz-skip-destination-validation"
                | "x-amz-transition-default-minimum-object-size"
                | "x-amz-create-session-mode"
                | "x-amz-client-token"
                | "x-amz-rename-source"
                | "x-amz-rename-source-if-match"
                | "x-amz-rename-source-if-modified-since"
                | "x-amz-rename-source-if-none-match"
                | "x-amz-rename-source-if-unmodified-since"
                // R2 S3 extensions, including destination preconditions.
                | "cf-copy-destination-if-match"
                | "cf-copy-destination-if-none-match"
                | "cf-copy-destination-if-modified-since"
                | "cf-copy-destination-if-unmodified-since"
                | "cf-create-bucket-if-missing"
        )
}

// Only called for allowlisted inputs. Metadata keys can also contain "-if-".
fn is_write_precondition(name: &str) -> bool {
    name.starts_with("if-")
        || name.starts_with("x-amz-if-")
        || name.starts_with("x-amz-copy-source-if-")
        || name.starts_with("x-amz-rename-source-if-")
        || name == "x-amz-object-if-match"
        || name.starts_with("cf-copy-destination-if-")
}

/// Compute the lowercase hex SHA-256 of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest.as_slice() {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

/// Walk the error source chain looking for a `LengthLimitError`, indicating
/// the streaming body wrapper aborted because the configured byte cap was
/// exceeded. Mirrors the lookup in `S3Error::from_body_error` but operates
/// on any `std::error::Error` (we receive a `reqwest::Error` here, not an
/// `axum::Error`).
fn has_length_limit_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = source {
        if e.downcast_ref::<http_body_util::LengthLimitError>()
            .is_some()
        {
            return true;
        }
        source = e.source();
    }
    false
}

/// Collect header names nominated as hop-by-hop by `Connection` headers.
/// Per RFC 9110 Section 7.6.1, each token in `Connection` names a header
/// that the sender considers hop-by-hop and that MUST be removed by the
/// first intermediary.
pub(super) fn collect_connection_nominated(headers: &http::HeaderMap) -> Vec<String> {
    let mut nominated = Vec::new();
    for conn_val in headers.get_all("connection") {
        if let Ok(s) = conn_val.to_str() {
            for token in s.split(',') {
                let name = token.trim().to_lowercase();
                if !name.is_empty() {
                    nominated.push(name);
                }
            }
        }
    }
    nominated
}

// Internal transport evidence, never inferred from an upstream HTTP code.
#[derive(Clone, Copy)]
pub(super) enum Delivery {
    Response(u16),
    NotSent,
}

pub(super) fn source_bucket(headers: &http::HeaderMap) -> Option<String> {
    let source = headers.get("x-amz-copy-source")?.to_str().ok()?;
    let decoded = percent_encoding::percent_decode_str(source)
        .decode_utf8()
        .ok()?;
    let (bucket, _) = decoded
        .strip_prefix('/')
        .unwrap_or(&decoded)
        .split_once('/')?;
    (!bucket.is_empty()
        && bucket.len() <= 63
        && bucket
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_')))
    .then(|| bucket.to_owned())
}

/// Handle an unsupported S3 operation by proxying the raw HTTP request
/// to the backend, re-signing it with the backend credentials.
///
/// # Architecture note
///
/// This handler intentionally bypasses the `Backend` trait. The Backend
/// trait exposes typed methods (get_object, put_object, etc.) for operations
/// the proxy understands. Passthrough exists for operations the proxy does
/// NOT model — it forwards S3 request headers and the raw body.
/// Re-signing with SigV4 requires access to the raw URL, headers,
/// and body bytes, which typed trait methods cannot provide. Abstracting
/// this behind a trait would either leak HTTP details into the trait or
/// require a second "raw proxy" trait that duplicates the HTTP client logic.
pub async fn handle_passthrough<B: Backend, C: CacheStore>(
    state: &Arc<AppState<B, C>>,
    method: &str,
    path: &str,
    query: Option<&str>,
    original_headers: &http::HeaderMap,
    body: Body,
    request_id: &str,
) -> Response<Body> {
    let response = send_signed(
        state,
        method,
        path,
        query,
        original_headers,
        body,
        request_id,
        None,
        SystemTime::now,
    )
    .await;
    let names = crate::s3::parse::parse_query(query.unwrap_or_default());
    let mut query_names: Vec<_> = names.keys().collect();
    query_names.sort_unstable();
    let copy_source = original_headers.contains_key("x-amz-copy-source");
    let operation = match (method, copy_source) {
        ("PUT", true) if names.contains_key("uploadId") || names.contains_key("partNumber") => {
            "UploadPartCopy"
        }
        ("PUT", true) => "CopyObject",
        ("POST", _) if names.contains_key("delete") => "DeleteObjects",
        _ => "Passthrough",
    };
    let status = response.status().as_u16();
    if let Some(Delivery::Response(backend_status)) = response.extensions().get::<Delivery>() {
        if *backend_status >= 400 {
            tracing::warn!(
                request_id,
                method,
                operation,
                ?query_names,
                copy_source,
                backend_status = *backend_status,
                "passthrough error response"
            );
        } else {
            tracing::info!(
                request_id,
                method,
                operation,
                ?query_names,
                copy_source,
                backend_status = *backend_status,
                "passthrough response"
            );
        }
    } else {
        let source_bucket = source_bucket(original_headers);
        tracing::warn!(
            request_id,
            method,
            operation,
            ?query_names,
            copy_source,
            ?source_bucket,
            status,
            backend_status = "none",
            "passthrough refused or failed before response"
        );
    }
    response
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn send_signed<B, C, Now>(
    state: &Arc<AppState<B, C>>,
    method: &str,
    path: &str,
    query: Option<&str>,
    original_headers: &http::HeaderMap,
    body: Body,
    request_id: &str,
    source: Option<super::copy::MappedSource>,
    now: Now,
) -> Response<Body>
where
    B: Backend,
    C: CacheStore,
    Now: Fn() -> SystemTime + Send + Sync,
{
    // Dispatch has already mapped the bucket. Reject paths that the URL
    // parser could normalize into another bucket, and secondary copy targets.
    let bucket = path.strip_prefix('/').and_then(|p| p.split('/').next());
    if bucket != Some(state.backend_bucket.as_ref())
        || path.contains('\\')
        || path.split('/').any(|segment| {
            matches!(
                percent_encoding::percent_decode_str(segment)
                    .decode_utf8()
                    .as_deref(),
                Ok("." | "..")
            )
        })
        || original_headers.contains_key("x-amz-copy-source")
    {
        return S3Error::access_denied(request_id).to_response();
    }
    // Keyed and extra-slash forms must not bypass native invalidation.
    if method == "POST"
        && path[1..]
            .split_once('/')
            .is_some_and(|(_, key)| !key.is_empty())
        && crate::s3::parse::parse_query(query.unwrap_or_default()).contains_key("delete")
    {
        return S3Error::invalid_request("DeleteObjects requires a bucket path", request_id)
            .to_response();
    }
    // 1. Build the upstream URL.
    // When backend_use_path_style is false, rewrite to virtual-hosted-style:
    //   https://bucket.endpoint/key  instead of  https://endpoint/bucket/key
    let upstream_url = if !state.config.backend_use_path_style {
        // path is "/<bucket>/<key>" — extract bucket from first segment.
        let trimmed = path.strip_prefix('/').unwrap_or(path);
        let (bucket_part, remainder) = trimmed.split_once('/').unwrap_or((trimmed, ""));
        let endpoint = state.config.backend_endpoint.trim_end_matches('/');
        // Insert bucket as a subdomain: https://bucket.host/key
        let virtual_url = if let Some(stripped) = endpoint.strip_prefix("https://") {
            format!("https://{bucket_part}.{stripped}/{remainder}")
        } else if let Some(stripped) = endpoint.strip_prefix("http://") {
            format!("http://{bucket_part}.{stripped}/{remainder}")
        } else {
            // Fallback to path-style if scheme is unrecognized
            format!("{endpoint}{path}")
        };
        match query {
            Some(q) if !q.is_empty() => format!("{virtual_url}?{q}"),
            _ => virtual_url,
        }
    } else {
        let backend_endpoint = state.config.backend_endpoint.trim_end_matches('/');
        match query {
            Some(q) if !q.is_empty() => format!("{backend_endpoint}{path}?{q}"),
            _ => format!("{backend_endpoint}{path}"),
        }
    };

    // 2. Determine retry strategy BEFORE reading the body so we know whether
    //    to buffer (needed for retries) or stream (avoids buffering large uploads).
    // Idempotent methods (GET, HEAD, DELETE) are retried on transport errors
    // and retryable status codes, using the same config-driven attempt counts
    // and backoff as the typed backend path. Non-idempotent methods are sent
    // once to avoid duplicate side effects.
    let (is_idempotent, max_attempts, base_backoff_ms) = match method {
        "GET" => (
            true,
            state.config.get_max_attempts.max(1),
            state.config.retry_base_backoff_ms,
        ),
        "HEAD" => (
            true,
            state.config.head_max_attempts.max(1),
            state.config.retry_base_backoff_ms,
        ),
        "DELETE" => (
            true,
            state.config.delete_max_attempts.max(1),
            state.config.retry_base_backoff_ms,
        ),
        _ => (false, 1, 0),
    };

    let unsigned_payload = state.config.passthrough_unsigned_payload;
    // Buffer the body when payload signing requires the bytes, OR we may
    // retry (idempotent methods need the body available for each attempt).
    let needs_buffer = !unsigned_payload || is_idempotent;

    // 3. Conditionally buffer the body or keep it as a stream.
    let (body_bytes, stream_body) = if needs_buffer {
        let bytes =
            match axum::body::to_bytes(body, state.config.max_request_body_bytes as usize).await {
                Ok(bytes) => bytes,
                Err(e) => {
                    tracing::error!(error = %e, "passthrough: failed to read request body");
                    let s3err = S3Error::from_body_error(&e, request_id);
                    return s3err.to_response();
                }
            };
        (Some(bytes), None)
    } else {
        // Non-retryable + unsigned payload: stream directly, no buffering.
        (None, Some(body))
    };

    // 4. Filter once for both signing and sending, across all attempts.
    let mut base_headers = http::HeaderMap::new();
    let connection_nominated = collect_connection_nominated(original_headers);
    for (name, value) in original_headers {
        let name_str = name.as_str();
        if !is_s3_request_header(name_str) {
            continue;
        }
        if connection_nominated.iter().any(|h| h == name_str) {
            // Stripping an HTTP or S3 precondition would make the write unconditional.
            if matches!(method, "PUT" | "POST" | "DELETE") && is_write_precondition(name_str) {
                return S3Error::invalid_request(
                    "Connection cannot nominate a write precondition",
                    request_id,
                )
                .to_response();
            }
            continue;
        }
        if std::str::from_utf8(value.as_bytes()).is_err() {
            return S3Error::invalid_request("Invalid header encoding", request_id).to_response();
        }
        base_headers.append(name.clone(), value.clone());
    }

    // Generic callers cannot forward a copy header. Only the native handler
    // can construct a mapped source. Insert it after hop-by-hop filtering.
    if let Some(source) = source {
        base_headers.insert("x-amz-copy-source", source.into_header());
    }

    // 5. Prepare credentials and signing settings outside the loop (they don't change).
    let credentials = Credentials::new(
        &state.config.backend_access_key_id,
        &state.config.backend_secret_access_key,
        None,
        None,
        "tiny-s3-proxy-passthrough",
    );
    let identity = credentials.into();

    // S3-specific signing settings:
    // - Single URI-encoding: S3 does NOT double-encode, unlike generic SigV4.
    //   The URI we sign is already percent-encoded from the client request, so
    //   we must not re-encode it during canonicalization.
    // - No path normalization: preserve // and . segments in object keys.
    // - Payload checksum: include x-amz-content-sha256 header as S3 requires.
    let mut signing_settings = SigningSettings::default();
    signing_settings.percent_encoding_mode = aws_sigv4::http_request::PercentEncodingMode::Single;
    signing_settings.uri_path_normalization_mode =
        aws_sigv4::http_request::UriPathNormalizationMode::Disabled;
    signing_settings.payload_checksum_kind =
        aws_sigv4::http_request::PayloadChecksumKind::XAmzSha256;

    // 6. Pre-compute the payload hash once. It does not change across retry
    //    attempts (the body bytes are buffered), so re-hashing per attempt
    //    would be wasted CPU. For UNSIGNED-PAYLOAD the literal sentinel is
    //    used; for the streaming path the signer emits the same sentinel via
    //    SignableBody::UnsignedPayload directly.
    let precomputed_payload_hash: Option<String> = match (body_bytes.as_ref(), unsigned_payload) {
        (Some(bytes), false) => Some(sha256_hex(bytes.as_ref())),
        _ => None,
    };

    let reqwest_method = match reqwest::Method::from_bytes(method.as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            let s3err = S3Error::not_implemented(method, request_id);
            return s3err.to_response();
        }
    };

    // 7. Send the request via reqwest (reuse client from AppState).
    //    Two send paths:
    //    - Buffered: body_bytes is Some → retry loop with O(1) Bytes::clone.
    //    - Streaming: stream_body is Some → single attempt, body streamed
    //      directly. The streaming path is only taken for non-retryable
    //      methods with unsigned payload, so a retry loop is not applicable.
    let upstream_resp = if let Some(body_bytes) = body_bytes {
        // -- Buffered path (retryable or signed-payload) --
        let mut last_err = None;
        let mut resp = None;
        for attempt in 1..=max_attempts {
            // Re-sign on every attempt so that x-amz-date and the authorization
            // header reflect the current wall-clock time. Without this, retries
            // after backoff can fail with stale-signature errors.
            let signing_params = match SigningParams::builder()
                .identity(&identity)
                .region(&state.config.backend_region)
                .name("s3")
                .time(now())
                .settings(signing_settings.clone())
                .build()
            {
                Ok(params) => params,
                Err(e) => {
                    tracing::error!(error = %e, "passthrough: failed to build signing params");
                    let s3err = S3Error::internal_error("An internal error occurred.", request_id);
                    return s3err.to_response();
                }
            };

            // Build a fresh http::Request from the base headers for signing.
            let mut sign_req_builder = http::Request::builder().method(method).uri(&upstream_url);
            for (name, value) in &base_headers {
                sign_req_builder = sign_req_builder.header(name, value);
            }
            let mut signable_request = match sign_req_builder.body(()) {
                Ok(req) => req,
                Err(e) => {
                    tracing::error!(error = %e, "passthrough: failed to build signable request");
                    let s3err = S3Error::internal_error("An internal error occurred.", request_id);
                    return s3err.to_response();
                }
            };

            let signable_body = if unsigned_payload {
                SignableBody::UnsignedPayload
            } else {
                SignableBody::Precomputed(
                    precomputed_payload_hash
                        .as_ref()
                        .expect("payload hash precomputed when payload is signed")
                        .clone(),
                )
            };
            let signable = match SignableRequest::new(
                signable_request.method().as_str(),
                signable_request.uri().to_string(),
                signable_request.headers().iter().map(|(k, v)| {
                    (
                        k.as_str(),
                        std::str::from_utf8(v.as_bytes()).expect("validated UTF-8"),
                    )
                }),
                signable_body,
            ) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(error = %e, "passthrough: failed to create signable request");
                    let s3err = S3Error::internal_error("An internal error occurred.", request_id);
                    return s3err.to_response();
                }
            };

            let (signing_instructions, _signature) = match sign(signable, &signing_params.into()) {
                Ok(output) => output.into_parts(),
                Err(e) => {
                    tracing::error!(error = %e, "passthrough: failed to sign request");
                    let s3err = S3Error::internal_error("An internal error occurred.", request_id);
                    return s3err.to_response();
                }
            };

            // Apply signing instructions (adds Authorization, x-amz-date, etc.).
            signing_instructions.apply_to_request_http1x(&mut signable_request);

            let mut req_builder = state
                .http_client
                .request(reqwest_method.clone(), &upstream_url);
            for (name, value) in signable_request.headers() {
                req_builder = req_builder.header(name, value);
            }
            // Bytes clone is O(1) (reference-counted), safe for retries.
            if !body_bytes.is_empty() {
                req_builder = req_builder.body(body_bytes.clone());
            }

            match req_builder.send().await {
                Ok(r) => {
                    // Retry on retryable status codes for idempotent methods.
                    let status = r.status().as_u16();
                    if is_idempotent
                        && attempt < max_attempts
                        && matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
                    {
                        let delay = base_backoff_ms
                            .saturating_mul(2u64.saturating_pow(attempt - 1))
                            .min(30_000);
                        tracing::warn!(
                            status,
                            attempt,
                            max_attempts,
                            delay_ms = delay,
                            "passthrough: retrying idempotent request on retryable status"
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        continue;
                    }
                    resp = Some(r);
                    break;
                }
                Err(e) => {
                    let e = e.without_url();
                    if attempt < max_attempts {
                        let delay = base_backoff_ms
                            .saturating_mul(2u64.saturating_pow(attempt - 1))
                            .min(30_000);
                        tracing::warn!(
                            error = %e,
                            attempt,
                            max_attempts,
                            delay_ms = delay,
                            "passthrough: retrying idempotent request"
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    }
                    last_err = Some(e);
                }
            }
        }

        match resp {
            Some(r) => r,
            None => {
                let e = last_err.unwrap();
                tracing::error!(error = %e, "passthrough: upstream request failed after {max_attempts} attempts");
                let proxy_err = if e.is_timeout() {
                    crate::error::ProxyError::Timeout {
                        operation: "passthrough".into(),
                    }
                } else {
                    crate::error::ProxyError::Backend {
                        source: format!("{e}").into(),
                        operation: "passthrough".into(),
                    }
                };
                let mut response =
                    S3Error::from_proxy_error(&proxy_err, request_id, None).to_response();
                if e.is_connect() && !e.is_timeout() {
                    response.extensions_mut().insert(Delivery::NotSent);
                }
                return response;
            }
        }
    } else {
        // -- Streaming path (unsigned payload, non-retryable) --
        let stream_body = stream_body.expect("stream_body must be Some when body_bytes is None");

        // Parse the inbound Content-Length once. Missing / non-UTF-8 /
        // non-numeric values fall through to None and are handled by the
        // Limited backstop further down.
        let content_length_n: Option<u64> = original_headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        // Preflight: reject oversized requests BEFORE constructing the
        // upstream request or initiating send. Without this check (see #47)
        // the Limited wrapper would only fire once `req_builder.send()`
        // started reading the body — by then the response headers may
        // already be in flight, and clients see a torn / inconsistent
        // EntityTooLarge. The Limited wrapper below still backstops the
        // missing / invalid / lying Content-Length cases.
        if let Some(n) = content_length_n
            && n > state.config.max_request_body_bytes
        {
            let s3err = S3Error::entity_too_large(
                "request body exceeded the configured size limit",
                request_id,
            );
            return s3err.to_response();
        }

        let signing_params = match SigningParams::builder()
            .identity(&identity)
            .region(&state.config.backend_region)
            .name("s3")
            .time(now())
            .settings(signing_settings.clone())
            .build()
        {
            Ok(params) => params,
            Err(e) => {
                tracing::error!(error = %e, "passthrough: failed to build signing params");
                let s3err = S3Error::internal_error("An internal error occurred.", request_id);
                return s3err.to_response();
            }
        };

        let mut sign_req_builder = http::Request::builder().method(method).uri(&upstream_url);
        for (name, value) in &base_headers {
            sign_req_builder = sign_req_builder.header(name, value);
        }
        let mut signable_request = match sign_req_builder.body(()) {
            Ok(req) => req,
            Err(e) => {
                tracing::error!(error = %e, "passthrough: failed to build signable request");
                let s3err = S3Error::internal_error("An internal error occurred.", request_id);
                return s3err.to_response();
            }
        };

        let signable = match SignableRequest::new(
            signable_request.method().as_str(),
            signable_request.uri().to_string(),
            signable_request.headers().iter().map(|(k, v)| {
                (
                    k.as_str(),
                    std::str::from_utf8(v.as_bytes()).expect("validated UTF-8"),
                )
            }),
            SignableBody::UnsignedPayload,
        ) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "passthrough: failed to create signable request");
                let s3err = S3Error::internal_error("An internal error occurred.", request_id);
                return s3err.to_response();
            }
        };

        let (signing_instructions, _signature) = match sign(signable, &signing_params.into()) {
            Ok(output) => output.into_parts(),
            Err(e) => {
                tracing::error!(error = %e, "passthrough: failed to sign request");
                let s3err = S3Error::internal_error("An internal error occurred.", request_id);
                return s3err.to_response();
            }
        };

        signing_instructions.apply_to_request_http1x(&mut signable_request);

        let mut req_builder = state.http_client.request(reqwest_method, &upstream_url);
        for (name, value) in signable_request.headers() {
            req_builder = req_builder.header(name, value);
        }
        // Forward Content-Length from the inbound request when present and
        // parseable. The allowlist excludes content-length from the
        // signed headers, and the buffered path lets reqwest compute the
        // header from the Bytes body — but on the streaming path,
        // `wrap_stream` produces a body of unknown length, so without an
        // explicit header reqwest would fall back to chunked transfer-
        // encoding. Some S3-compatible backends reject chunked PUTs.
        // Reuses content_length_n parsed above for the oversize preflight.
        if let Some(n) = content_length_n {
            req_builder = req_builder.header("content-length", n);
        }
        // Enforce max_request_body_bytes on the streaming path. The buffered
        // path gets this for free via `axum::body::to_bytes(.., max)`; here we
        // wrap the body so polling errors out once the limit is exceeded. The
        // resulting LengthLimitError surfaces through reqwest's Err chain and
        // is mapped to the same EntityTooLarge response below.
        let limited_body =
            http_body_util::Limited::new(stream_body, state.config.max_request_body_bytes as usize);
        req_builder = req_builder.body(reqwest::Body::wrap_stream(
            http_body_util::BodyExt::into_data_stream(limited_body),
        ));

        match req_builder.send().await {
            Ok(r) => r,
            Err(e) => {
                let e = e.without_url();
                tracing::error!(error = %e, "passthrough: streaming upstream request failed");
                if has_length_limit_error(&e) {
                    let s3err = S3Error::entity_too_large(
                        "request body exceeded the configured size limit",
                        request_id,
                    );
                    return s3err.to_response();
                }
                let proxy_err = if e.is_timeout() {
                    crate::error::ProxyError::Timeout {
                        operation: "passthrough".into(),
                    }
                } else {
                    crate::error::ProxyError::Backend {
                        source: format!("{e}").into(),
                        operation: "passthrough".into(),
                    }
                };
                let mut response =
                    S3Error::from_proxy_error(&proxy_err, request_id, None).to_response();
                if e.is_connect() && !e.is_timeout() {
                    response.extensions_mut().insert(Delivery::NotSent);
                }
                return response;
            }
        }
    };

    // 6. Forward the upstream response back to the client.
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();

    // Stream the response body.
    let body_stream = upstream_resp.bytes_stream();
    let axum_body = Body::from_stream(body_stream);

    let mut response = Response::builder()
        .status(status.as_u16())
        .extension(Delivery::Response(status.as_u16()));

    // Copy upstream response headers, stripping hop-by-hop headers that
    // pertain to the proxy-to-backend connection, not the client connection.
    let resp_connection_nominated = collect_connection_nominated(&resp_headers);
    for (name, value) in &resp_headers {
        let name_lower = name.as_str();
        if HOP_BY_HOP_HEADERS.contains(&name_lower)
            || resp_connection_nominated
                .iter()
                .any(|h| h.as_str() == name_lower)
        {
            continue;
        }
        response = response.header(name, value);
    }

    // Add our proxy headers (without overwriting upstream headers).
    let common = common_headers(request_id);
    for (k, v) in common.iter() {
        // Only add if not already present from upstream.
        if !resp_headers.contains_key(k) {
            response = response.header(k, v);
        }
    }

    response.body(axum_body).unwrap_or_else(|e| {
        tracing::error!(error = %e, "passthrough: failed to build response");
        S3Error::internal_error("failed to build response", request_id).to_response()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::SingleFlight;
    use crate::cache::policy::CachePolicy;
    use crate::config::{AuthMode, Config};
    use crate::handlers::AppState;
    use crate::handlers::test_utils::*;

    use axum::body::Body;
    use axum::routing::any;
    use http::HeaderMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    /// State shared with the mock upstream server.
    struct MockUpstream {
        /// (method, uri, headers, body) for each request received.
        requests: tokio::sync::Mutex<Vec<(String, String, HeaderMap, bytes::Bytes)>>,
        /// Status code the mock will return. Can be mutated between calls.
        response_status: AtomicU32,
        /// How many times the mock handler has completed body read and
        /// finished handling. Existing tests assert on this counter.
        call_count: AtomicU32,
        /// How many times the mock handler has been entered (before body
        /// read). Use this to detect that the upstream was contacted even
        /// when the body send fails partway through.
        received_count: AtomicU32,
        /// Fixed response headers to include.
        response_headers: tokio::sync::Mutex<Vec<(String, String)>>,
    }

    impl MockUpstream {
        fn new(status: u16) -> Arc<Self> {
            Arc::new(Self {
                requests: tokio::sync::Mutex::new(Vec::new()),
                response_status: AtomicU32::new(status as u32),
                call_count: AtomicU32::new(0),
                received_count: AtomicU32::new(0),
                response_headers: tokio::sync::Mutex::new(Vec::new()),
            })
        }
    }

    /// Spin up the mock upstream HTTP server and return its base URL.
    async fn start_mock_upstream(mock: Arc<MockUpstream>) -> String {
        let app = axum::Router::new()
            .route("/{*path}", any(mock_handler))
            .route("/", any(mock_handler))
            .with_state(mock);
        start_upstream(app).await
    }

    async fn start_upstream(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{}", addr)
    }

    async fn mock_handler(
        axum::extract::State(state): axum::extract::State<Arc<MockUpstream>>,
        req: http::Request<Body>,
    ) -> http::Response<Body> {
        // Increment received_count BEFORE body read so callers can detect
        // that the upstream was contacted even when the body stream errors
        // out mid-flight (e.g. Limited wrapper hits its cap).
        state.received_count.fetch_add(1, Ordering::SeqCst);
        let method = req.method().to_string();
        let uri = req.uri().to_string();
        let headers = req.headers().clone();
        let body_bytes = axum::body::to_bytes(req.into_body(), 64 * 1024 * 1024)
            .await
            .unwrap_or_default();
        state
            .requests
            .lock()
            .await
            .push((method, uri, headers, body_bytes));
        let count = state.call_count.fetch_add(1, Ordering::SeqCst);

        let status = state.response_status.load(Ordering::SeqCst);
        let resp_headers = state.response_headers.lock().await;

        let mut builder = http::Response::builder().status(status as u16);
        for (k, v) in resp_headers.iter() {
            builder = builder.header(k.as_str(), v.as_str());
        }
        // Include the call count in a custom header for test inspection.
        builder = builder.header("x-mock-call-count", (count + 1).to_string());
        builder.body(Body::from("mock response")).unwrap()
    }

    fn test_config_for_passthrough(endpoint: &str) -> Config {
        Config {
            s3_listen_addr: "0.0.0.0:8080".to_string(),
            admin_listen_addr: "0.0.0.0:9090".to_string(),
            frontend_bucket: "test-frontend".to_string(),
            frontend_virtual_host_suffix: None,
            auth_mode: AuthMode::TrustedInternal,
            allowed_frontend_keys: vec![],
            backend_endpoint: endpoint.to_string(),
            backend_region: "us-east-1".to_string(),
            backend_bucket: "test-backend".to_string(),
            backend_access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            backend_secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            backend_use_path_style: true,
            backend_allow_http: true,
            cache_dir: std::path::PathBuf::from("/tmp/test-cache"),
            cache_max_bytes: 1024 * 1024,
            cache_max_object_bytes: 512 * 1024,
            cacheable_prefixes: vec![],
            cache_serve_stale_on_error: false,
            cache_eviction_interval_secs: 300,
            get_max_attempts: 1,
            head_max_attempts: 1,
            list_max_attempts: 1,
            put_max_attempts: 1,
            delete_max_attempts: 1,
            retry_base_backoff_ms: 1, // tiny backoff for fast tests
            upstream_connect_timeout_ms: 5000,
            upstream_request_timeout_ms: 30000,
            max_request_body_bytes: 268_435_456,
            passthrough_unsigned_payload: false,
            inbound_auth_verify_signatures: false,
            inbound_credentials_path: None,
            inbound_auth_max_skew_secs: 900,
        }
    }

    fn build_passthrough_state(config: Config) -> Arc<AppState<MockBackend, MockCache>> {
        let cache = MockCache::new();
        Arc::new(AppState {
            backend: Arc::new(MockBackend::new()),
            cache: Arc::new(cache),
            singleflight: Arc::new(SingleFlight::new()),
            auth: Arc::new(MockAuth::allow_all()),
            inbound_sigv4: None,
            policy: CachePolicy::new(
                config.cacheable_prefixes.clone(),
                config.cache_max_object_bytes,
            ),
            frontend_bucket: Arc::from(config.frontend_bucket.as_str()),
            backend_bucket: Arc::from(config.backend_bucket.as_str()),
            http_client: reqwest::Client::new(),
            config: Arc::new(config),
        })
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn logs_copy_refusals_and_backend_status_without_keys_or_query_values() {
        use crate::handlers::handle_s3_request;
        use axum::extract::State;
        let mock = MockUpstream::new(409);
        let state = build_passthrough_state(test_config_for_passthrough(
            &start_mock_upstream(mock.clone()).await,
        ));
        for query in ["", "?partNumber=3&uploadId=opaque-upload-value"] {
            let req = http::Request::put(format!("/test-frontend/destination-private{query}"))
                .header(
                    "x-amz-copy-source",
                    "%2Fsource-bucket%2Fsource-private?versionId=private-version",
                )
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                handle_s3_request(State(state.clone()), req).await.status(),
                403
            );
        }
        assert_eq!(mock.received_count.load(Ordering::SeqCst), 0);
        let req =
            http::Request::get("/test-frontend/destination-private?acl&versionId=private-version")
                .body(Body::empty())
                .unwrap();
        assert_eq!(handle_s3_request(State(state), req).await.status(), 409);
        for field in [
            "CopyObject",
            "UploadPartCopy",
            "source-bucket",
            "copy_source=true",
            "partNumber",
            "uploadId",
            "acl",
            "versionId",
            "backend_status=409",
        ] {
            assert!(logs_contain(field), "missing {field}");
        }
        for secret in [
            "destination-private",
            "source-private",
            "private-version",
            "opaque-upload-value",
        ] {
            assert!(!logs_contain(secret));
        }
    }

    // ---- URL construction (path-style) ----
    #[tokio::test]
    async fn test_url_construction_path_style() {
        let mock = MockUpstream::new(200);
        let addr = start_mock_upstream(mock.clone()).await;

        let config = test_config_for_passthrough(&addr);
        let state = build_passthrough_state(config);

        let headers = HeaderMap::new();
        let _resp = handle_passthrough(
            &state,
            "GET",
            "/test-backend/key",
            Some("list-type=2"),
            &headers,
            Body::empty(),
            "req-1",
        )
        .await;

        let reqs = mock.requests.lock().await;
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].1, "/test-backend/key?list-type=2");
    }

    #[tokio::test]
    async fn dispatch_checks_bucket_and_destination() {
        use crate::handlers::handle_s3_request;
        use axum::extract::State;
        for backend in ["windmill-cache", "windmill-cache-us"] {
            for path_style in [true, false] {
                let mock = MockUpstream::new(200);
                let addr = start_mock_upstream(mock.clone()).await;
                let socket: std::net::SocketAddr =
                    addr.strip_prefix("http://").unwrap().parse().unwrap();
                let mut config =
                    test_config_for_passthrough(&format!("http://storage.test:{}", socket.port()));
                config.backend_use_path_style = path_style;
                config.frontend_bucket = "windmill-cache".into();
                config.backend_bucket = backend.into();
                let host = if path_style {
                    "storage.test".into()
                } else {
                    format!("{backend}.storage.test")
                };
                let mut state = build_passthrough_state(config);
                Arc::get_mut(&mut state).unwrap().http_client = reqwest::Client::builder()
                    .no_proxy()
                    .resolve(&host, socket)
                    .build()
                    .unwrap();
                for req in [
                    http::Request::get("/wrong/key?acl"),
                    http::Request::get("/windmill%2Dcache/key?acl"),
                    http::Request::get("//key?acl"),
                    http::Request::get("/windmill-cache-extra/key?acl"),
                    http::Request::put("/windmill-cache/key")
                        .header("x-amz-copy-source", "/other/src"),
                    http::Request::post("/windmill-cache/key?delete"),
                    http::Request::post("/windmill-cache//?%64elete"),
                ] {
                    assert!(
                        handle_s3_request(State(state.clone()), req.body(Body::empty()).unwrap())
                            .await
                            .status()
                            .is_client_error()
                    );
                }
                assert_eq!(mock.received_count.load(Ordering::SeqCst), 0);
                let req = http::Request::get("/windmill-cache/key?acl")
                    .header("host", "frontend.test")
                    .body(Body::empty())
                    .unwrap();
                assert_eq!(handle_s3_request(State(state), req).await.status(), 200);
                let seen = mock.requests.lock().await;
                assert_eq!(seen.len(), 1);
                assert_eq!(seen[0].2["host"], format!("{host}:{}", socket.port()));
                assert_eq!(
                    seen[0].1,
                    if path_style {
                        format!("/{backend}/key?acl")
                    } else {
                        "/key?acl".into()
                    }
                );
            }
        }
    }

    // ---- Header stripping: auth/hop-by-hop headers not forwarded to upstream ----
    #[tokio::test]
    async fn test_header_stripping_on_upstream_request() {
        let mock = MockUpstream::new(200);
        let addr = start_mock_upstream(mock.clone()).await;

        let config = test_config_for_passthrough(&addr);
        let state = build_passthrough_state(config);

        let mut headers = HeaderMap::new();
        headers.insert("authorization", "AWS4-HMAC-SHA256 old".parse().unwrap());
        headers.insert("x-amz-date", "20250101T000000Z".parse().unwrap());
        headers.insert("x-amz-content-sha256", "UNSIGNED-PAYLOAD".parse().unwrap());
        headers.insert("host", "frontend.example.com".parse().unwrap());
        headers.insert("connection", "keep-alive, X-Amz-Meta-Hop".parse().unwrap());
        headers.insert("keep-alive", "timeout=5".parse().unwrap());
        headers.insert("transfer-encoding", "chunked".parse().unwrap());
        headers.insert("proxy-authorization", "Basic abc".parse().unwrap());
        headers.insert("x-amz-meta-hop", "should-be-stripped".parse().unwrap());
        headers.insert("x-custom-normal", "should-be-stripped".parse().unwrap());
        headers.insert("range", "bytes=0-9".parse().unwrap());

        let _resp = handle_passthrough(
            &state,
            "GET",
            "/test-backend/key",
            None,
            &headers,
            Body::empty(),
            "req-strip",
        )
        .await;

        let reqs = mock.requests.lock().await;
        assert_eq!(reqs.len(), 1);
        let upstream_headers = &reqs[0].2;

        // These must NOT appear in what the upstream receives.
        assert!(
            !upstream_headers.contains_key("x-amz-meta-hop"),
            "Connection must exclude even an allowlisted header"
        );
        assert!(
            !upstream_headers.contains_key("keep-alive"),
            "hop-by-hop header keep-alive should be stripped"
        );
        assert!(
            !upstream_headers.contains_key("transfer-encoding"),
            "hop-by-hop header transfer-encoding should be stripped"
        );
        assert!(
            !upstream_headers.contains_key("proxy-authorization"),
            "hop-by-hop header proxy-authorization should be stripped"
        );
        assert!(
            !upstream_headers.contains_key("connection"),
            "hop-by-hop header connection should be stripped"
        );

        assert!(!upstream_headers.contains_key("x-custom-normal"));
        assert_eq!(upstream_headers["range"], "bytes=0-9");
    }

    fn assert_wire_headers(headers: &HeaderMap, expected_signed: &str) {
        let auth = headers["authorization"].to_str().unwrap();
        let signed = auth
            .split_once("SignedHeaders=")
            .unwrap()
            .1
            .split_once(',')
            .unwrap()
            .0;
        assert_eq!(signed, expected_signed);
        for name in signed.split(';') {
            assert!(headers.contains_key(name), "missing {name}");
        }
        // reqwest supplies its own Accept and manages body framing.
        for name in headers.keys() {
            assert!(
                matches!(name.as_str(), "authorization" | "accept" | "content-length")
                    || signed.split(';').any(|s| s == name.as_str()),
                "unexpected unsigned header: {name}"
            );
        }
        assert_eq!(headers["accept"], "*/*");
    }

    #[tokio::test]
    async fn range_get_signs_origin_and_returns_backend_cors_header() {
        let origin = "https://app.example";
        let mock = MockUpstream::new(206);
        mock.response_headers
            .lock()
            .await
            .push(("access-control-allow-origin".into(), origin.into()));
        let addr = start_mock_upstream(mock.clone()).await;
        let state = build_passthrough_state(test_config_for_passthrough(&addr));
        let req = http::Request::get("/test-frontend/prefix/object")
            .header("origin", origin)
            .header("range", "bytes=0-1")
            .body(Body::empty())
            .unwrap();

        let response = crate::handlers::handle_s3_request(axum::extract::State(state), req).await;
        let (_, _, headers, _) = mock.requests.lock().await.pop().unwrap();
        assert_eq!(headers["origin"], origin);
        assert_eq!(headers["range"], "bytes=0-1");
        assert_wire_headers(
            &headers,
            "host;origin;range;x-amz-content-sha256;x-amz-date",
        );
        assert_eq!(response.status(), 206);
        assert_eq!(response.headers()["access-control-allow-origin"], origin);
    }

    #[tokio::test]
    async fn range_get_signs_if_range_and_preserves_full_or_partial_response() {
        use http::StatusCode;

        let (tx, mut received) = tokio::sync::mpsc::unbounded_channel();
        let app = axum::Router::new().route(
            "/test-backend/object",
            axum::routing::get(move |headers: HeaderMap| async move {
                // A missing validator makes the range unconditional.
                let partial = headers.contains_key("range")
                    && headers.get("if-range").is_none_or(|v| v == "\"new\"");
                tx.send(headers).unwrap();
                if partial {
                    (StatusCode::PARTIAL_CONTENT, "OBJECT")
                } else {
                    (StatusCode::OK, "NEW-OBJECT")
                }
            }),
        );
        let addr = start_upstream(app).await;
        let state = build_passthrough_state(test_config_for_passthrough(&addr));
        for (validator, status, expected) in [
            ("\"old\"", StatusCode::OK, "NEW-OBJECT"),
            ("\"new\"", StatusCode::PARTIAL_CONTENT, "OBJECT"),
        ] {
            let req = http::Request::get("/test-frontend/object")
                .header("range", "bytes=4-")
                .header("if-range", validator)
                .body(Body::empty())
                .unwrap();
            let response =
                crate::handlers::handle_s3_request(axum::extract::State(state.clone()), req).await;
            assert_eq!(response.status(), status);
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            assert_eq!(body, expected);

            let headers = received.try_recv().unwrap();
            assert_eq!(headers["range"], "bytes=4-");
            assert_eq!(headers["if-range"], validator);
            assert_wire_headers(
                &headers,
                "host;if-range;range;x-amz-content-sha256;x-amz-date",
            );
        }
    }

    #[tokio::test]
    async fn conditional_writes_reject_connection_nominated_preconditions() {
        let mock = MockUpstream::new(200);
        let addr = start_mock_upstream(mock.clone()).await;
        let state = build_passthrough_state(test_config_for_passthrough(&addr));
        for (method, name, value) in [
            ("PUT", "If-None-Match", "*"),
            ("PUT", "If-Match", "\"etag\""),
            ("DELETE", "x-amz-if-match-size", "42"),
        ] {
            let req = http::Request::builder()
                .method(method)
                .uri("/test-frontend/key")
                .header(name, value)
                .header("connection", format!("keep-alive, {name}"))
                .body(Body::empty())
                .unwrap();
            let response =
                crate::handlers::handle_s3_request(axum::extract::State(state.clone()), req).await;
            assert_eq!(response.status(), 400);
        }
        assert_eq!(mock.received_count.load(Ordering::SeqCst), 0);
        assert_eq!(state.backend.total_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn passthrough_signs_write_and_multipart_modifiers() {
        use crate::handlers::modifiers::{MULTIPART_CHECKSUM_HEADERS, WRITE_MODIFYING_BASE};

        let mock = MockUpstream::new(200);
        let addr = start_mock_upstream(mock.clone()).await;
        let state = build_passthrough_state(test_config_for_passthrough(&addr));
        let mut headers = HeaderMap::new();
        let mut expected = WRITE_MODIFYING_BASE.to_vec();
        expected.extend_from_slice(MULTIPART_CHECKSUM_HEADERS);
        expected.extend([
            "x-amz-checksum-mode",
            "x-amz-source-expected-bucket-owner",
            "x-amz-copy-source-server-side-encryption-customer-key",
            "x-amz-copy-source-server-side-encryption-customer-key-md5",
            "x-amz-copy-source-server-side-encryption-customer-algorithm",
            "x-amz-meta-key",
        ]);
        for &name in &expected {
            headers.insert(name, "value".parse().unwrap());
        }
        let response = handle_passthrough(
            &state,
            "PUT",
            "/test-backend/key",
            None,
            &headers,
            Body::empty(),
            "modifiers",
        )
        .await;
        assert_eq!(response.status(), 200);
        let (_, _, wire, _) = mock.requests.lock().await.pop().unwrap();
        for &name in &expected {
            assert_eq!(wire[name], "value");
        }
        expected.extend(["host", "x-amz-content-sha256", "x-amz-date"]);
        expected.sort_unstable();
        assert_wire_headers(&wire, &expected.join(";"));
    }

    #[tokio::test]
    async fn conditional_sdk_put_signs_only_s3_headers() {
        let mock = MockUpstream::new(200);
        let addr = start_mock_upstream(mock.clone()).await;
        for unsigned in [false, true] {
            let mut cfg = test_config_for_passthrough(&addr);
            cfg.passthrough_unsigned_payload = unsigned;
            let state = build_passthrough_state(cfg);
            // @aws-sdk/client-s3 3.1093.0 on Bun, plus transport and unknown fields.
            let req = http::Request::put("/test-frontend/key?x-id=PutObject")
                .header("host", "frontend.test")
                .header("content-length", "4")
                .header("content-type", "application/octet-stream")
                .header("if-none-match", "*")
                .header("connection", "x-amz-meta-if-present")
                .header("x-amz-meta-if-present", "hop-by-hop")
                .header("x-amz-checksum-crc32", "2H9+DA==")
                .header("x-amz-sdk-checksum-algorithm", "CRC32")
                .header(
                    "amz-sdk-invocation-id",
                    "8afeed86-351f-4056-ab01-7b15a3207e4d",
                )
                .header("amz-sdk-request", "attempt=1; max=3")
                .header("user-agent", "aws-sdk-js/3.1092.0 ua/2.1")
                .header("x-amz-user-agent", "aws-sdk-js/3.1092.0")
                .header("accept", "application/xml")
                .header("accept-encoding", "gzip")
                .header("expect", "100-continue")
                .header("x-amz-security-token", "client-token")
                .header("x-amz-unknown", "unknown")
                .body(Body::from("test"))
                .unwrap();
            let response =
                crate::handlers::handle_s3_request(axum::extract::State(state), req).await;
            assert_eq!(response.status(), 200);
            let (_, uri, headers, body) = mock.requests.lock().await.pop().unwrap();
            assert_eq!(uri, "/test-backend/key?x-id=PutObject");
            assert_eq!(body, "test");
            assert_eq!(headers["if-none-match"], "*");
            assert_eq!(headers["x-amz-checksum-crc32"], "2H9+DA==");
            assert_wire_headers(
                &headers,
                "content-type;host;if-none-match;x-amz-checksum-crc32;x-amz-content-sha256;x-amz-date;x-amz-sdk-checksum-algorithm",
            );
        }
    }

    // ---- SigV4 headers added to upstream request ----
    #[tokio::test]
    async fn test_sigv4_headers_added() {
        let mock = MockUpstream::new(200);
        let addr = start_mock_upstream(mock.clone()).await;

        let config = test_config_for_passthrough(&addr);
        let state = build_passthrough_state(config);

        let headers = HeaderMap::new();
        let _resp = handle_passthrough(
            &state,
            "GET",
            "/test-backend/key",
            None,
            &headers,
            Body::empty(),
            "req-sig",
        )
        .await;

        let reqs = mock.requests.lock().await;
        assert_eq!(reqs.len(), 1);
        let upstream_headers = &reqs[0].2;

        let auth = upstream_headers
            .get("authorization")
            .expect("authorization header must be present")
            .to_str()
            .unwrap();
        assert!(
            auth.starts_with("AWS4-HMAC-SHA256"),
            "authorization should start with AWS4-HMAC-SHA256, got: {auth}"
        );

        assert!(
            upstream_headers.contains_key("x-amz-date"),
            "x-amz-date header must be present"
        );
        assert!(
            upstream_headers.contains_key("x-amz-content-sha256"),
            "x-amz-content-sha256 header must be present"
        );
    }

    // ---- Response hop-by-hop header stripping ----
    #[tokio::test]
    async fn test_response_hop_by_hop_stripping() {
        let mock = MockUpstream::new(200);
        {
            let mut rh = mock.response_headers.lock().await;
            // Note: we do NOT set transfer-encoding manually because hyper
            // manages HTTP framing headers itself; manually setting it creates
            // a malformed response. The passthrough handler still strips
            // transfer-encoding from whatever reqwest reports in the response.
            rh.push(("connection".to_string(), "keep-alive".to_string()));
            rh.push(("keep-alive".to_string(), "timeout=5".to_string()));
            rh.push(("content-type".to_string(), "application/xml".to_string()));
            rh.push(("etag".to_string(), "\"abc123\"".to_string()));
            rh.push(("x-amz-version-id".to_string(), "v1".to_string()));
        }
        let addr = start_mock_upstream(mock.clone()).await;

        let config = test_config_for_passthrough(&addr);
        let state = build_passthrough_state(config);

        let headers = HeaderMap::new();
        let resp = handle_passthrough(
            &state,
            "GET",
            "/test-backend/key",
            None,
            &headers,
            Body::empty(),
            "req-resp-hop",
        )
        .await;

        // Hop-by-hop headers should NOT be in the response.
        assert!(
            !resp.headers().contains_key("transfer-encoding"),
            "transfer-encoding should be stripped from response"
        );
        assert!(
            !resp.headers().contains_key("keep-alive"),
            "keep-alive should be stripped from response"
        );
        assert!(
            !resp.headers().contains_key("connection"),
            "connection should be stripped from response"
        );

        // Normal headers SHOULD be in the response.
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/xml"
        );
        assert_eq!(resp.headers().get("etag").unwrap(), "\"abc123\"");
        assert_eq!(resp.headers().get("x-amz-version-id").unwrap(), "v1");
    }

    // ---- Retry on 503 for GET ----
    #[tokio::test]
    async fn test_retry_on_503_for_get() {
        let call_count = Arc::new(AtomicU32::new(0));
        let call_count_clone = call_count.clone();

        // Custom handler that returns 503 twice then 200.
        let app = axum::Router::new().route(
            "/{*path}",
            any(move |_req: http::Request<Body>| {
                let cc = call_count_clone.clone();
                async move {
                    let count = cc.fetch_add(1, Ordering::SeqCst);
                    let status = if count < 2 { 503u16 } else { 200u16 };
                    http::Response::builder()
                        .status(status)
                        .body(Body::from("ok"))
                        .unwrap()
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut config = test_config_for_passthrough(&format!("http://{}", addr));
        config.get_max_attempts = 3;

        let state = build_passthrough_state(config);
        let headers = HeaderMap::new();

        let resp = handle_passthrough(
            &state,
            "GET",
            "/test-backend/key",
            None,
            &headers,
            Body::empty(),
            "req-retry",
        )
        .await;

        assert_eq!(resp.status(), 200);
        assert_eq!(call_count.load(Ordering::SeqCst), 3);
    }

    // ---- No retry for POST on 503 ----
    #[tokio::test]
    async fn test_no_retry_for_post_on_503() {
        let call_count = Arc::new(AtomicU32::new(0));
        let call_count_clone = call_count.clone();

        let app = axum::Router::new().route(
            "/{*path}",
            any(move |_req: http::Request<Body>| {
                let cc = call_count_clone.clone();
                async move {
                    cc.fetch_add(1, Ordering::SeqCst);
                    http::Response::builder()
                        .status(503u16)
                        .body(Body::from("service unavailable"))
                        .unwrap()
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut config = test_config_for_passthrough(&format!("http://{}", addr));
        config.get_max_attempts = 3; // would retry for GET, but not POST

        let state = build_passthrough_state(config);
        let headers = HeaderMap::new();

        let resp = handle_passthrough(
            &state,
            "POST",
            "/test-backend/key",
            None,
            &headers,
            Body::empty(),
            "req-no-retry",
        )
        .await;

        assert_eq!(resp.status(), 503);
        assert_eq!(
            call_count.load(Ordering::SeqCst),
            1,
            "POST should not retry"
        );
    }

    // ---- Retry re-signs with fresh timestamp ----
    #[tokio::test]
    async fn test_retry_resigns_with_fresh_timestamp() {
        // Custom handler: 503 on first call, 200 on second. Records headers.
        let call_count = Arc::new(AtomicU32::new(0));
        let call_count_clone = call_count.clone();
        let requests_for_handler: Arc<tokio::sync::Mutex<Vec<(String, String, HeaderMap)>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let requests_clone = requests_for_handler.clone();

        let app = axum::Router::new().route(
            "/{*path}",
            any(move |req: http::Request<Body>| {
                let cc = call_count_clone.clone();
                let reqs = requests_clone.clone();
                async move {
                    let method = req.method().to_string();
                    let uri = req.uri().to_string();
                    let headers = req.headers().clone();
                    reqs.lock().await.push((method, uri, headers));

                    let count = cc.fetch_add(1, Ordering::SeqCst);
                    let status = if count == 0 { 503u16 } else { 200u16 };
                    http::Response::builder()
                        .status(status)
                        .body(Body::from("ok"))
                        .unwrap()
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut config = test_config_for_passthrough(&format!("http://{}", addr));
        config.get_max_attempts = 2;
        config.retry_base_backoff_ms = 1; // minimal backoff for test speed

        let state = build_passthrough_state(config);
        let headers = HeaderMap::new();

        // Inject a deterministic clock that advances by 2 seconds between
        // calls, guaranteeing each retry's signing timestamp lands in a
        // different SigV4 second. Without this, both attempts could share a
        // wall-clock second and produce identical Authorization/x-amz-date,
        // letting the test pass even if production reverted to one-time
        // pre-loop signing.
        let base_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let clock_calls = Arc::new(std::sync::Mutex::new(0u32));
        let clock = {
            let clock_calls = clock_calls.clone();
            move || {
                let mut n = clock_calls.lock().unwrap();
                let t = base_time + Duration::from_secs(u64::from(*n) * 2);
                *n += 1;
                t
            }
        };

        let resp = send_signed(
            &state,
            "GET",
            "/test-backend/key",
            None,
            &headers,
            Body::empty(),
            "req-resign",
            None,
            clock,
        )
        .await;

        assert_eq!(resp.status(), 200);
        assert_eq!(
            call_count.load(Ordering::SeqCst),
            2,
            "should have made 2 attempts"
        );

        let reqs = requests_for_handler.lock().await;
        assert_eq!(reqs.len(), 2, "mock should have recorded 2 requests");

        // Both requests must have authorization and x-amz-date headers.
        for (i, (_method, _uri, hdrs)) in reqs.iter().enumerate() {
            let auth = hdrs
                .get("authorization")
                .unwrap_or_else(|| {
                    panic!("attempt {}: authorization header must be present", i + 1)
                })
                .to_str()
                .unwrap();
            assert!(
                auth.starts_with("AWS4-HMAC-SHA256"),
                "attempt {}: authorization should start with AWS4-HMAC-SHA256, got: {auth}",
                i + 1
            );
            assert!(
                hdrs.contains_key("x-amz-date"),
                "attempt {}: x-amz-date header must be present",
                i + 1
            );
        }

        // Verify both have valid x-amz-date format (YYYYMMDDTHHMMSSZ).
        let date1 = reqs[0].2.get("x-amz-date").unwrap().to_str().unwrap();
        let date2 = reqs[1].2.get("x-amz-date").unwrap().to_str().unwrap();
        assert_eq!(date1.len(), 16, "x-amz-date should be 16 chars: {date1}");
        assert_eq!(date2.len(), 16, "x-amz-date should be 16 chars: {date2}");
        assert!(
            date1.ends_with('Z'),
            "x-amz-date should end with Z: {date1}"
        );
        assert!(
            date2.ends_with('Z'),
            "x-amz-date should end with Z: {date2}"
        );

        let auth1 = reqs[0].2.get("authorization").unwrap().to_str().unwrap();
        let auth2 = reqs[1].2.get("authorization").unwrap().to_str().unwrap();
        assert!(
            auth1.contains("Credential="),
            "first auth missing Credential"
        );
        assert!(
            auth2.contains("Credential="),
            "second auth missing Credential"
        );
        assert!(auth1.contains("Signature="), "first auth missing Signature");
        assert!(
            auth2.contains("Signature="),
            "second auth missing Signature"
        );

        // The injected clock advances by 2s per call, so the two attempts
        // must produce distinct timestamps. If signing were lifted out of
        // the retry loop (the bug), both attempts would carry the SAME
        // x-amz-date and Signature.
        assert_ne!(date1, date2, "retry must be signed with a fresh x-amz-date");
        assert_ne!(
            auth1, auth2,
            "retry must be signed with a fresh Authorization signature"
        );
    }

    // ---- UNSIGNED-PAYLOAD header set for GET when enabled ----
    #[tokio::test]
    async fn test_unsigned_payload_header_set() {
        let mock = MockUpstream::new(200);
        let addr = start_mock_upstream(mock.clone()).await;

        let mut config = test_config_for_passthrough(&addr);
        config.passthrough_unsigned_payload = true;
        let state = build_passthrough_state(config);

        let headers = HeaderMap::new();
        let resp = handle_passthrough(
            &state,
            "GET",
            "/test-backend/key",
            None,
            &headers,
            Body::empty(),
            "req-unsigned",
        )
        .await;

        assert_eq!(resp.status(), 200);

        let reqs = mock.requests.lock().await;
        assert_eq!(reqs.len(), 1);
        let upstream_headers = &reqs[0].2;
        let sha_header = upstream_headers
            .get("x-amz-content-sha256")
            .expect("x-amz-content-sha256 header must be present")
            .to_str()
            .unwrap();
        assert_eq!(
            sha_header, "UNSIGNED-PAYLOAD",
            "expected UNSIGNED-PAYLOAD, got: {sha_header}"
        );
    }

    // ---- UNSIGNED-PAYLOAD streaming PUT ----
    #[tokio::test]
    async fn test_unsigned_payload_streaming_put() {
        let mock = MockUpstream::new(200);
        let addr = start_mock_upstream(mock.clone()).await;

        let mut config = test_config_for_passthrough(&addr);
        config.passthrough_unsigned_payload = true;
        let state = build_passthrough_state(config);

        let payload = b"hello streaming world";
        let headers = HeaderMap::new();
        let resp = handle_passthrough(
            &state,
            "PUT",
            "/test-backend/upload-key",
            None,
            &headers,
            Body::from(&payload[..]),
            "req-unsigned-put",
        )
        .await;

        assert_eq!(resp.status(), 200);

        let reqs = mock.requests.lock().await;
        assert_eq!(reqs.len(), 1);

        // Verify the upstream received the body.
        let upstream_body = &reqs[0].3;
        assert_eq!(
            upstream_body.as_ref(),
            payload,
            "upstream should receive the full body"
        );

        // Verify UNSIGNED-PAYLOAD header.
        let upstream_headers = &reqs[0].2;
        let sha_header = upstream_headers
            .get("x-amz-content-sha256")
            .expect("x-amz-content-sha256 header must be present")
            .to_str()
            .unwrap();
        assert_eq!(
            sha_header, "UNSIGNED-PAYLOAD",
            "expected UNSIGNED-PAYLOAD, got: {sha_header}"
        );
    }

    // ---- Streaming branch preserves Content-Length ----
    #[tokio::test]
    async fn test_unsigned_payload_streaming_preserves_content_length() {
        let mock = MockUpstream::new(200);
        let addr = start_mock_upstream(mock.clone()).await;

        let mut config = test_config_for_passthrough(&addr);
        config.passthrough_unsigned_payload = true;
        let state = build_passthrough_state(config);

        let payload = b"streaming-with-known-length";
        let len = payload.len();
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-length",
            http::HeaderValue::from_str(&len.to_string()).unwrap(),
        );

        let resp = handle_passthrough(
            &state,
            "PUT",
            "/test-backend/known-length-key",
            None,
            &headers,
            Body::from(&payload[..]),
            "req-cl-streaming",
        )
        .await;

        assert_eq!(resp.status(), 200);

        let reqs = mock.requests.lock().await;
        assert_eq!(reqs.len(), 1);
        let upstream_headers = &reqs[0].2;
        let upstream_cl = upstream_headers
            .get("content-length")
            .expect("upstream should receive content-length when set on inbound request")
            .to_str()
            .unwrap();
        assert_eq!(
            upstream_cl,
            len.to_string(),
            "upstream content-length should match inbound"
        );
        // And no chunked transfer-encoding when content-length is honored.
        assert!(
            upstream_headers.get("transfer-encoding").is_none(),
            "transfer-encoding should not be set when content-length is forwarded"
        );
    }

    // ---- Streaming branch enforces max_request_body_bytes ----
    #[tokio::test]
    async fn test_unsigned_payload_streaming_rejects_oversized_body() {
        let mock = MockUpstream::new(200);
        let addr = start_mock_upstream(mock.clone()).await;

        let mut config = test_config_for_passthrough(&addr);
        config.passthrough_unsigned_payload = true;
        // 16 byte cap; the payload below is 1024 bytes.
        config.max_request_body_bytes = 16;
        let state = build_passthrough_state(config);

        let payload = vec![b'A'; 1024];
        let headers = HeaderMap::new();
        let resp = handle_passthrough(
            &state,
            "PUT",
            "/test-backend/oversized-key",
            None,
            &headers,
            Body::from(payload),
            "req-oversized",
        )
        .await;

        // EntityTooLarge is mapped to HTTP 400 in S3Error::entity_too_large
        // (see src/s3/errors.rs); assert the status and that the response
        // body carries the EntityTooLarge code.
        assert_eq!(resp.status(), 400);
        let body_bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("response body should read");
        let body_str = std::str::from_utf8(&body_bytes).unwrap();
        assert!(
            body_str.contains("<Code>EntityTooLarge</Code>"),
            "expected EntityTooLarge in body, got: {body_str}"
        );
    }

    // ---- Streaming branch preflight: oversized Content-Length rejected before send (#47) ----
    #[tokio::test]
    async fn test_streaming_passthrough_rejects_oversized_content_length_before_send() {
        let mock = MockUpstream::new(200);
        let addr = start_mock_upstream(mock.clone()).await;

        let mut config = test_config_for_passthrough(&addr);
        config.passthrough_unsigned_payload = true;
        config.max_request_body_bytes = 16;
        let state = build_passthrough_state(config);

        // The declared Content-Length (32) exceeds the cap (16), but the
        // actual body (8 bytes) fits within the cap. If the preflight
        // regresses, the Limited backstop does NOT fire (body is under the
        // limit), so the request is forwarded to the upstream and the test
        // fails the no-backend-contact assertion below — regardless of what
        // status the upstream side then produces (typically a torn-body
        // backend error since CL=32 disagrees with the 8 bytes actually
        // sent). With the preflight active, we get 400 before any upstream
        // contact. This separation is what makes the test diagnose the bug
        // rather than aliasing onto the backstop's behavior.
        let payload = vec![b'A'; 8];
        let mut headers = HeaderMap::new();
        headers.insert("content-length", http::HeaderValue::from_static("32"));

        let resp = handle_passthrough(
            &state,
            "PUT",
            "/test-backend/oversized-cl-key",
            None,
            &headers,
            Body::from(payload),
            "req-cl-preflight",
        )
        .await;

        assert_eq!(
            resp.status(),
            400,
            "oversized Content-Length must be rejected with 400 EntityTooLarge"
        );

        // Crucial: the backend mock MUST NOT have been entered. The preflight
        // must reject before any upstream send. received_count increments at
        // the top of the mock handler (before body read), so it catches even
        // torn requests where the Limited backstop aborts mid-body. If this
        // assertion fires, the preflight check has regressed.
        assert_eq!(
            mock.received_count.load(Ordering::SeqCst),
            0,
            "preflight must reject before contacting upstream"
        );

        let body_bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("response body should read");
        let body_str = std::str::from_utf8(&body_bytes).unwrap();
        assert!(
            body_str.contains("<Code>EntityTooLarge</Code>"),
            "expected EntityTooLarge in body, got: {body_str}"
        );
    }

    // ---- Streaming branch: malformed Content-Length falls through to backstop ----
    #[tokio::test]
    async fn test_streaming_passthrough_proceeds_with_malformed_content_length() {
        let mock = MockUpstream::new(200);
        let addr = start_mock_upstream(mock.clone()).await;

        let mut config = test_config_for_passthrough(&addr);
        config.passthrough_unsigned_payload = true;
        let state = build_passthrough_state(config);

        // A non-numeric Content-Length must not cause the preflight to reject
        // with a bad-request shape — content_length_n parses to None and the
        // request proceeds, relying on the Limited backstop for the body.
        let payload = b"small";
        let mut headers = HeaderMap::new();
        headers.insert("content-length", http::HeaderValue::from_static("abc"));

        let resp = handle_passthrough(
            &state,
            "PUT",
            "/test-backend/malformed-cl-key",
            None,
            &headers,
            Body::from(&payload[..]),
            "req-cl-malformed",
        )
        .await;

        assert_eq!(
            resp.status(),
            200,
            "malformed Content-Length must not be treated as oversized"
        );
        assert_eq!(
            mock.call_count.load(Ordering::SeqCst),
            1,
            "upstream should be contacted when Content-Length is unparseable"
        );

        let reqs = mock.requests.lock().await;
        // The upstream must not receive the bogus inbound Content-Length —
        // parsing it returned None, so the forwarding branch skips it and
        // reqwest falls back to chunked transfer-encoding.
        assert!(
            reqs[0].2.get("content-length").is_none(),
            "upstream should not receive an unparseable Content-Length"
        );
    }

    #[tokio::test]
    async fn passthrough_bucket_guard() {
        let mock = MockUpstream::new(200);
        let state = build_passthrough_state(test_config_for_passthrough(
            &start_mock_upstream(mock.clone()).await,
        ));
        for path in [
            "/other/key",
            "/test-backend/../other/key",
            "/test-backend/%2e%2E/other/key",
        ] {
            assert_eq!(
                handle_passthrough(
                    &state,
                    "GET",
                    path,
                    None,
                    &HeaderMap::new(),
                    Body::empty(),
                    "guard"
                )
                .await
                .status(),
                403
            );
        }
        let req = http::Request::get("/test-frontend/key?acl")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            crate::handlers::handle_s3_request(axum::extract::State(state), req)
                .await
                .status(),
            200
        );
        let seen = mock.requests.lock().await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1, "/test-backend/key?acl");
    }
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn copy_virtual_host_signed_mapping() {
        use crate::auth::{credentials::StaticInboundCredentials, sigv4::SigV4Verifier};
        use crate::handlers::handle_s3_request;
        use axum::extract::State;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut cfg = test_config_for_passthrough(&format!("http://storage.test:{}", addr.port()));
        cfg.backend_use_path_style = false;
        cfg.frontend_virtual_host_suffix = Some("proxy.test".into());
        let file = tempfile::NamedTempFile::new().unwrap();
        let credentials = serde_json::json!({"version":1,"credentials":[{
            "access_key_id":cfg.backend_access_key_id,"secret_access_key":cfg.backend_secret_access_key
        }]});
        std::fs::write(file.path(), credentials.to_string()).unwrap();
        let verifier = Arc::new(SigV4Verifier::new(
            Arc::new(StaticInboundCredentials::load_from_file(file.path()).unwrap()),
            Duration::from_secs(60),
        ));
        let inbound = verifier.clone();
        let identity = Credentials::new(
            cfg.backend_access_key_id.clone(),
            cfg.backend_secret_access_key.clone(),
            None,
            None,
            "test",
        )
        .into();
        let app = axum::Router::new().fallback(move |req: http::Request<Body>| {
            let verifier = verifier.clone();
            async move {
                let (parts, body) = req.into_parts();
                assert_eq!(
                    parts.headers["host"],
                    format!("test-backend.storage.test:{}", addr.port())
                );
                assert_eq!(parts.uri.path(), "/private-dest%20obj");
                assert_eq!(
                    parts.headers["x-amz-copy-source"],
                    "/test-backend/private-source%3F%2B?versionId=v%2F1"
                );
                let bytes = axum::body::to_bytes(body, 1024).await.unwrap();
                if let Err(e) = verifier
                    .verify(&parts, "copy")
                    .and_then(|v| verifier.verify_payload_hash(&v, &bytes, "copy"))
                {
                    return e.to_response();
                }
                if let Some(q) = parts.uri.query() {
                    assert_eq!(q, "partNumber=3&uploadId=id%2B1");
                    assert_eq!(parts.headers["x-amz-copy-source-range"], "bytes=0-9");
                    assert_wire_headers(&parts.headers, "host;x-amz-content-sha256;x-amz-copy-source;x-amz-copy-source-range;x-amz-date");
                    Response::new(Body::from("<CopyPartResult/>"))
                } else {
                    assert_wire_headers(&parts.headers, "host;x-amz-content-sha256;x-amz-copy-source;x-amz-date");
                    Response::new(Body::from(
                        "<CopyObjectResult><ETag>ok</ETag></CopyObjectResult>",
                    ))
                }
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut state = build_passthrough_state(cfg);
        Arc::get_mut(&mut state).unwrap().inbound_sigv4 = Some(inbound);
        Arc::get_mut(&mut state).unwrap().http_client = reqwest::Client::builder()
            .no_proxy()
            .resolve("test-backend.storage.test", addr)
            .build()
            .unwrap();
        for part in [true, false] {
            let mut req = if part {
                http::Request::put(
                    "/private-dest%20obj?uploadId=id%2B1&partNumber=3&x-id=UploadPartCopy",
                )
                .header("x-amz-copy-source-range", "bytes=0-9")
            } else {
                http::Request::put("/private-dest%20obj?x-id=CopyObject")
            };
            req = req.header("host", "test-frontend.proxy.test").header(
                "x-amz-copy-source",
                "test-frontend/private-source%3F%2B?versionId=v%2F1",
            );
            let mut req = req
                .header("accept", "*/*")
                .header("amz-sdk-request", "attempt=1; max=3")
                .header(
                    "amz-sdk-invocation-id",
                    "85dda7a5-7971-40fe-bdd4-ed7e9f5b4b83",
                )
                .header("user-agent", "aws-sdk-js/3.1092.0 ua/2.1")
                .header("x-amz-user-agent", "aws-sdk-js/3.1092.0")
                .body(Body::empty())
                .unwrap();
            let uri = format!("http://test-frontend.proxy.test{}", req.uri());
            *req.uri_mut() = uri.parse().unwrap();
            let mut settings = SigningSettings::default();
            settings.percent_encoding_mode = aws_sigv4::http_request::PercentEncodingMode::Single;
            settings.payload_checksum_kind =
                aws_sigv4::http_request::PayloadChecksumKind::XAmzSha256;
            let params = SigningParams::builder()
                .identity(&identity)
                .region("us-east-1")
                .name("s3")
                .time(SystemTime::now())
                .settings(settings)
                .build()
                .unwrap()
                .into();
            let headers = req
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str(), v.to_str().unwrap()));
            let signable =
                SignableRequest::new("PUT", uri.as_str(), headers, SignableBody::Bytes(b""))
                    .unwrap();
            sign(signable, &params)
                .unwrap()
                .into_parts()
                .0
                .apply_to_request_http1x(&mut req);
            assert_eq!(
                handle_s3_request(State(state.clone()), req).await.status(),
                200
            );
        }
        for value in [
            "CopyObject",
            "UploadPartCopy",
            "test-frontend",
            "test-backend",
            "backend_status=",
        ] {
            assert!(logs_contain(value));
        }
        for value in ["private-source", "private-dest"] {
            assert!(!logs_contain(value));
        }
    }

    #[tokio::test]
    async fn delete_wire_signature() {
        use crate::auth::{credentials::StaticInboundCredentials, sigv4::SigV4Verifier};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg =
            test_config_for_passthrough(&format!("http://{}", listener.local_addr().unwrap()));
        let file = tempfile::NamedTempFile::new().unwrap();
        let credentials = serde_json::json!({
            "version":1,
            "credentials":[{"access_key_id":cfg.backend_access_key_id,
                            "secret_access_key":cfg.backend_secret_access_key}]
        });
        std::fs::write(file.path(), credentials.to_string()).unwrap();
        let verifier = Arc::new(SigV4Verifier::new(
            Arc::new(StaticInboundCredentials::load_from_file(file.path()).unwrap()),
            Duration::from_secs(60),
        ));
        let app = axum::Router::new().fallback(move |req: http::Request<Body>| {
            let verifier = verifier.clone();
            async move {
                let (parts, body) = req.into_parts();
                assert_eq!(parts.uri.path(), "/test-backend/");
                if parts.uri.query() == Some("delete=") {
                    assert_eq!(parts.headers["content-md5"], "pDq3KekH2d1MqrU+W3HRfQ==");
                    assert!(!parts.headers.contains_key("x-amz-checksum-crc32"));
                }
                let bytes = axum::body::to_bytes(body, 1024).await.unwrap();
                if let Err(e) = verifier
                    .verify(&parts, "wire")
                    .and_then(|v| verifier.verify_payload_hash(&v, &bytes, "wire"))
                {
                    return e.to_response();
                }
                Response::new(Body::empty())
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let state = build_passthrough_state(cfg.clone());
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?><Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Object><Key>a&amp;b</Key></Object><Quiet>true</Quiet></Delete>"#;
        let mut headers = http::HeaderMap::new();
        for (k, v) in [
            ("content-type", "application/xml"),
            ("content-length", "157"),
            ("connection", "keep-alive"),
            (
                "x-amz-content-sha256",
                "3ca74254905ce107863dcc13b45489b03060235c4930de98e97f2410e4b3aade",
            ),
            ("x-amz-sdk-checksum-algorithm", "CRC32"),
            ("x-amz-checksum-crc32", "1WJjgg=="),
            ("x-amz-user-agent", "aws-sdk-js/3.1092.0"),
            (
                "user-agent",
                "aws-sdk-js/3.1092.0 ua/2.1 os/darwin#27.4.0 lang/js md/nodejs#24.13.0 api/s3#3.1092.0 m/N,Z,b,U,E,e",
            ),
            (
                "amz-sdk-invocation-id",
                "41670737-96da-4bd6-873b-b884bcee2239",
            ),
            ("amz-sdk-request", "attempt=1; max=3"),
        ] {
            headers.insert(k, v.parse().unwrap());
        }
        for unsigned in [true, false] {
            let mut config = cfg.clone();
            config.passthrough_unsigned_payload = unsigned;
            let state = build_passthrough_state(config);
            let mut req = http::Request::post("/test-frontend/?delete")
                .body(Body::from(xml))
                .unwrap();
            *req.headers_mut() = headers.clone();
            assert_eq!(
                crate::handlers::handle_s3_request(axum::extract::State(state.clone()), req)
                    .await
                    .status(),
                200
            );
        }
        // Control with the SDK header set, then the regression: signing
        // first,café but dropping the second field on the wire caused 403.
        for extra in [false, true] {
            if extra {
                headers.insert("x-amz-meta-extra", "first".parse().unwrap());
                headers.append(
                    "x-amz-meta-extra",
                    http::HeaderValue::from_bytes("café".as_bytes()).unwrap(),
                );
            }
            let resp = handle_passthrough(
                &state,
                "POST",
                "/test-backend/",
                Some("delete"),
                &headers,
                Body::from(xml),
                "wire",
            )
            .await;
            assert_eq!(resp.status(), 200, "extra header: {extra}");
        }
    }
}
