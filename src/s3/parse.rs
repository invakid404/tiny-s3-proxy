use http::Request;
use percent_encoding::percent_decode_str;
use std::collections::HashMap;

use crate::request_id;
use crate::s3::ops::{ListParams, ParsedRequest, S3Operation};

/// S3 subresource query parameters that change the meaning of an operation.
/// When present, the request is NOT a simple object GET/PUT/DELETE and must
/// be routed as Unsupported (passthrough) to avoid misclassifying it.
/// This includes versioning params, response-override params, and all
/// resource-level subresources.
const S3_SUBRESOURCE_PARAMS: &[&str] = &[
    "acl",
    "cors",
    "delete",
    "encryption",
    "intelligent-tiering",
    "inventory",
    "legal-hold",
    "lifecycle",
    "location",
    "logging",
    "metrics",
    "notification",
    "object-lock",
    "policy",
    "replication",
    "requestPayment",
    "restore",
    "retention",
    "select",
    "tagging",
    "torrent",
    "versioning",
    "versions",
    "website",
    "accelerate",
    "analytics",
    // Versioning
    "versionId",
    // GET response-override parameters (change response headers)
    "response-content-type",
    "response-content-disposition",
    "response-content-encoding",
    "response-content-language",
    "response-expires",
    "response-cache-control",
];

/// Parse query string into key-value pairs.
pub(crate) fn parse_query(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if query.is_empty() {
        return map;
    }
    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            let decoded_key = percent_decode_str(key).decode_utf8_lossy().to_string();
            let decoded_value = percent_decode_str(value).decode_utf8_lossy().to_string();
            map.insert(decoded_key, decoded_value);
        } else {
            let decoded_key = percent_decode_str(pair).decode_utf8_lossy().to_string();
            map.insert(decoded_key, String::new());
        }
    }
    map
}

/// Extract a header value as a String.
fn header_str<B>(req: &Request<B>, name: &str) -> Option<String> {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

/// Extract all values of a (possibly repeated) header and join them into a
/// single comma-separated string in source order. Returns `None` if no
/// values are present OR if no value decodes as ASCII.
///
/// RFC 7230 §3.2.2 says a recipient MAY combine multiple field-line values
/// of the same field name into one comma-separated list, but a single
/// `.get()` call returns only the first value. For headers whose semantics
/// are list-like (`Content-Encoding: aws-chunked` + `Content-Encoding: gzip`
/// is equivalent to `Content-Encoding: aws-chunked, gzip`), dropping the
/// trailing values would silently mis-describe the body — the downstream
/// `aws-chunked` strip logic would forward an upstream PUT that's missing
/// the `gzip` token, leaving the upstream object tagged as plain bytes.
fn header_str_combined<B>(req: &Request<B>, name: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for value in req.headers().get_all(name) {
        if let Ok(s) = value.to_str() {
            parts.push(s);
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join(", "))
}

/// Parse an inbound HTTP request into a classified S3 operation.
pub fn parse_request<B>(req: &Request<B>) -> ParsedRequest {
    parse_at_path(req, req.uri().path())
}

pub(crate) fn parse_at_path<B>(req: &Request<B>, path: &str) -> ParsedRequest {
    let method = req.method().as_str();
    let query_str = req.uri().query().unwrap_or("");
    let query = parse_query(query_str);

    // Parse path: strip leading '/' then split into bucket and key
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let (bucket, raw_key) = if trimmed.is_empty() {
        ("", "")
    } else if let Some((b, k)) = trimmed.split_once('/') {
        (b, k)
    } else {
        (trimmed, "")
    };

    // URL-decode the key
    let key = percent_decode_str(raw_key).decode_utf8_lossy().to_string();

    let has_key = !key.is_empty();

    let operation = if bucket.is_empty() {
        // No bucket in path
        S3Operation::Unsupported {
            method: method.to_string(),
            path: path.to_string(),
        }
    } else if has_key {
        // Check for S3 subresource query parameters. When present, the request
        // is a subresource operation (e.g. GET ?acl, PUT ?tagging) that we don't
        // handle natively. Route it as Unsupported so it goes through passthrough.
        let is_subresource = S3_SUBRESOURCE_PARAMS.iter().any(|p| query.contains_key(*p));
        if is_subresource {
            S3Operation::Unsupported {
                method: method.to_string(),
                path: path.to_string(),
            }
        } else {
            // Operations on objects.
            //
            // Multipart control parameters (uploads, uploadId, partNumber) change
            // the operation semantics entirely. If ANY of them are present, we only
            // accept the exact valid combinations; everything else is Unsupported
            // to prevent stray params from turning into unintended object operations.
            let has_multipart_params = query.contains_key("uploads")
                || query.contains_key("uploadId")
                || query.contains_key("partNumber");

            if has_multipart_params {
                match method {
                    "PUT"
                        if query.contains_key("partNumber")
                            && query.contains_key("uploadId")
                            && !query.contains_key("uploads") =>
                    {
                        if req.headers().contains_key("x-amz-copy-source") {
                            S3Operation::UploadPartCopy {
                                bucket: bucket.into(),
                                key,
                            }
                        } else {
                            let part_number = query
                                .get("partNumber")
                                .and_then(|v| v.parse::<i32>().ok())
                                .unwrap_or(0);
                            let upload_id = query.get("uploadId").cloned().unwrap_or_default();
                            S3Operation::UploadPart {
                                bucket: bucket.to_string(),
                                key,
                                part_number,
                                upload_id,
                            }
                        }
                    }
                    "POST"
                        if query.contains_key("uploads")
                            && !query.contains_key("uploadId")
                            && !query.contains_key("partNumber") =>
                    {
                        S3Operation::CreateMultipartUpload {
                            bucket: bucket.to_string(),
                            key,
                        }
                    }
                    "POST"
                        if query.contains_key("uploadId")
                            && !query.contains_key("uploads")
                            && !query.contains_key("partNumber") =>
                    {
                        let upload_id = query.get("uploadId").cloned().unwrap_or_default();
                        S3Operation::CompleteMultipartUpload {
                            bucket: bucket.to_string(),
                            key,
                            upload_id,
                        }
                    }
                    "DELETE"
                        if query.contains_key("uploadId")
                            && !query.contains_key("uploads")
                            && !query.contains_key("partNumber") =>
                    {
                        let upload_id = query.get("uploadId").cloned().unwrap_or_default();
                        S3Operation::AbortMultipartUpload {
                            bucket: bucket.to_string(),
                            key,
                            upload_id,
                        }
                    }
                    // Any other method/param combination with multipart params is invalid.
                    _ => S3Operation::Unsupported {
                        method: method.to_string(),
                        path: path.to_string(),
                    },
                }
            } else {
                // Plain object operations (no multipart params).
                match method {
                    "GET" => S3Operation::GetObject {
                        bucket: bucket.to_string(),
                        key,
                    },
                    "HEAD" => S3Operation::HeadObject {
                        bucket: bucket.to_string(),
                        key,
                    },
                    "PUT" => {
                        if req.headers().contains_key("x-amz-copy-source") {
                            S3Operation::CopyObject {
                                bucket: bucket.into(),
                                key,
                            }
                        } else {
                            S3Operation::PutObject {
                                bucket: bucket.to_string(),
                                key,
                            }
                        }
                    }
                    "DELETE" => S3Operation::DeleteObject {
                        bucket: bucket.to_string(),
                        key,
                    },
                    _ => S3Operation::Unsupported {
                        method: method.to_string(),
                        path: path.to_string(),
                    },
                }
            }
        }
    } else {
        // Bucket-level operations (no key)
        match method {
            "POST" if query.contains_key("delete") => S3Operation::DeleteObjects {
                bucket: bucket.into(),
            },
            "GET" => {
                // Check for bucket-level subresource queries and multipart listing.
                // GET ?uploads is ListMultipartUploads — not a list-objects call.
                let is_subresource = S3_SUBRESOURCE_PARAMS.iter().any(|p| query.contains_key(*p));
                if is_subresource || query.contains_key("uploads") {
                    S3Operation::Unsupported {
                        method: method.to_string(),
                        path: path.to_string(),
                    }
                } else {
                    // Validate list-type: only "2" (V2) or absent (V1) are valid.
                    // Any other value (e.g. "3") goes through passthrough so the
                    // backend returns the appropriate error.
                    let list_type = query.get("list-type").map(|v| v.as_str());
                    let max_keys_invalid = query
                        .get("max-keys")
                        .is_some_and(|v| v.parse::<i32>().is_err());
                    // S3 only accepts encoding-type=url; anything else is InvalidArgument.
                    let encoding_type_invalid =
                        query.get("encoding-type").is_some_and(|v| v != "url");

                    if matches!(list_type, Some(v) if v != "2")
                        || max_keys_invalid
                        || encoding_type_invalid
                    {
                        S3Operation::Unsupported {
                            method: method.to_string(),
                            path: path.to_string(),
                        }
                    } else {
                        let params = ListParams {
                            prefix: query.get("prefix").cloned(),
                            delimiter: query.get("delimiter").cloned(),
                            max_keys: query.get("max-keys").and_then(|v| v.parse().ok()),
                            continuation_token: query.get("continuation-token").cloned(),
                            marker: query.get("marker").cloned(),
                            start_after: query.get("start-after").cloned(),
                            encoding_type: query.get("encoding-type").cloned(),
                        };

                        if list_type == Some("2") {
                            S3Operation::ListObjectsV2 {
                                bucket: bucket.to_string(),
                                params,
                            }
                        } else {
                            S3Operation::ListObjectsV1 {
                                bucket: bucket.to_string(),
                                params,
                            }
                        }
                    }
                }
            }
            _ => S3Operation::Unsupported {
                method: method.to_string(),
                path: path.to_string(),
            },
        }
    };

    // Reject negative Content-Length at parse time (treat as absent).
    // The handler also rejects it with 400 as defense-in-depth.
    let content_length = header_str(req, "content-length")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|&v| v >= 0);

    // Scan for x-amz-meta-* user metadata and other x-amz-* headers to forward.
    let mut user_metadata = HashMap::new();
    let mut extra_amz_headers = HashMap::new();
    for (name, value) in req.headers() {
        let name_lower = name.as_str();
        if let Ok(v) = value.to_str() {
            if let Some(bare_key) = name_lower.strip_prefix("x-amz-meta-") {
                // Store bare key (without "x-amz-meta-" prefix) for internal use.
                // The prefix is added back when building response headers, and the
                // AWS SDK expects bare keys in its metadata() builder method.
                user_metadata.insert(bare_key.to_string(), v.to_string());
            } else if name_lower.starts_with("x-amz-")
                // Skip auth/signing headers — the proxy re-signs with its own
                // credentials, so forwarding these would corrupt the backend request.
                && !matches!(
                    name_lower,
                    "x-amz-date"
                        | "x-amz-content-sha256"
                        | "x-amz-security-token"
                        | "x-amz-credential"
                        | "x-amz-signature"
                        | "x-amz-algorithm"
                        | "x-amz-signedheaders"
                        | "x-amz-decoded-content-length"
                )
            {
                extra_amz_headers.insert(name_lower.to_string(), v.to_string());
            }
        }
    }

    // Capture standard content headers that the typed write path needs to
    // forward. Two groups by ABNF shape:
    //
    // - List-valued (RFC 9110 #-syntax): a client may send repeated
    //   field-lines that semantically combine with commas. Dropping every
    //   value after the first silently mis-describes the request to the
    //   upstream — e.g. two `Cache-Control: max-age=60` + `Cache-Control:
    //   public` lines collapse to just `max-age=60`. Covers
    //   `Content-Encoding` (`#content-coding`), `Content-Language`
    //   (`#language-tag`), and `Cache-Control` (`#cache-directive`,
    //   RFC 9111). The aws-chunked strip path also depends on this for
    //   `Content-Encoding`.
    //
    // - Single-valued: not list-valued per RFC, so the first value wins
    //   and any subsequent field-line is a client bug. `Content-Disposition`
    //   is a single `disposition-type` + parameters; `Expires` is a single
    //   `HTTP-date`.
    let mut content_headers = HashMap::new();
    for name in &["content-encoding", "content-language", "cache-control"] {
        if let Some(val) = header_str_combined(req, name) {
            content_headers.insert(name.to_string(), val);
        }
    }
    for name in &["content-disposition", "expires"] {
        if let Some(val) = header_str(req, name) {
            content_headers.insert(name.to_string(), val);
        }
    }

    ParsedRequest {
        operation,
        request_id: request_id::generate(),
        content_type: header_str(req, "content-type"),
        content_length,
        content_md5: header_str(req, "content-md5"),
        authorization: header_str(req, "authorization"),
        amz_date: header_str(req, "x-amz-date"),
        amz_content_sha256: header_str(req, "x-amz-content-sha256"),
        range: header_str(req, "range"),
        user_metadata,
        extra_amz_headers,
        content_headers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request;

    fn build_request(method: &str, uri: &str) -> Request<()> {
        Request::builder().method(method).uri(uri).body(()).unwrap()
    }

    #[test]
    fn test_get_object() {
        let req = build_request("GET", "/mybucket/mykey");
        let parsed = parse_request(&req);
        match &parsed.operation {
            S3Operation::GetObject { bucket, key } => {
                assert_eq!(bucket, "mybucket");
                assert_eq!(key, "mykey");
            }
            other => panic!("Expected GetObject, got {:?}", other),
        }
    }

    #[test]
    fn test_head_object() {
        let req = build_request("HEAD", "/mybucket/mykey");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::HeadObject { .. }));
    }

    #[test]
    fn test_put_object() {
        let req = build_request("PUT", "/mybucket/mykey");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::PutObject { .. }));
    }

    #[test]
    fn test_delete_object() {
        let req = build_request("DELETE", "/mybucket/mykey");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::DeleteObject { .. }));
    }

    #[test]
    fn test_list_objects_v2() {
        let req = build_request("GET", "/mybucket?list-type=2&prefix=scripts/");
        let parsed = parse_request(&req);
        match &parsed.operation {
            S3Operation::ListObjectsV2 { bucket, params } => {
                assert_eq!(bucket, "mybucket");
                assert_eq!(params.prefix.as_deref(), Some("scripts/"));
            }
            other => panic!("Expected ListObjectsV2, got {:?}", other),
        }
    }

    #[test]
    fn test_list_objects_v1_with_params() {
        let req = build_request("GET", "/mybucket?prefix=logs/&delimiter=/");
        let parsed = parse_request(&req);
        match &parsed.operation {
            S3Operation::ListObjectsV1 { bucket, params } => {
                assert_eq!(bucket, "mybucket");
                assert_eq!(params.prefix.as_deref(), Some("logs/"));
                assert_eq!(params.delimiter.as_deref(), Some("/"));
            }
            other => panic!("Expected ListObjectsV1, got {:?}", other),
        }
    }

    #[test]
    fn test_list_objects_v1_no_params() {
        let req = build_request("GET", "/mybucket");
        let parsed = parse_request(&req);
        match &parsed.operation {
            S3Operation::ListObjectsV1 { bucket, params } => {
                assert_eq!(bucket, "mybucket");
                assert!(params.prefix.is_none());
                assert!(params.delimiter.is_none());
            }
            other => panic!("Expected ListObjectsV1, got {:?}", other),
        }
    }

    #[test]
    fn test_create_multipart_upload() {
        let req = build_request("POST", "/mybucket/mykey?uploads");
        let parsed = parse_request(&req);
        match &parsed.operation {
            S3Operation::CreateMultipartUpload { bucket, key } => {
                assert_eq!(bucket, "mybucket");
                assert_eq!(key, "mykey");
            }
            other => panic!("Expected CreateMultipartUpload, got {:?}", other),
        }
    }

    #[test]
    fn test_upload_part() {
        let req = build_request("PUT", "/mybucket/mykey?partNumber=3&uploadId=abc123");
        let parsed = parse_request(&req);
        match &parsed.operation {
            S3Operation::UploadPart {
                bucket,
                key,
                part_number,
                upload_id,
            } => {
                assert_eq!(bucket, "mybucket");
                assert_eq!(key, "mykey");
                assert_eq!(*part_number, 3);
                assert_eq!(upload_id, "abc123");
            }
            other => panic!("Expected UploadPart, got {:?}", other),
        }
    }

    #[test]
    fn test_complete_multipart_upload() {
        let req = build_request("POST", "/mybucket/mykey?uploadId=abc123");
        let parsed = parse_request(&req);
        match &parsed.operation {
            S3Operation::CompleteMultipartUpload {
                bucket,
                key,
                upload_id,
            } => {
                assert_eq!(bucket, "mybucket");
                assert_eq!(key, "mykey");
                assert_eq!(upload_id, "abc123");
            }
            other => panic!("Expected CompleteMultipartUpload, got {:?}", other),
        }
    }

    #[test]
    fn test_abort_multipart_upload() {
        let req = build_request("DELETE", "/mybucket/mykey?uploadId=abc123");
        let parsed = parse_request(&req);
        match &parsed.operation {
            S3Operation::AbortMultipartUpload {
                bucket,
                key,
                upload_id,
            } => {
                assert_eq!(bucket, "mybucket");
                assert_eq!(key, "mykey");
                assert_eq!(upload_id, "abc123");
            }
            other => panic!("Expected AbortMultipartUpload, got {:?}", other),
        }
    }

    #[test]
    fn test_deep_key_path() {
        let req = build_request("GET", "/mybucket/path/to/deep/key.js");
        let parsed = parse_request(&req);
        match &parsed.operation {
            S3Operation::GetObject { bucket, key } => {
                assert_eq!(bucket, "mybucket");
                assert_eq!(key, "path/to/deep/key.js");
            }
            other => panic!("Expected GetObject, got {:?}", other),
        }
    }

    #[test]
    fn test_url_decoded_key() {
        let req = build_request("GET", "/mybucket/path%20with%20spaces/key");
        let parsed = parse_request(&req);
        match &parsed.operation {
            S3Operation::GetObject { bucket, key } => {
                assert_eq!(bucket, "mybucket");
                assert_eq!(key, "path with spaces/key");
            }
            other => panic!("Expected GetObject, got {:?}", other),
        }
    }

    #[test]
    fn test_put_on_bucket_root_is_unsupported() {
        let req = build_request("PUT", "/mybucket");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_no_path_segments_is_unsupported() {
        let req = build_request("GET", "/");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_patch_is_unsupported() {
        let req = build_request("PATCH", "/mybucket/key");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_request_id_is_generated() {
        let req = build_request("GET", "/mybucket/mykey");
        let parsed = parse_request(&req);
        assert!(!parsed.request_id.is_empty());
    }

    #[test]
    fn test_headers_extracted() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("content-type", "application/octet-stream")
            .header("content-length", "1024")
            .header("content-md5", "abc123==")
            .header("authorization", "AWS4-HMAC-SHA256 ...")
            .header("x-amz-date", "20240101T000000Z")
            .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
            .header("range", "bytes=0-99")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert_eq!(
            parsed.content_type.as_deref(),
            Some("application/octet-stream")
        );
        assert_eq!(parsed.content_length, Some(1024));
        assert_eq!(parsed.content_md5.as_deref(), Some("abc123=="));
        assert_eq!(
            parsed.authorization.as_deref(),
            Some("AWS4-HMAC-SHA256 ...")
        );
        assert_eq!(parsed.amz_date.as_deref(), Some("20240101T000000Z"));
        assert_eq!(
            parsed.amz_content_sha256.as_deref(),
            Some("UNSIGNED-PAYLOAD")
        );
        assert_eq!(parsed.range.as_deref(), Some("bytes=0-99"));
    }

    #[test]
    fn test_user_metadata_headers_extracted() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("x-amz-meta-author", "alice")
            .header("x-amz-meta-version", "42")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert_eq!(parsed.user_metadata.len(), 2);
        assert_eq!(parsed.user_metadata.get("author").unwrap(), "alice");
        assert_eq!(parsed.user_metadata.get("version").unwrap(), "42");
    }

    #[test]
    fn test_extra_amz_headers_extracted() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("x-amz-storage-class", "REDUCED_REDUNDANCY")
            .header("x-amz-date", "20240101T000000Z")
            .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        // x-amz-date and x-amz-content-sha256 should NOT appear in extra_amz_headers
        assert_eq!(parsed.extra_amz_headers.len(), 1);
        assert_eq!(
            parsed.extra_amz_headers.get("x-amz-storage-class").unwrap(),
            "REDUCED_REDUNDANCY"
        );
        assert!(!parsed.extra_amz_headers.contains_key("x-amz-date"));
        assert!(
            !parsed
                .extra_amz_headers
                .contains_key("x-amz-content-sha256")
        );
    }

    #[test]
    fn test_user_metadata_not_in_extra_amz() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("x-amz-meta-custom", "value")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        // x-amz-meta-* should be in user_metadata, NOT in extra_amz_headers
        assert_eq!(parsed.user_metadata.len(), 1);
        assert!(parsed.extra_amz_headers.is_empty());
    }

    #[test]
    fn test_get_object_with_acl_subresource_is_unsupported() {
        let req = build_request("GET", "/mybucket/mykey?acl");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_put_object_with_tagging_subresource_is_unsupported() {
        let req = build_request("PUT", "/mybucket/mykey?tagging");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_get_bucket_location_is_unsupported() {
        let req = build_request("GET", "/mybucket?location");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_multipart_params_not_treated_as_subresource() {
        // partNumber+uploadId should still be UploadPart, not Unsupported
        let req = build_request("PUT", "/mybucket/mykey?partNumber=1&uploadId=abc");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::UploadPart { .. }));
    }

    #[test]
    fn test_query_params_are_percent_decoded() {
        let req = build_request("GET", "/mybucket?prefix=%2Fdir%2F&delimiter=%2F");
        let parsed = parse_request(&req);
        match &parsed.operation {
            S3Operation::ListObjectsV1 { params, .. } => {
                assert_eq!(params.prefix.as_deref(), Some("/dir/"));
                assert_eq!(params.delimiter.as_deref(), Some("/"));
            }
            other => panic!("Expected ListObjectsV1, got {:?}", other),
        }
    }

    #[test]
    fn test_get_with_version_id_is_unsupported() {
        let req = build_request("GET", "/mybucket/mykey?versionId=abc123");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_get_with_response_override_is_unsupported() {
        let req = build_request("GET", "/mybucket/mykey?response-content-type=text/plain");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_get_with_part_number_is_unsupported() {
        let req = build_request("GET", "/mybucket/mykey?partNumber=3");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_head_with_part_number_is_unsupported() {
        let req = build_request("HEAD", "/mybucket/mykey?partNumber=3");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_put_with_part_number_and_upload_id_is_upload_part() {
        // partNumber + uploadId on PUT is still UploadPart (not Unsupported)
        let req = build_request("PUT", "/mybucket/mykey?partNumber=1&uploadId=abc");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::UploadPart { .. }));
    }

    #[test]
    fn test_put_with_copy_source_is_copy_object() {
        let req = http::Request::builder()
            .method("PUT")
            .uri("/mybucket/dest-key")
            .header("x-amz-copy-source", "/mybucket/source-key")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::CopyObject { .. }));
    }

    #[test]
    fn test_put_without_copy_source_is_put_object() {
        let req = build_request("PUT", "/mybucket/mykey");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::PutObject { .. }));
    }

    #[test]
    fn test_get_with_upload_id_is_unsupported() {
        // GET ?uploadId=... is ListParts, not GetObject
        let req = build_request("GET", "/mybucket/mykey?uploadId=abc");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_get_bucket_uploads_is_unsupported() {
        // GET /bucket?uploads is ListMultipartUploads, not ListObjects
        let req = build_request("GET", "/mybucket?uploads");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_put_with_only_upload_id_is_unsupported() {
        // PUT ?uploadId=... without partNumber is an incomplete multipart form
        let req = build_request("PUT", "/mybucket/mykey?uploadId=abc");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_put_with_only_part_number_is_unsupported() {
        // PUT ?partNumber=1 without uploadId is an incomplete multipart form
        let req = build_request("PUT", "/mybucket/mykey?partNumber=1");
        let parsed = parse_request(&req);
        assert!(matches!(parsed.operation, S3Operation::Unsupported { .. }));
    }

    #[test]
    fn test_negative_content_length_treated_as_absent() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("content-length", "-1")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert_eq!(
            parsed.content_length, None,
            "negative Content-Length should be treated as absent"
        );
    }

    /// Single-header `Content-Encoding: aws-chunked,gzip` (already
    /// comma-joined by the client) must reach `content_headers` verbatim so
    /// downstream strip logic sees both tokens.
    #[test]
    fn test_content_encoding_single_header_comma_list_preserved() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("content-encoding", "aws-chunked,gzip")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert_eq!(
            parsed
                .content_headers
                .get("content-encoding")
                .map(String::as_str),
            Some("aws-chunked,gzip"),
        );
    }

    /// REPEATED `Content-Encoding` headers (separate field-lines per
    /// RFC 7230 §3.2.2) must be combined into one comma-joined value.
    /// Without this, `header_str` would return only the first value and
    /// the downstream strip-aws-chunked logic would forward an upstream
    /// PUT missing the `gzip` token — the upstream object would be tagged
    /// as plain bytes.
    ///
    /// Bug-revert reasoning: reverting `parse_request` to use `header_str`
    /// for `content-encoding` instead of `header_str_combined` returns
    /// `Some("aws-chunked")` here, and this assertion flips to a panic.
    #[test]
    fn test_content_encoding_multiple_headers_combined_into_comma_list() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("content-encoding", "aws-chunked")
            .header("content-encoding", "gzip")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert_eq!(
            parsed
                .content_headers
                .get("content-encoding")
                .map(String::as_str),
            Some("aws-chunked, gzip"),
            "repeated Content-Encoding headers must be normalized into a single comma-list",
        );
    }

    /// Source order must be preserved when combining repeated headers, so
    /// the strip logic operates on the same token sequence the client
    /// declared.
    #[test]
    fn test_content_encoding_multiple_headers_source_order_preserved() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("content-encoding", "gzip")
            .header("content-encoding", "aws-chunked")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert_eq!(
            parsed
                .content_headers
                .get("content-encoding")
                .map(String::as_str),
            Some("gzip, aws-chunked"),
        );
    }

    /// Three-way repetition: combining must produce all tokens in order.
    /// This is the load-bearing shape for SDKs that emit one header per
    /// codec (`gzip`, `aws-chunked`, plus another encoding tag).
    #[test]
    fn test_content_encoding_three_repeated_headers_combined() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("content-encoding", "aws-chunked")
            .header("content-encoding", "gzip")
            .header("content-encoding", "identity")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert_eq!(
            parsed
                .content_headers
                .get("content-encoding")
                .map(String::as_str),
            Some("aws-chunked, gzip, identity"),
        );
    }

    /// Missing Content-Encoding must result in no entry in `content_headers`,
    /// not an empty string. Confirms `header_str_combined` returns `None`
    /// when the header is absent.
    #[test]
    fn test_content_encoding_absent_produces_no_entry() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert!(!parsed.content_headers.contains_key("content-encoding"));
    }

    /// Repeated `Cache-Control` field-lines must combine into one comma-
    /// joined value in source order. Without this, two directives like
    /// `Cache-Control: max-age=60` + `Cache-Control: public` collapse to
    /// just `max-age=60` on the forwarded upstream PUT — the response
    /// becomes private even though the client declared `public`.
    /// `Cache-Control` is `#cache-directive` per RFC 9111.
    ///
    /// Bug-revert reasoning: moving `cache-control` back to the single-
    /// value loop calls `header_str` (= `.get()`) and returns only the
    /// first value, flipping this assertion from
    /// `Some("max-age=60, public")` to `Some("max-age=60")`.
    #[test]
    fn test_repeated_cache_control_headers_combined() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("cache-control", "max-age=60")
            .header("cache-control", "public")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert_eq!(
            parsed
                .content_headers
                .get("cache-control")
                .map(String::as_str),
            Some("max-age=60, public"),
        );
    }

    /// Repeated `Content-Language` field-lines must combine into one comma-
    /// joined value in source order. RFC 9110 defines Content-Language as
    /// `#language-tag` — list-valued, so two lines (`en` + `fr`) describe
    /// a bilingual entity, not just the first language.
    ///
    /// Bug-revert reasoning: moving `content-language` back to the single-
    /// value loop returns only `Some("en")` here, flipping the assertion.
    #[test]
    fn test_repeated_content_language_headers_combined() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("content-language", "en")
            .header("content-language", "fr")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert_eq!(
            parsed
                .content_headers
                .get("content-language")
                .map(String::as_str),
            Some("en, fr"),
        );
    }

    /// `Content-Disposition` is NOT list-valued — a single
    /// `disposition-type` with parameters — so repeated field-lines are a
    /// client contract violation and we should take the first occurrence
    /// rather than stitch two unrelated dispositions into one nonsense
    /// comma-list. Guard test: catches an accidental widening that lumps
    /// `content-disposition` into the combined loop.
    #[test]
    fn test_content_disposition_remains_single_value() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("content-disposition", "attachment; filename=\"a.txt\"")
            .header("content-disposition", "inline")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert_eq!(
            parsed
                .content_headers
                .get("content-disposition")
                .map(String::as_str),
            Some("attachment; filename=\"a.txt\""),
        );
    }

    /// `Expires` is a single `HTTP-date`; repeated field-lines are a
    /// client contract violation. Guard test: same shape as
    /// `Content-Disposition`, catches accidental widening.
    #[test]
    fn test_expires_remains_single_value() {
        let req = Request::builder()
            .method("PUT")
            .uri("/mybucket/mykey")
            .header("expires", "Thu, 01 Dec 1994 16:00:00 GMT")
            .header("expires", "Fri, 02 Dec 1994 16:00:00 GMT")
            .body(())
            .unwrap();
        let parsed = parse_request(&req);
        assert_eq!(
            parsed.content_headers.get("expires").map(String::as_str),
            Some("Thu, 01 Dec 1994 16:00:00 GMT"),
        );
    }
}
