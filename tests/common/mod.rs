use std::sync::Arc;
use tiny_s3_proxy::{
    auth, backend, cache,
    config::{AuthMode, Config},
    handlers,
};
pub const TEST_ACCESS_KEY: &str = "testuser";
pub const TEST_SECRET_KEY: &str = "secret";
pub const TEST_BUCKET: &str = "test-bucket";

/// Build a raw S3 client pointed at the given endpoint.
pub async fn build_raw_s3_client(
    endpoint: &str,
    access_key: &str,
    secret_key: &str,
) -> aws_sdk_s3::Client {
    let creds = aws_credential_types::Credentials::new(access_key, secret_key, None, None, "test");
    let config = aws_sdk_s3::config::Builder::new()
        .endpoint_url(endpoint)
        .region(aws_sdk_s3::config::Region::new("us-east-1"))
        .credentials_provider(creds)
        .force_path_style(true)
        .behavior_version_latest()
        .build();
    aws_sdk_s3::Client::from_conf(config)
}

/// Build the default test `Config` aimed at `backend_endpoint`, using the
/// given auth mode / allowed keys and rooting the cache at `cache_dir`. Pulled
/// out so tests that need a non-default Config (e.g. a small
/// `max_request_body_bytes`, or `passthrough_unsigned_payload`) can start from
/// this baseline and mutate via `build_proxy_stack_with_opts`.
pub fn default_proxy_test_config(
    backend_endpoint: &str,
    auth_mode: AuthMode,
    allowed_keys: Vec<String>,
    cache_dir: &std::path::Path,
) -> Config {
    Config {
        s3_listen_addr: "127.0.0.1:0".to_string(),
        admin_listen_addr: "127.0.0.1:0".to_string(),
        frontend_bucket: TEST_BUCKET.to_string(),
        frontend_virtual_host_suffix: None,
        auth_mode,
        allowed_frontend_keys: allowed_keys,
        backend_endpoint: backend_endpoint.to_string(),
        backend_region: "us-east-1".to_string(),
        backend_bucket: TEST_BUCKET.to_string(),
        backend_access_key_id: TEST_ACCESS_KEY.to_string(),
        backend_secret_access_key: TEST_SECRET_KEY.to_string(),
        backend_use_path_style: true,
        backend_allow_http: true,
        cache_dir: cache_dir.to_path_buf(),
        cache_max_bytes: 100 * 1024 * 1024,
        cache_max_object_bytes: 10 * 1024 * 1024,
        cacheable_prefixes: vec!["script_bundle/".into(), "bun_bundle/".into(), "tar/".into()],
        cache_serve_stale_on_error: true,
        cache_eviction_interval_secs: 3600,
        get_max_attempts: 3,
        head_max_attempts: 3,
        list_max_attempts: 3,
        put_max_attempts: 1,
        delete_max_attempts: 2,
        retry_base_backoff_ms: 50,
        upstream_connect_timeout_ms: 5000,
        upstream_request_timeout_ms: 30000,
        max_request_body_bytes: 268_435_456,
        passthrough_unsigned_payload: false,
        inbound_auth_verify_signatures: false,
        inbound_credentials_path: None,
        inbound_auth_max_skew_secs: 900,
    }
}

/// Shared proxy stack builder. `build_proxy_stack`, `build_proxy_stack_allowlist`
/// and `build_proxy_stack_with_opts` delegate here. The caller owns the
/// `cache_dir` `TempDir` (returned in the result tuple) and supplies a
/// `mutate_config` closure that can patch the default `Config` before the
/// stack is spun up. Pass an identity closure when no overrides are needed.
pub async fn build_proxy_stack_inner<F>(
    backend_endpoint: &str,
    auth_mode: AuthMode,
    allowed_keys: Vec<String>,
    cache_dir: tempfile::TempDir,
    mutate_config: F,
) -> (
    aws_sdk_s3::Client,
    reqwest::Client,
    String,
    tempfile::TempDir,
)
where
    F: FnOnce(&mut Config),
{
    let (sdk, http, url, dir, _) = build_proxy_with_flights(
        backend_endpoint,
        auth_mode,
        allowed_keys,
        cache_dir,
        mutate_config,
    )
    .await;
    (sdk, http, url, dir)
}

pub async fn build_proxy_with_flights<F>(
    backend_endpoint: &str,
    auth_mode: AuthMode,
    allowed_keys: Vec<String>,
    cache_dir: tempfile::TempDir,
    mutate_config: F,
) -> (
    aws_sdk_s3::Client,
    reqwest::Client,
    String,
    tempfile::TempDir,
    Arc<cache::SingleFlight>,
)
where
    F: FnOnce(&mut Config),
{
    let mut config =
        default_proxy_test_config(backend_endpoint, auth_mode, allowed_keys, cache_dir.path());
    mutate_config(&mut config);

    let s3_backend = backend::client::S3Backend::from_config(&config)
        .await
        .expect("build S3 backend");

    let cache_policy = cache::policy::CachePolicy::new(
        config.cacheable_prefixes.clone(),
        config.cache_max_object_bytes,
    );
    let disk_cache = cache::DiskCache::new(
        config.cache_dir.clone(),
        config.cache_max_bytes,
        cache_policy.clone(),
    )
    .await
    .expect("build disk cache");

    let singleflight = Arc::new(cache::SingleFlight::new());
    let authenticator = Arc::from(auth::create_request_gate(&config));

    let state = Arc::new(handlers::AppState {
        backend: Arc::new(s3_backend),
        cache: Arc::new(disk_cache),
        singleflight: singleflight.clone(),
        auth: authenticator,
        inbound_sigv4: None,
        policy: cache_policy,
        frontend_bucket: Arc::from(config.frontend_bucket.as_str()),
        backend_bucket: Arc::from(config.backend_bucket.as_str()),
        http_client: reqwest::Client::builder()
            .read_timeout(std::time::Duration::from_millis(
                config.upstream_request_timeout_ms,
            ))
            .build()
            .unwrap(),
        config: Arc::new(config),
    });

    let app = axum::Router::new()
        .fallback(handlers::handle_s3_request)
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let proxy_endpoint = format!("http://127.0.0.1:{}", addr.port());
    let proxy_client = build_raw_s3_client(&proxy_endpoint, TEST_ACCESS_KEY, TEST_SECRET_KEY).await;
    let http_client = reqwest::Client::new();

    (
        proxy_client,
        http_client,
        proxy_endpoint,
        cache_dir,
        singleflight,
    )
}
