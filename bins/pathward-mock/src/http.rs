use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_PATH_BYTES: usize = 512;
const MAX_CORRELATION_BYTES: usize = 128;
const MAX_HEADER_VALUE_BYTES: usize = 1024;
const MAX_OBSERVATIONS: usize = 128;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HttpObservation {
    pub method: String,
    pub path: String,
    pub correlation_id: String,
    pub body_sha256: String,
    pub body_length: usize,
    pub selected_headers: BTreeMap<String, String>,
    pub observation_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HttpTargetResponse {
    pub correlation_id: String,
    pub request_digest: String,
}

#[derive(Default)]
pub struct ObservationStore {
    observations: RwLock<BTreeMap<String, HttpObservation>>,
}

impl ObservationStore {
    pub async fn get(&self, correlation_id: &str) -> Option<HttpObservation> {
        self.observations.read().await.get(correlation_id).cloned()
    }

    async fn record(&self, mut observation: HttpObservation) -> Result<bool> {
        let mut observations = self.observations.write().await;
        if let Some(existing) = observations.get_mut(&observation.correlation_id) {
            existing.observation_count = existing.observation_count.saturating_add(1);
            return Ok(false);
        }
        if observations.len() >= MAX_OBSERVATIONS {
            return Err(Error::unavailable("observation capacity reached"));
        }
        observation.observation_count = 1;
        observations.insert(observation.correlation_id.clone(), observation);
        Ok(true)
    }
}

pub async fn bind_http_responder(addr: &str) -> Result<TcpListener> {
    TcpListener::bind(addr)
        .await
        .map_err(|error| Error::unavailable(format!("http responder bind {addr}: {error}")))
}

pub async fn serve_http_responder(
    listener: TcpListener,
    observations: Arc<ObservationStore>,
    shutdown: CancellationToken,
) -> Result<()> {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            accepted = listener.accept() => {
                let (stream, peer) = accepted
                    .map_err(|error| Error::unavailable(format!("http responder accept: {error}")))?;
                let observations = observations.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_responder_connection(stream, observations).await {
                        tracing::warn!(%peer, "HTTP responder connection failed: {error}");
                    }
                });
            }
        }
    }
}

pub async fn bind_http_control(addr: &str) -> Result<TcpListener> {
    TcpListener::bind(addr)
        .await
        .map_err(|error| Error::unavailable(format!("HTTP control bind {addr}: {error}")))
}

pub async fn serve_responder_control(
    listener: TcpListener,
    observations: Arc<ObservationStore>,
    shutdown: CancellationToken,
) -> Result<()> {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            accepted = listener.accept() => {
                let (stream, peer) = accepted
                    .map_err(|error| Error::unavailable(format!("HTTP control accept: {error}")))?;
                let observations = observations.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_responder_control(stream, observations).await {
                        tracing::debug!(%peer, "HTTP responder control request failed: {error}");
                    }
                });
            }
        }
    }
}

async fn handle_responder_control(
    mut stream: TcpStream,
    observations: Arc<ObservationStore>,
) -> Result<()> {
    let path = read_control_path(&mut stream).await?;
    if path == "/healthz" {
        return write_json_response(
            &mut stream,
            200,
            &HealthDocument {
                role: "http-respond",
                status: "ready",
            },
            &[],
        )
        .await;
    }
    let Some(correlation_id) = path.strip_prefix("/observations/") else {
        return write_json_response(&mut stream, 404, &ErrorBody::new("not found"), &[]).await;
    };
    if correlation_id.is_empty() || correlation_id.len() > MAX_CORRELATION_BYTES {
        return write_json_response(
            &mut stream,
            400,
            &ErrorBody::new("invalid correlation identifier"),
            &[],
        )
        .await;
    }
    match observations.get(correlation_id).await {
        Some(observation) => write_json_response(&mut stream, 200, &observation, &[]).await,
        None => {
            write_json_response(
                &mut stream,
                404,
                &ErrorBody::new("observation not found"),
                &[],
            )
            .await
        }
    }
}

#[derive(Serialize)]
struct HealthDocument {
    role: &'static str,
    status: &'static str,
}

async fn handle_responder_connection(
    mut stream: TcpStream,
    observations: Arc<ObservationStore>,
) -> Result<()> {
    let request = match tokio::time::timeout(REQUEST_TIMEOUT, read_http_request(&mut stream)).await
    {
        Ok(result) => result,
        Err(_) => {
            return write_json_response(&mut stream, 408, &ErrorBody::new("request timeout"), &[])
                .await
        }
    };
    let request = match request {
        Ok(request) => request,
        Err(error) => {
            return write_json_response(&mut stream, 400, &ErrorBody::new(error.to_string()), &[])
                .await;
        }
    };
    let correlation_id = match validate_correlated_request(&request) {
        Ok(correlation_id) => correlation_id,
        Err(error) => {
            return write_json_response(&mut stream, 400, &ErrorBody::new(error.to_string()), &[])
                .await;
        }
    };
    let digest = sha256_hex(&request.body);
    let observation = HttpObservation {
        method: request.method,
        path: request.path,
        correlation_id: correlation_id.clone(),
        body_sha256: digest.clone(),
        body_length: request.body.len(),
        selected_headers: selected_headers(&request.headers),
        observation_count: 0,
    };
    if !observations.record(observation).await? {
        return write_json_response(
            &mut stream,
            409,
            &ErrorBody::new("duplicate correlation identifier"),
            &[],
        )
        .await;
    }
    let body = HttpTargetResponse {
        correlation_id,
        request_digest: digest,
    };
    write_json_response(
        &mut stream,
        200,
        &body,
        &[("x-pathwarden-target", "received")],
    )
    .await
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest> {
    let mut raw = Vec::with_capacity(1024);
    let header_end = loop {
        if raw.len() >= MAX_HEADER_BYTES {
            return Err(Error::bad_parameter("HTTP headers exceed 16384 bytes"));
        }
        let mut chunk = [0_u8; 1024];
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|error| Error::unavailable(format!("read HTTP request: {error}")))?;
        if read == 0 {
            return Err(Error::bad_parameter("HTTP request ended before headers"));
        }
        raw.extend_from_slice(&chunk[..read]);
        if let Some(position) = find_header_end(&raw) {
            break position;
        }
    };
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| Error::bad_parameter("HTTP headers are not UTF-8"))?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| Error::bad_parameter("HTTP request line is missing"))?;
    let mut request_parts = request_line.split_whitespace();
    let method = request_parts
        .next()
        .ok_or_else(|| Error::bad_parameter("HTTP method is missing"))?;
    let path = request_parts
        .next()
        .ok_or_else(|| Error::bad_parameter("HTTP path is missing"))?;
    let version = request_parts
        .next()
        .ok_or_else(|| Error::bad_parameter("HTTP version is missing"))?;
    if request_parts.next().is_some() || version != "HTTP/1.1" {
        return Err(Error::bad_parameter("expected an HTTP/1.1 request"));
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(Error::bad_parameter("HTTP path exceeds 512 bytes"));
    }
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Error::bad_parameter("malformed HTTP header"))?;
        let normalized_name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if value.len() > MAX_HEADER_VALUE_BYTES {
            return Err(Error::bad_parameter("HTTP header value exceeds 1024 bytes"));
        }
        if headers.insert(normalized_name, value.to_string()).is_some() {
            return Err(Error::bad_parameter("duplicate HTTP header"));
        }
    }
    let body_length = headers
        .get("content-length")
        .ok_or_else(|| Error::bad_parameter("content-length is required"))?
        .parse::<usize>()
        .map_err(|_| Error::bad_parameter("invalid content-length"))?;
    if body_length > MAX_BODY_BYTES {
        return Err(Error::bad_parameter("HTTP body exceeds 65536 bytes"));
    }
    let body_start = header_end + 4;
    let mut body = raw[body_start..].to_vec();
    if body.len() > body_length {
        body.truncate(body_length);
    }
    while body.len() < body_length {
        let remaining = body_length - body.len();
        let mut chunk = [0_u8; 4096];
        let read_length = remaining.min(chunk.len());
        let read = stream
            .read(&mut chunk[..read_length])
            .await
            .map_err(|error| Error::unavailable(format!("read HTTP body: {error}")))?;
        if read == 0 {
            return Err(Error::bad_parameter(
                "HTTP body ended before content-length",
            ));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Ok(HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        headers,
        body,
    })
}

fn validate_correlated_request(request: &HttpRequest) -> Result<String> {
    if request.method != "POST" {
        return Err(Error::bad_parameter("expected POST"));
    }
    let path_correlation = request
        .path
        .strip_prefix("/integration/")
        .ok_or_else(|| Error::bad_parameter("expected /integration/<correlation-id>"))?;
    let header_correlation = request
        .headers
        .get("x-pathwarden-correlation")
        .ok_or_else(|| Error::bad_parameter("x-pathwarden-correlation is required"))?;
    if path_correlation.is_empty()
        || path_correlation.len() > MAX_CORRELATION_BYTES
        || !path_correlation
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Error::bad_parameter("invalid correlation identifier"));
    }
    if header_correlation != path_correlation {
        return Err(Error::bad_parameter(
            "path and header correlation identifiers differ",
        ));
    }
    Ok(path_correlation.to_string())
}

fn selected_headers(headers: &HashMap<String, String>) -> BTreeMap<String, String> {
    [
        "content-type",
        "x-pathwarden-correlation",
        "x-pathwarden-scenario",
    ]
    .into_iter()
    .filter_map(|name| {
        headers
            .get(name)
            .map(|value| (name.to_string(), value.clone()))
    })
    .collect()
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n")
}

fn sha256_hex(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

#[derive(Debug, Clone)]
pub struct HttpInitiatorConfig {
    pub target_addr: String,
    pub correlation_id: String,
    pub body: Vec<u8>,
    pub connect_timeout: Duration,
    pub response_timeout: Duration,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HttpInitiatorResult {
    pub status: String,
    pub correlation_id: String,
    pub request_digest: String,
    pub response_status: Option<u16>,
    pub response_target: Option<String>,
    pub response_correlation_id: Option<String>,
    pub response_digest: Option<String>,
    pub error: Option<String>,
}

impl HttpInitiatorResult {
    fn failed(config: &HttpInitiatorConfig, error: impl Into<String>) -> Self {
        Self {
            status: "failed".to_string(),
            correlation_id: config.correlation_id.clone(),
            request_digest: sha256_hex(&config.body),
            response_status: None,
            response_target: None,
            response_correlation_id: None,
            response_digest: None,
            error: Some(error.into()),
        }
    }
}

#[derive(Default)]
pub struct InitiatorResultStore {
    result: RwLock<Option<HttpInitiatorResult>>,
}

impl InitiatorResultStore {
    pub async fn set_terminal(&self, result: HttpInitiatorResult) -> Result<()> {
        let mut current = self.result.write().await;
        if current.is_some() {
            return Err(Error::unavailable(
                "HTTP initiator result is already terminal",
            ));
        }
        *current = Some(result);
        Ok(())
    }

    pub async fn snapshot(&self) -> HttpResultDocument {
        let result = self.result.read().await.clone();
        HttpResultDocument {
            status: result
                .as_ref()
                .map_or_else(|| "pending".to_string(), |value| value.status.clone()),
            result,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HttpResultDocument {
    pub status: String,
    pub result: Option<HttpInitiatorResult>,
}

pub async fn serve_initiator_control(
    listener: TcpListener,
    results: Arc<InitiatorResultStore>,
    shutdown: CancellationToken,
) -> Result<()> {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            accepted = listener.accept() => {
                let (stream, peer) = accepted
                    .map_err(|error| Error::unavailable(format!("HTTP control accept: {error}")))?;
                let results = results.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_initiator_control(stream, results).await {
                        tracing::debug!(%peer, "HTTP initiator control request failed: {error}");
                    }
                });
            }
        }
    }
}

async fn handle_initiator_control(
    mut stream: TcpStream,
    results: Arc<InitiatorResultStore>,
) -> Result<()> {
    let path = read_control_path(&mut stream).await?;
    let document = results.snapshot().await;
    match path.as_str() {
        "/healthz" => write_json_response(&mut stream, 200, &document, &[]).await,
        "/result" => {
            let status = if document.status == "pending" {
                202
            } else {
                200
            };
            write_json_response(&mut stream, status, &document, &[]).await
        }
        _ => write_json_response(&mut stream, 404, &ErrorBody::new("not found"), &[]).await,
    }
}

pub async fn execute_http_initiator(config: &HttpInitiatorConfig) -> Result<HttpInitiatorResult> {
    validate_initiator_config(config)?;
    if let Err(error) = wait_for_connector(config).await {
        return Ok(HttpInitiatorResult::failed(config, error.to_string()));
    }
    let mut stream = match TcpStream::connect(&config.target_addr).await {
        Ok(stream) => stream,
        Err(error) => {
            return Ok(HttpInitiatorResult::failed(
                config,
                format!("connect before request write: {error}"),
            ));
        }
    };
    let digest = sha256_hex(&config.body);
    let request = format!(
        "POST /integration/{} HTTP/1.1\r\nhost: connector\r\ncontent-type: application/octet-stream\r\nx-pathwarden-correlation: {}\r\nx-pathwarden-scenario: baseline\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        config.correlation_id,
        config.correlation_id,
        config.body.len(),
    );
    if let Err(error) = stream.write_all(request.as_bytes()).await {
        return Ok(HttpInitiatorResult::failed(
            config,
            format!("request header write failed; request will not be retried: {error}"),
        ));
    }
    if let Err(error) = stream.write_all(&config.body).await {
        return Ok(HttpInitiatorResult::failed(
            config,
            format!("request body write failed; request will not be retried: {error}"),
        ));
    }
    if let Err(error) = stream.flush().await {
        return Ok(HttpInitiatorResult::failed(
            config,
            format!("request flush failed; request will not be retried: {error}"),
        ));
    }
    let response = match tokio::time::timeout(
        config.response_timeout,
        read_http_response(&mut stream),
    )
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            return Ok(HttpInitiatorResult::failed(
                config,
                format!(
                    "response validation failed after write; request will not be retried: {error}"
                ),
            ));
        }
        Err(_) => {
            return Ok(HttpInitiatorResult::failed(
                config,
                "response timed out after write; request will not be retried",
            ));
        }
    };
    let target_header = response.headers.get("x-pathwarden-target").cloned();
    let target_body = match serde_json::from_slice::<HttpTargetResponse>(&response.body) {
        Ok(body) => body,
        Err(error) => {
            return Ok(HttpInitiatorResult::failed(
                config,
                format!("invalid target response JSON: {error}"),
            ));
        }
    };
    let mut result = HttpInitiatorResult {
        status: "passed".to_string(),
        correlation_id: config.correlation_id.clone(),
        request_digest: digest.clone(),
        response_status: Some(response.status),
        response_target: target_header.clone(),
        response_correlation_id: Some(target_body.correlation_id.clone()),
        response_digest: Some(target_body.request_digest.clone()),
        error: None,
    };
    let failure = if response.status != 200 {
        Some(format!("expected HTTP 200, received {}", response.status))
    } else if target_header.as_deref() != Some("received") {
        Some("expected x-pathwarden-target: received".to_string())
    } else if target_body.correlation_id != config.correlation_id {
        Some("response correlation identifier did not match request".to_string())
    } else if target_body.request_digest != digest {
        Some("response request digest did not match request body".to_string())
    } else {
        None
    };
    if let Some(error) = failure {
        result.status = "failed".to_string();
        result.error = Some(error);
    }
    Ok(result)
}

fn validate_initiator_config(config: &HttpInitiatorConfig) -> Result<()> {
    if config.target_addr.is_empty() {
        return Err(Error::bad_parameter(
            "HTTP initiator target must not be empty",
        ));
    }
    if config.body.is_empty() || config.body.len() > MAX_BODY_BYTES {
        return Err(Error::bad_parameter(
            "HTTP initiator body must contain 1 through 65536 bytes",
        ));
    }
    if config.correlation_id.is_empty()
        || config.correlation_id.len() > MAX_CORRELATION_BYTES
        || !config
            .correlation_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Error::bad_parameter(
            "HTTP initiator correlation identifier is invalid",
        ));
    }
    if config.connect_timeout.is_zero() || config.response_timeout.is_zero() {
        return Err(Error::bad_parameter(
            "HTTP initiator timeouts must be positive",
        ));
    }
    Ok(())
}

async fn wait_for_connector(config: &HttpInitiatorConfig) -> Result<()> {
    let deadline = tokio::time::Instant::now() + config.connect_timeout;
    loop {
        match TcpStream::connect(&config.target_addr).await {
            Ok(stream) => {
                drop(stream);
                return Ok(());
            }
            Err(error) if tokio::time::Instant::now() >= deadline => {
                return Err(Error::unavailable(format!(
                    "connector {} was not ready before timeout: {error}",
                    config.target_addr
                )));
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_response(stream: &mut TcpStream) -> Result<HttpResponse> {
    let mut raw = Vec::with_capacity(1024);
    let header_end = loop {
        if raw.len() >= MAX_HEADER_BYTES {
            return Err(Error::bad_parameter(
                "HTTP response headers exceed 16384 bytes",
            ));
        }
        let mut chunk = [0_u8; 1024];
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|error| Error::unavailable(format!("read HTTP response: {error}")))?;
        if read == 0 {
            return Err(Error::bad_parameter("HTTP response ended before headers"));
        }
        raw.extend_from_slice(&chunk[..read]);
        if let Some(position) = find_header_end(&raw) {
            break position;
        }
    };
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| Error::bad_parameter("HTTP response headers are not UTF-8"))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| Error::bad_parameter("HTTP response status is missing"))?;
    let mut status_parts = status_line.split_whitespace();
    if status_parts.next() != Some("HTTP/1.1") {
        return Err(Error::bad_parameter("expected an HTTP/1.1 response"));
    }
    let status = status_parts
        .next()
        .ok_or_else(|| Error::bad_parameter("HTTP response status is missing"))?
        .parse::<u16>()
        .map_err(|_| Error::bad_parameter("invalid HTTP response status"))?;
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Error::bad_parameter("malformed HTTP response header"))?;
        let value = value.trim();
        if value.len() > MAX_HEADER_VALUE_BYTES {
            return Err(Error::bad_parameter(
                "HTTP response header value exceeds 1024 bytes",
            ));
        }
        if headers
            .insert(name.trim().to_ascii_lowercase(), value.to_string())
            .is_some()
        {
            return Err(Error::bad_parameter("duplicate HTTP response header"));
        }
    }
    let body_length = headers
        .get("content-length")
        .ok_or_else(|| Error::bad_parameter("response content-length is required"))?
        .parse::<usize>()
        .map_err(|_| Error::bad_parameter("invalid response content-length"))?;
    if body_length > MAX_BODY_BYTES {
        return Err(Error::bad_parameter(
            "HTTP response body exceeds 65536 bytes",
        ));
    }
    let body_start = header_end + 4;
    let mut body = raw[body_start..].to_vec();
    if body.len() > body_length {
        body.truncate(body_length);
    }
    while body.len() < body_length {
        let remaining = body_length - body.len();
        let mut chunk = [0_u8; 4096];
        let read_length = remaining.min(chunk.len());
        let read = stream
            .read(&mut chunk[..read_length])
            .await
            .map_err(|error| Error::unavailable(format!("read HTTP response body: {error}")))?;
        if read == 0 {
            return Err(Error::bad_parameter(
                "HTTP response body ended before content-length",
            ));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

async fn read_control_path(stream: &mut TcpStream) -> Result<String> {
    let read_headers = async {
        let mut raw = Vec::with_capacity(512);
        loop {
            if raw.len() >= MAX_HEADER_BYTES {
                return Err(Error::bad_parameter(
                    "HTTP control headers exceed 16384 bytes",
                ));
            }
            let mut chunk = [0_u8; 512];
            let read = stream.read(&mut chunk).await.map_err(|error| {
                Error::unavailable(format!("read HTTP control request: {error}"))
            })?;
            if read == 0 {
                return Err(Error::bad_parameter(
                    "HTTP control request ended before headers",
                ));
            }
            raw.extend_from_slice(&chunk[..read]);
            if let Some(header_end) = find_header_end(&raw) {
                return Ok(raw[..header_end].to_vec());
            }
        }
    };
    let raw = tokio::time::timeout(Duration::from_secs(2), read_headers)
        .await
        .map_err(|_| Error::unavailable("HTTP control request timed out"))??;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| Error::bad_parameter("HTTP control headers are not UTF-8"))?;
    let request_line = text
        .split("\r\n")
        .next()
        .ok_or_else(|| Error::bad_parameter("HTTP control request line is missing"))?;
    let mut parts = request_line.split_whitespace();
    if parts.next() != Some("GET") {
        return Err(Error::bad_parameter("HTTP control endpoint requires GET"));
    }
    let path = parts
        .next()
        .ok_or_else(|| Error::bad_parameter("HTTP control path is missing"))?;
    if parts.next() != Some("HTTP/1.1") || parts.next().is_some() {
        return Err(Error::bad_parameter("expected an HTTP/1.1 control request"));
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(Error::bad_parameter("HTTP control path exceeds 512 bytes"));
    }
    Ok(path.to_string())
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

impl ErrorBody {
    fn new(error: impl Into<String>) -> Self {
        Self {
            error: error.into(),
        }
    }
}

async fn write_json_response<T: Serialize>(
    stream: &mut TcpStream,
    status: u16,
    body: &T,
    headers: &[(&str, &str)],
) -> Result<()> {
    let body = serde_json::to_vec(body)
        .map_err(|error| Error::unavailable(format!("encode HTTP response: {error}")))?;
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        500 => "Internal Server Error",
        _ => "Unknown",
    };
    let mut response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    )
    .into_bytes();
    for (name, value) in headers {
        response.extend_from_slice(name.as_bytes());
        response.extend_from_slice(b": ");
        response.extend_from_slice(value.as_bytes());
        response.extend_from_slice(b"\r\n");
    }
    response.extend_from_slice(b"\r\n");
    response.extend_from_slice(&body);
    stream
        .write_all(&response)
        .await
        .map_err(|error| Error::unavailable(format!("write HTTP response: {error}")))?;
    stream
        .flush()
        .await
        .map_err(|error| Error::unavailable(format!("flush HTTP response: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn raw_exchange(addr: std::net::SocketAddr, request: &[u8]) -> Result<Vec<u8>> {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|error| Error::unavailable(format!("test connect: {error}")))?;
        stream
            .write_all(request)
            .await
            .map_err(|error| Error::unavailable(format!("test write: {error}")))?;
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .map_err(|error| Error::unavailable(format!("test read: {error}")))?;
        Ok(response)
    }

    fn correlated_request(correlation_id: &str, body: &[u8], extra_headers: &str) -> Vec<u8> {
        let head = format!(
            "POST /integration/{correlation_id} HTTP/1.1\r\nhost: test\r\ncontent-type: application/octet-stream\r\nx-pathwarden-correlation: {correlation_id}\r\n{extra_headers}content-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        [head.as_bytes(), body].concat()
    }

    async fn start_responder() -> Result<(
        std::net::SocketAddr,
        Arc<ObservationStore>,
        CancellationToken,
        tokio::task::JoinHandle<Result<()>>,
    )> {
        let listener = bind_http_responder("127.0.0.1:0").await?;
        let addr = listener
            .local_addr()
            .map_err(|error| Error::unavailable(format!("test local address: {error}")))?;
        let observations = Arc::new(ObservationStore::default());
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(serve_http_responder(
            listener,
            observations.clone(),
            shutdown.clone(),
        ));
        Ok((addr, observations, shutdown, task))
    }

    #[tokio::test]
    async fn correlated_exchange_passes_and_records_once() -> Result<()> {
        let (addr, observations, shutdown, task) = start_responder().await?;
        let config = HttpInitiatorConfig {
            target_addr: addr.to_string(),
            correlation_id: "run-success".to_string(),
            body: b"request-body".to_vec(),
            connect_timeout: Duration::from_secs(1),
            response_timeout: Duration::from_secs(1),
        };
        let result = execute_http_initiator(&config).await?;
        assert_eq!(result.status, "passed");
        let observation = observations
            .get("run-success")
            .await
            .ok_or_else(|| Error::unavailable("missing successful observation"))?;
        assert_eq!(observation.observation_count, 1);
        assert_eq!(observation.body_sha256, sha256_hex(b"request-body"));
        shutdown.cancel();
        task.await
            .map_err(|error| Error::unavailable(format!("responder join: {error}")))??;
        Ok(())
    }

    async fn failed_fake_response(
        status: u16,
        target_header: Option<&str>,
        response_correlation: &str,
        response_digest: &str,
    ) -> Result<HttpInitiatorResult> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| Error::unavailable(format!("fake bind: {error}")))?;
        let addr = listener
            .local_addr()
            .map_err(|error| Error::unavailable(format!("fake address: {error}")))?;
        let response_correlation = response_correlation.to_string();
        let response_digest = response_digest.to_string();
        let target_header = target_header.map(str::to_string);
        let fake = tokio::spawn(async move {
            let (readiness, _) = listener
                .accept()
                .await
                .map_err(|error| Error::unavailable(format!("readiness accept: {error}")))?;
            drop(readiness);
            let (mut request, _) = listener
                .accept()
                .await
                .map_err(|error| Error::unavailable(format!("request accept: {error}")))?;
            let _ = read_http_request(&mut request).await?;
            let body = HttpTargetResponse {
                correlation_id: response_correlation,
                request_digest: response_digest,
            };
            let headers = target_header
                .as_deref()
                .map_or_else(Vec::new, |value| vec![("x-pathwarden-target", value)]);
            write_json_response(&mut request, status, &body, &headers).await?;
            match tokio::time::timeout(Duration::from_millis(250), listener.accept()).await {
                Err(_) => Ok(()),
                Ok(Ok(_)) => Err(Error::unavailable(
                    "initiator retried after writing request",
                )),
                Ok(Err(error)) => Err(Error::unavailable(format!("retry check failed: {error}"))),
            }
        });
        let result = execute_http_initiator(&HttpInitiatorConfig {
            target_addr: addr.to_string(),
            correlation_id: "run-invalid".to_string(),
            body: b"request-body".to_vec(),
            connect_timeout: Duration::from_secs(1),
            response_timeout: Duration::from_secs(1),
        })
        .await?;
        fake.await
            .map_err(|error| Error::unavailable(format!("fake join: {error}")))??;
        Ok(result)
    }

    #[tokio::test]
    async fn wrong_status_header_and_digest_fail_without_retry() -> Result<()> {
        let correct_digest = sha256_hex(b"request-body");
        let wrong_status =
            failed_fake_response(500, Some("received"), "run-invalid", &correct_digest).await?;
        assert_eq!(wrong_status.status, "failed");

        let wrong_header =
            failed_fake_response(200, Some("wrong"), "run-invalid", &correct_digest).await?;
        assert_eq!(wrong_header.status, "failed");

        let wrong_digest =
            failed_fake_response(200, Some("received"), "run-invalid", "incorrect").await?;
        assert_eq!(wrong_digest.status, "failed");
        Ok(())
    }

    #[tokio::test]
    async fn connection_failure_before_write_is_terminal() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| Error::unavailable(format!("unused bind: {error}")))?;
        let addr = listener
            .local_addr()
            .map_err(|error| Error::unavailable(format!("unused address: {error}")))?;
        drop(listener);
        let result = execute_http_initiator(&HttpInitiatorConfig {
            target_addr: addr.to_string(),
            correlation_id: "run-connect-failure".to_string(),
            body: b"request-body".to_vec(),
            connect_timeout: Duration::from_millis(150),
            response_timeout: Duration::from_secs(1),
        })
        .await?;
        assert_eq!(result.status, "failed");
        assert!(result
            .error
            .as_deref()
            .is_some_and(|error| error.contains("not ready before timeout")));
        Ok(())
    }

    #[tokio::test]
    async fn duplicate_request_is_rejected_and_counted() -> Result<()> {
        let (addr, observations, shutdown, task) = start_responder().await?;
        let request = correlated_request("run-duplicate", b"body", "");
        let first = raw_exchange(addr, &request).await?;
        let second = raw_exchange(addr, &request).await?;
        assert!(first.starts_with(b"HTTP/1.1 200"));
        assert!(second.starts_with(b"HTTP/1.1 409"));
        let observation = observations
            .get("run-duplicate")
            .await
            .ok_or_else(|| Error::unavailable("missing duplicate observation"))?;
        assert_eq!(observation.observation_count, 2);
        shutdown.cancel();
        task.await
            .map_err(|error| Error::unavailable(format!("responder join: {error}")))??;
        Ok(())
    }

    #[tokio::test]
    async fn observations_redact_secret_headers_and_enforce_bounds() -> Result<()> {
        let (addr, observations, shutdown, task) = start_responder().await?;
        let request = correlated_request(
            "run-redaction",
            b"body",
            "authorization: Bearer secret-value\r\nx-pathwarden-scenario: baseline\r\n",
        );
        let response = raw_exchange(addr, &request).await?;
        assert!(response.starts_with(b"HTTP/1.1 200"));
        let observation = observations
            .get("run-redaction")
            .await
            .ok_or_else(|| Error::unavailable("missing redaction observation"))?;
        assert!(!observation.selected_headers.contains_key("authorization"));
        let oversized = format!(
            "POST /integration/run-large HTTP/1.1\r\nx-pathwarden-correlation: run-large\r\ncontent-length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        let response = raw_exchange(addr, oversized.as_bytes()).await?;
        assert!(response.starts_with(b"HTTP/1.1 400"));
        shutdown.cancel();
        task.await
            .map_err(|error| Error::unavailable(format!("responder join: {error}")))??;
        Ok(())
    }

    #[tokio::test]
    async fn control_endpoints_have_stable_pending_and_terminal_documents() -> Result<()> {
        let listener = bind_http_control("127.0.0.1:0").await?;
        let addr = listener
            .local_addr()
            .map_err(|error| Error::unavailable(format!("control address: {error}")))?;
        let store = Arc::new(InitiatorResultStore::default());
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(serve_initiator_control(
            listener,
            store.clone(),
            shutdown.clone(),
        ));
        let request = b"GET /result HTTP/1.1\r\nhost: test\r\n\r\n";
        let pending = raw_exchange(addr, request).await?;
        assert!(pending.starts_with(b"HTTP/1.1 202"));
        store
            .set_terminal(HttpInitiatorResult {
                status: "passed".to_string(),
                correlation_id: "run-control".to_string(),
                request_digest: "digest".to_string(),
                response_status: Some(200),
                response_target: Some("received".to_string()),
                response_correlation_id: Some("run-control".to_string()),
                response_digest: Some("digest".to_string()),
                error: None,
            })
            .await?;
        let terminal = raw_exchange(addr, request).await?;
        assert!(terminal.starts_with(b"HTTP/1.1 200"));
        assert!(String::from_utf8_lossy(&terminal).contains("\"status\":\"passed\""));
        shutdown.cancel();
        task.await
            .map_err(|error| Error::unavailable(format!("control join: {error}")))??;
        Ok(())
    }

    #[tokio::test]
    async fn responder_shutdown_is_bounded() -> Result<()> {
        let (_addr, _observations, shutdown, task) = start_responder().await?;
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .map_err(|_| Error::unavailable("responder did not stop"))?
            .map_err(|error| Error::unavailable(format!("responder join: {error}")))??;
        Ok(())
    }
}
