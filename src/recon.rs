use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use reqwest::{blocking::Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

pub const DEFAULT_MAX_JS_CHUNKS: usize = 10;
pub const MAX_JS_CHUNKS_LIMIT: usize = 16;
pub const MAX_JS_CHUNK_BYTES: usize = 768 * 1024;
pub const MAX_HTML_BYTES: usize = 1024 * 1024;
pub const MAX_WELL_KNOWN_BYTES: usize = 64 * 1024;
pub const MAX_PARAM_HINTS: usize = 100;

const MAX_STATIC_ENDPOINTS: usize = 250;
const MAX_CLIENT_ROUTES: usize = 250;
const MAX_PROXY_REQUEST_HEAD_BYTES: usize = 64 * 1024;
const MAX_PROXY_REQUEST_BODY_BYTES: usize = 1024 * 1024;
const MAX_PROXY_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_WIRE_PREVIEW_CHARS: usize = 4096;
const MAX_RESPONSE_PREVIEW_CHARS: usize = 2048;

const SECURITY_HEADERS: &[&str] = &[
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
];

const WELL_KNOWN_PATHS: &[&str] = &[
    "/robots.txt",
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
    "/.well-known/oauth-protected-resource",
    "/sitemap.xml",
    "/ftp",
];

const PARAM_NOISE_WORDS: &[&str] = &[
    "true",
    "false",
    "null",
    "undefined",
    "function",
    "return",
    "const",
    "let",
    "var",
    "method",
    "headers",
    "content-type",
    "application",
    "json",
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "head",
    "options",
    "body",
    "credentials",
    "mode",
    "cache",
    "signal",
    "status",
    "ok",
    "data",
    "error",
    "message",
    "default",
    "async",
    "await",
    "import",
    "export",
    "from",
    "this",
    "self",
    "window",
    "document",
    "length",
    "type",
    "value",
    "name",
    "path",
    "url",
    "href",
    "src",
    "class",
    "style",
    "width",
    "height",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WellKnownHit {
    pub path: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub snippet: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconReport {
    pub target: String,
    pub title: Option<String>,
    pub status: Option<u16>,
    pub security_headers: BTreeMap<String, String>,
    pub missing_security_headers: Vec<String>,
    pub discovered_scripts: Vec<String>,
    pub static_endpoints: Vec<String>,
    pub client_routes: Vec<String>,
    pub param_hints: Vec<String>,
    pub well_known_hits: Vec<WellKnownHit>,
    pub js_chunks_scanned: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedTransaction {
    pub tx_id: String,
    pub timestamp: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub duration_ms: u64,
    pub request_wire: String,
    pub response_preview: String,
    pub response_sha256: String,
}

pub struct RecordingProxy {
    listen_addr: SocketAddr,
    allowed_target: SocketAddr,
    log_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RecordingProxy {
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn allowed_target(&self) -> SocketAddr {
        self.allowed_target
    }

    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.listen_addr, Duration::from_millis(50));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RecordingProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn run_local_recon(address: SocketAddr, max_chunks: usize) -> Result<ReconReport> {
    ensure!(
        address.ip().is_loopback(),
        "local recon only accepts loopback targets; refused {address}"
    );

    let effective_max_chunks = if max_chunks == 0 {
        DEFAULT_MAX_JS_CHUNKS
    } else {
        max_chunks.min(MAX_JS_CHUNKS_LIMIT)
    };

    let client = Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(5))
        .no_proxy()
        .user_agent("august-cyber-recon/0.2")
        .build()
        .context("building local recon HTTP client")?;

    let base_url_str = format!("http://{address}/");
    let base_url = Url::parse(&base_url_str).context("parsing local recon base URL")?;

    let mut security_headers = BTreeMap::new();
    let mut missing_security_headers = Vec::new();
    let mut discovered_scripts = BTreeSet::new();
    let mut static_endpoints = BTreeSet::new();
    let mut client_routes = BTreeSet::new();
    let mut param_hints = BTreeSet::new();
    let mut js_chunks_scanned = 0usize;

    let response = client
        .get(base_url.clone())
        .send()
        .with_context(|| format!("fetching {base_url_str}"))?;

    let status = Some(response.status().as_u16());
    for &header_name in SECURITY_HEADERS {
        if let Some(val) = response.headers().get(header_name)
            && let Ok(text) = val.to_str()
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                security_headers.insert(header_name.to_string(), trimmed.to_string());
                continue;
            }
        }
        missing_security_headers.push(header_name.to_string());
    }

    let html = read_bounded_string(response, MAX_HTML_BYTES)?;
    let title = extract_html_title(&html);

    // Harvest script sources, inline scripts, and anchor hrefs from root HTML
    for raw_src in extract_html_tag_attr(&html, "script", "src") {
        if let Ok(resolved) = base_url.join(&raw_src)
            && is_same_loopback_origin(&resolved, address)
        {
            discovered_scripts.insert(resolved.to_string());
        }
    }

    for inline_js in extract_inline_scripts(&html) {
        let (eps, routes, params) = extract_endpoints_from_js(&inline_js);
        merge_capped(&mut static_endpoints, eps, MAX_STATIC_ENDPOINTS);
        merge_capped(&mut client_routes, routes, MAX_CLIENT_ROUTES);
        merge_capped(&mut param_hints, params, MAX_PARAM_HINTS);
    }

    for raw_href in extract_html_tag_attr(&html, "a", "href") {
        if let Ok(resolved) = base_url.join(&raw_href)
            && is_same_loopback_origin(&resolved, address)
        {
            let p = resolved.path();
            if let Some(q) = resolved.query() {
                collect_query_params(q, &mut param_hints);
            }
            if is_api_endpoint_path(p) {
                insert_capped(&mut static_endpoints, p.to_string(), MAX_STATIC_ENDPOINTS);
            } else if is_valid_client_route(p) {
                insert_capped(&mut client_routes, p.to_string(), MAX_CLIENT_ROUTES);
            }
        }
    }

    // Layer 1: fetch up to `effective_max_chunks` same-origin JS bundles (max 768 KiB each)
    for script_url in discovered_scripts.iter().take(effective_max_chunks) {
        let parsed = match Url::parse(script_url) {
            Ok(u) if is_same_loopback_origin(&u, address) => u,
            _ => continue,
        };
        let resp = match client.get(parsed).send() {
            Ok(r) => r,
            Err(_) => continue,
        };
        if !resp.status().is_success() {
            continue;
        }
        let body = match read_bounded_string(resp, MAX_JS_CHUNK_BYTES) {
            Ok(s) => s,
            Err(_) => continue,
        };
        js_chunks_scanned += 1;
        let (eps, routes, params) = extract_endpoints_from_js(&body);
        merge_capped(&mut static_endpoints, eps, MAX_STATIC_ENDPOINTS);
        merge_capped(&mut client_routes, routes, MAX_CLIENT_ROUTES);
        merge_capped(&mut param_hints, params, MAX_PARAM_HINTS);
    }

    // Probe well-known discovery paths (2xx only)
    let mut well_known_hits = Vec::new();
    for &wk_path in WELL_KNOWN_PATHS {
        let probe_url = match base_url.join(wk_path) {
            Ok(u) => u,
            Err(_) => continue,
        };
        let resp = match client.get(probe_url).send() {
            Ok(r) => r,
            Err(_) => continue,
        };
        if !resp.status().is_success() {
            continue;
        }
        let hit_status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string());
        let body = read_bounded_string(resp, MAX_WELL_KNOWN_BYTES).unwrap_or_default();

        if wk_path == "/robots.txt" {
            harvest_robots_paths(&body, &mut static_endpoints, &mut client_routes);
        }

        let snippet = compact_snippet(&body, 400);
        well_known_hits.push(WellKnownHit {
            path: wk_path.to_string(),
            status: hit_status,
            content_type,
            snippet,
        });
    }

    Ok(ReconReport {
        target: base_url_str,
        title,
        status,
        security_headers,
        missing_security_headers,
        discovered_scripts: discovered_scripts.into_iter().collect(),
        static_endpoints: static_endpoints.into_iter().collect(),
        client_routes: client_routes.into_iter().collect(),
        param_hints: param_hints.into_iter().collect(),
        well_known_hits,
        js_chunks_scanned,
    })
}

pub fn extract_endpoints_from_js(
    js: &str,
) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
    let mut endpoints = BTreeSet::new();
    let mut routes = BTreeSet::new();
    let mut param_hints = BTreeSet::new();

    let bytes = js.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b == b'\'' || b == b'"' || b == b'`' {
            let start = i;
            let quote = b;
            i += 1;
            let content_start = i;
            let mut content_end = i;
            let mut closed = false;
            while i < len {
                let c = bytes[i];
                if c == b'\\' {
                    i = (i + 2).min(len);
                    continue;
                }
                if c == quote {
                    content_end = i;
                    closed = true;
                    i += 1;
                    break;
                }
                if c == b'\n' && quote != b'`' {
                    break;
                }
                if i - content_start > 512 {
                    break;
                }
                i += 1;
            }
            if !closed || content_end <= content_start {
                continue;
            }
            let literal = &js[content_start..content_end];
            if !literal.starts_with('/') {
                continue;
            }

            // Split off fragment and query string
            let without_frag = literal.split('#').next().unwrap_or(literal);
            let (raw_path, raw_query) = match without_frag.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (without_frag, None),
            };

            let normalized_path = normalize_template_path(raw_path, &mut param_hints);
            let trimmed_path = normalized_path.trim_end_matches(['.', ',', ';', ')']);

            if is_api_endpoint_path(trimmed_path) && is_clean_path(trimmed_path, 2, 180) {
                insert_capped(&mut endpoints, trimmed_path.to_string(), MAX_STATIC_ENDPOINTS);
                collect_path_params(trimmed_path, &mut param_hints);
                if let Some(q) = raw_query {
                    collect_query_params(q, &mut param_hints);
                }
                // Inspect nearby JSON/object literal keys after this API endpoint string
                let lookahead_end = (i + 240).min(len);
                let lookahead = safe_utf8_slice(js, i, lookahead_end);
                harvest_nearby_object_keys(lookahead, &mut param_hints);
            } else if is_router_context(js, start) && is_valid_client_route(trimmed_path) {
                insert_capped(&mut routes, trimmed_path.to_string(), MAX_CLIENT_ROUTES);
                collect_path_params(trimmed_path, &mut param_hints);
                if let Some(q) = raw_query {
                    collect_query_params(q, &mut param_hints);
                }
            }
        } else {
            i += 1;
        }
    }

    // Harvest explicit searchParams.set/append/get('key') and params/query: { ... }
    harvest_search_params_calls(js, &mut param_hints);
    harvest_named_object_blocks(js, "params", &mut param_hints);
    harvest_named_object_blocks(js, "query", &mut param_hints);

    (endpoints, routes, param_hints)
}

pub fn run_remote_browser_recon(
    worker_url: &str,
    token: &str,
    target_url: &str,
    allowed_hosts: &[String],
    shell_probe: bool,
) -> Result<Value> {
    ensure!(!token.trim().is_empty(), "browser recon bearer token is required");
    ensure!(
        !allowed_hosts.is_empty(),
        "allowed_hosts must contain at least one verified target host"
    );

    let parsed_worker = Url::parse(worker_url.trim()).context("parsing worker_url")?;
    ensure!(
        matches!(parsed_worker.scheme(), "https" | "http"),
        "worker_url must use http:// or https://"
    );

    let parsed_target = Url::parse(target_url.trim()).context("parsing target_url")?;
    ensure!(
        parsed_target.scheme() == "https",
        "remote browser recon requires an https:// target_url"
    );

    let endpoint = format!("{}/v1/recon/inspect", worker_url.trim().trim_end_matches('/'));
    let client = Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(45))
        .user_agent("august-cyber-cli/0.2")
        .build()
        .context("building remote browser recon HTTP client")?;

    let payload = json!({
        "url": target_url.trim(),
        "allowed_domains": allowed_hosts,
        "shell_probe": shell_probe,
        "harvest_js": true,
    });

    let response = client
        .post(&endpoint)
        .bearer_auth(token.trim())
        .json(&payload)
        .send()
        .with_context(|| format!("calling remote browser recon worker at {endpoint}"))?;

    let status = response.status();
    let body_text = read_bounded_string(response, MAX_HTML_BYTES)
        .context("reading remote browser recon worker response")?;

    if !status.is_success() {
        let detail = serde_json::from_str::<Value>(&body_text)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .unwrap_or_else(|| compact_snippet(&body_text, 240));
        bail!("remote browser recon worker returned HTTP {}: {}", status.as_u16(), detail);
    }

    serde_json::from_str::<Value>(&body_text).context("parsing remote browser recon JSON response")
}

pub fn start_recording_proxy(
    allowed_target: SocketAddr,
    log_path: PathBuf,
) -> Result<RecordingProxy> {
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    start_recording_proxy_on(bind_addr, allowed_target, log_path)
}

pub fn start_recording_proxy_on(
    bind_addr: SocketAddr,
    allowed_target: SocketAddr,
    log_path: PathBuf,
) -> Result<RecordingProxy> {
    ensure!(
        bind_addr.ip().is_loopback(),
        "recording proxy must bind strictly on a loopback interface; refused {bind_addr}"
    );

    if let Some(parent) = log_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating proxy log directory {}", parent.display()))?;
    }
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("opening proxy log file {}", log_path.display()))?;

    let listener = TcpListener::bind(bind_addr)
        .with_context(|| format!("binding local recording proxy on {bind_addr}"))?;
    let listen_addr = listener.local_addr().context("reading bound proxy address")?;
    listener
        .set_nonblocking(true)
        .context("setting recording proxy listener nonblocking")?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_worker = Arc::clone(&shutdown);
    let log_sink = Arc::new(Mutex::new(log_file));
    let tx_counter = Arc::new(AtomicU64::new(1));

    let handle = thread::Builder::new()
        .name("august-recording-proxy".to_string())
        .spawn(move || {
            while !shutdown_worker.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        if shutdown_worker.load(Ordering::SeqCst) {
                            break;
                        }
                        let _ = handle_proxy_connection(
                            stream,
                            allowed_target,
                            &log_sink,
                            &tx_counter,
                        );
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        })
        .context("spawning local recording proxy thread")?;

    Ok(RecordingProxy {
        listen_addr,
        allowed_target,
        log_path,
        shutdown,
        handle: Some(handle),
    })
}

fn handle_proxy_connection(
    mut client: TcpStream,
    allowed_target: SocketAddr,
    log_sink: &Arc<Mutex<File>>,
    tx_counter: &Arc<AtomicU64>,
) -> Result<()> {
    let _ = client.set_nonblocking(false);
    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));

    let started = Instant::now();
    let Some(req) = read_http_request(&mut client)? else {
        return Ok(());
    };

    if req.method.eq_ignore_ascii_case("CONNECT") {
        write_simple_http_response(
            &mut client,
            403,
            "Forbidden",
            r#"{"error":"CONNECT tunneling is forbidden by recording proxy"}"#,
        )?;
        return Ok(());
    }

    let (target_host, target_port, origin_path) = match resolve_proxy_request_target(&req) {
        Ok(resolved) => resolved,
        Err(status_code) => {
            let (reason, body) = if status_code == 400 {
                ("Bad Request", r#"{"error":"malformed HTTP request"}"#)
            } else {
                ("Forbidden", r#"{"error":"target host not allowed by recording proxy"}"#)
            };
            write_simple_http_response(&mut client, status_code, reason, body)?;
            return Ok(());
        }
    };

    if !target_matches_allowed(&target_host, target_port, allowed_target) {
        write_simple_http_response(
            &mut client,
            403,
            "Forbidden",
            r#"{"error":"target host not allowed by recording proxy"}"#,
        )?;
        return Ok(());
    }

    let forward_wire = build_forwarded_request(&req, &origin_path, allowed_target);
    let mut upstream = TcpStream::connect_timeout(&allowed_target, Duration::from_secs(5))
        .with_context(|| format!("connecting to allowed target {allowed_target}"))?;
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));

    upstream
        .write_all(&forward_wire)
        .context("writing forwarded HTTP request")?;
    upstream.flush().context("flushing forwarded HTTP request")?;

    let raw_response = read_http_response(&mut upstream)?;
    let duration_ms = started.elapsed().as_millis() as u64;
    let status = parse_http_status_code(&raw_response).unwrap_or(502);

    let seq = tx_counter.fetch_add(1, Ordering::Relaxed);
    let tx_id = format!("tx-{seq:06}");
    let response_sha256 = hex::encode(Sha256::digest(&raw_response));
    let request_wire = truncate_lossy(&forward_wire, MAX_WIRE_PREVIEW_CHARS);
    let response_preview = truncate_lossy(&raw_response, MAX_RESPONSE_PREVIEW_CHARS);

    let record = RecordedTransaction {
        tx_id,
        timestamp: Utc::now().to_rfc3339(),
        method: req.method,
        path: origin_path,
        status,
        duration_ms,
        request_wire,
        response_preview,
        response_sha256,
    };

    // Persist and flush the JSONL record before returning bytes to the caller
    // so downstream readers immediately observe the recorded transaction.
    if let Ok(mut file) = log_sink.lock() {
        let line = serde_json::to_string(&record)?;
        writeln!(file, "{line}")?;
        file.flush()?;
    }

    client
        .write_all(&raw_response)
        .context("writing proxied response to client")?;
    client.flush().ok();
    Ok(())
}

struct ParsedHttpRequest {
    method: String,
    raw_target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Result<Option<ParsedHttpRequest>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end;

    loop {
        if buf.len() > MAX_PROXY_REQUEST_HEAD_BYTES {
            bail!("HTTP request headers exceed maximum size");
        }
        match stream.read(&mut tmp) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                bail!("unexpected EOF before end of HTTP request headers");
            }
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = find_crlf_crlf(&buf) {
                    head_end = pos + 4;
                    break;
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(err).context("timed out reading HTTP request headers");
            }
            Err(err) => return Err(err).context("reading HTTP request headers"),
        }
    }

    let head_str = String::from_utf8_lossy(&buf[..head_end - 4]);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let raw_target = parts.next().unwrap_or_default().to_string();
    let _version = parts.next().unwrap_or_default();
    if method.is_empty() || raw_target.is_empty() {
        return Ok(None);
    }

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim().to_string();
            let val = v.trim().to_string();
            if name.eq_ignore_ascii_case("content-length")
                && let Ok(parsed) = val.parse::<usize>()
            {
                content_length = parsed.min(MAX_PROXY_REQUEST_BODY_BYTES);
            }
            headers.push((name, val));
        }
    }

    let mut body = buf[head_end..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(tmp.len());
        match stream.read(&mut tmp[..to_read]) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(err) => return Err(err).context("reading HTTP request body"),
        }
    }
    body.truncate(content_length);

    Ok(Some(ParsedHttpRequest {
        method,
        raw_target,
        headers,
        body,
    }))
}

fn resolve_proxy_request_target(req: &ParsedHttpRequest) -> std::result::Result<(String, u16, String), u16> {
    let host_header = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str());

    if req.raw_target.starts_with("http://") {
        let parsed = Url::parse(&req.raw_target).map_err(|_| 400u16)?;
        let host = parsed.host_str().ok_or(400u16)?.to_lowercase();
        let port = parsed.port_or_known_default().ok_or(400u16)?;
        if let Some(hh) = host_header {
            let (hh_host, hh_port) = parse_host_header(hh).ok_or(400u16)?;
            if hh_host != host || hh_port != port {
                return Err(403);
            }
        }
        let mut origin_path = parsed.path().to_string();
        if origin_path.is_empty() {
            origin_path.push('/');
        }
        if let Some(q) = parsed.query() {
            origin_path.push('?');
            origin_path.push_str(q);
        }
        Ok((host, port, origin_path))
    } else if req.raw_target.contains("://") {
        Err(403)
    } else if req.raw_target.starts_with('/') {
        let hh = host_header.ok_or(400u16)?;
        let (host, port) = parse_host_header(hh).ok_or(400u16)?;
        Ok((host, port, req.raw_target.clone()))
    } else {
        Err(400)
    }
}

fn parse_host_header(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip_part, after) = rest.split_once(']')?;
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str.parse::<u16>().ok()?
        } else if after.is_empty() {
            80
        } else {
            return None;
        };
        return Some((ip_part.to_lowercase(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_lowercase(), port))
    } else {
        Some((trimmed.to_lowercase(), 80))
    }
}

fn target_matches_allowed(host: &str, port: u16, allowed_target: SocketAddr) -> bool {
    if port != allowed_target.port() {
        return false;
    }
    let clean_host = host.trim_matches(['[', ']']);
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        return ip == allowed_target.ip();
    }
    clean_host.eq_ignore_ascii_case("localhost") && allowed_target.ip().is_loopback()
}

fn build_forwarded_request(
    req: &ParsedHttpRequest,
    origin_path: &str,
    allowed_target: SocketAddr,
) -> Vec<u8> {
    let mut wire = Vec::with_capacity(256 + req.body.len());
    let _ = write!(wire, "{} {} HTTP/1.1\r\n", req.method, origin_path);
    let _ = write!(wire, "Host: {allowed_target}\r\n");
    let _ = write!(wire, "Connection: close\r\n");

    let mut has_content_length = false;
    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "proxy-connection"
                | "proxy-authorization"
                | "keep-alive"
                | "te"
                | "transfer-encoding"
        ) {
            continue;
        }
        if lower == "content-length" {
            has_content_length = true;
        }
        let _ = write!(wire, "{name}: {value}\r\n");
    }
    if !req.body.is_empty() && !has_content_length {
        let _ = write!(wire, "Content-Length: {}\r\n", req.body.len());
    }
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(&req.body);
    wire
}

fn read_http_response(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut head_end: Option<usize> = None;
    let mut expected_total: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        if buf.len() >= MAX_PROXY_RESPONSE_BYTES {
            break;
        }
        if let Some(target_len) = expected_total
            && buf.len() >= target_len
        {
            break;
        }
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                let allowed = (MAX_PROXY_RESPONSE_BYTES - buf.len()).min(n);
                buf.extend_from_slice(&tmp[..allowed]);
                if head_end.is_none()
                    && let Some(pos) = find_crlf_crlf(&buf)
                {
                    let h_end = pos + 4;
                    head_end = Some(h_end);
                    let headers_text = String::from_utf8_lossy(&buf[..pos]);
                    for line in headers_text.split("\r\n").skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length")
                                && let Ok(cl) = v.trim().parse::<usize>()
                            {
                                expected_total = Some((h_end + cl).min(MAX_PROXY_RESPONSE_BYTES));
                            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                                && v.to_ascii_lowercase().contains("chunked")
                            {
                                is_chunked = true;
                            }
                        }
                    }
                }
                if is_chunked
                    && let Some(h_end) = head_end
                    && buf[h_end..].windows(5).any(|w| w == b"0\r\n\r\n")
                {
                    break;
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                if head_end.is_some() {
                    break;
                }
                return Err(err).context("timed out reading upstream HTTP response");
            }
            Err(err) => return Err(err).context("reading upstream HTTP response"),
        }
    }

    Ok(buf)
}

fn write_simple_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> Result<()> {
    let payload = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;
    Ok(())
}

fn parse_http_status_code(raw: &[u8]) -> Option<u16> {
    let end = raw
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(raw.len().min(64));
    let line = std::str::from_utf8(&raw[..end]).ok()?;
    let code_str = line.split_whitespace().nth(1)?;
    code_str.parse::<u16>().ok()
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn truncate_lossy(bytes: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.chars().take(max_chars).collect()
}

fn read_bounded_string(response: reqwest::blocking::Response, max_bytes: usize) -> Result<String> {
    let mut buf = Vec::new();
    response
        .take(max_bytes as u64)
        .read_to_end(&mut buf)
        .context("reading bounded HTTP response body")?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn is_same_loopback_origin(url: &Url, address: SocketAddr) -> bool {
    if url.scheme() != "http" {
        return false;
    }
    let Some(port) = url.port_or_known_default() else {
        return false;
    };
    if port != address.port() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    target_matches_allowed(host, port, address)
}

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start_tag = lower.find("<title")?;
    let after_open = html[start_tag..].find('>')? + start_tag + 1;
    let end_rel = lower[after_open..].find("</title>")?;
    let raw = &html[after_open..after_open + end_rel];
    let cleaned = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.chars().take(200).collect())
    }
}

fn extract_html_tag_attr(html: &str, tag: &str, attr: &str) -> Vec<String> {
    let mut results = Vec::new();
    let lower = html.to_ascii_lowercase();
    let needle = format!("<{tag}");
    let attr_lower = attr.to_ascii_lowercase();
    let mut pos = 0usize;

    while let Some(rel) = lower[pos..].find(&needle) {
        let tag_start = pos + rel;
        let after_name = tag_start + needle.len();
        if after_name >= lower.len() {
            break;
        }
        let next_b = lower.as_bytes()[after_name];
        if !next_b.is_ascii_whitespace() && next_b != b'>' && next_b != b'/' {
            pos = after_name;
            continue;
        }
        let Some(end_rel) = lower[after_name..].find('>') else {
            break;
        };
        let tag_end = after_name + end_rel;
        let attrs_slice = &html[after_name..tag_end];
        if let Some(val) = extract_attribute_value(attrs_slice, &attr_lower) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                results.push(trimmed.to_string());
            }
        }
        pos = tag_end + 1;
    }
    results
}

fn extract_attribute_value<'a>(attrs: &'a str, target_attr_lower: &str) -> Option<&'a str> {
    let bytes = attrs.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_') {
            i += 1;
        }
        let name_end = i;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'=' {
            if name_end == name_start {
                i += 1;
            }
            continue;
        }
        i += 1; // skip '='
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let (val_start, val_end) = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let vs = i;
            while i < len && bytes[i] != quote {
                i += 1;
            }
            let ve = i;
            if i < len {
                i += 1;
            }
            (vs, ve)
        } else {
            let vs = i;
            while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                i += 1;
            }
            (vs, i)
        };

        if attrs[name_start..name_end].eq_ignore_ascii_case(target_attr_lower) {
            return Some(&attrs[val_start..val_end]);
        }
    }
    None
}

fn extract_inline_scripts(html: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut pos = 0usize;

    while let Some(rel) = lower[pos..].find("<script") {
        let tag_start = pos + rel;
        let after_name = tag_start + 7;
        if after_name >= lower.len() {
            break;
        }
        let next_b = lower.as_bytes()[after_name];
        if !next_b.is_ascii_whitespace() && next_b != b'>' {
            pos = after_name;
            continue;
        }
        let Some(open_end_rel) = lower[after_name..].find('>') else {
            break;
        };
        let open_end = after_name + open_end_rel;
        let attrs = &html[after_name..open_end];
        let body_start = open_end + 1;
        let Some(close_rel) = lower[body_start..].find("</script>") else {
            break;
        };
        let body_end = body_start + close_rel;
        if extract_attribute_value(attrs, "src").is_none() {
            let script_body = html[body_start..body_end].trim();
            if !script_body.is_empty() {
                blocks.push(script_body.to_string());
            }
        }
        pos = body_end + 9;
    }
    blocks
}

fn is_api_endpoint_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    const EXACT: &[&str] = &["/graphql", "/ftp", "/swagger", "/openapi", "/api-docs"];
    if EXACT.contains(&lower.as_str()) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "/api/",
        "/rest/",
        "/v1/",
        "/v2/",
        "/v3/",
        "/graphql/",
        "/auth/",
        "/admin/",
        "/ftp/",
        "/assets/",
        "/swagger/",
        "/swagger.",
        "/openapi/",
        "/openapi.",
        "/api-docs/",
    ];
    PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn is_static_asset_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    const EXTS: &[&str] = &[
        ".js", ".mjs", ".cjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
        ".webp", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".pdf",
    ];
    EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn is_clean_path(path: &str, min_len: usize, max_len: usize) -> bool {
    path.starts_with('/')
        && path.len() >= min_len
        && path.len() <= max_len
        && !path.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
}

fn is_valid_client_route(path: &str) -> bool {
    if !is_clean_path(path, 1, 120) || is_static_asset_path(path) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    !matches!(
        lower.as_str(),
        "/graphql" | "/swagger" | "/openapi" | "/api-docs"
    ) && !["/api/", "/rest/", "/v1/", "/v2/", "/v3/", "/graphql/", "/assets/"]
        .iter()
        .any(|p| lower.starts_with(p))
}

fn is_router_context(js: &str, quote_pos: usize) -> bool {
    let lookback_start = quote_pos.saturating_sub(40);
    let prefix = safe_utf8_slice(js, lookback_start, quote_pos).trim_end();
    let lower = prefix.to_ascii_lowercase();

    const COLON_KEYS: &[&str] = &[
        "path:",
        "path =",
        "path=",
        "route:",
        "to:",
        "to=",
        "href:",
        "href=",
        "redirect:",
        "redirectto:",
    ];
    for key in COLON_KEYS {
        if let Some(before) = lower.strip_suffix(key) {
            let boundary_ok = before
                .as_bytes()
                .last()
                .map(|b| !b.is_ascii_alphanumeric() && *b != b'_')
                .unwrap_or(true);
            if boundary_ok {
                return true;
            }
        }
    }

    const CALL_PREFIXES: &[&str] = &["navigate(", "push(", "replace("];
    for call in CALL_PREFIXES {
        if let Some(before) = lower.strip_suffix(call) {
            let boundary_ok = before
                .as_bytes()
                .last()
                .map(|b| !b.is_ascii_alphanumeric() && *b != b'_')
                .unwrap_or(true);
            if boundary_ok {
                return true;
            }
        }
    }

    false
}

fn normalize_template_path(raw: &str, param_hints: &mut BTreeSet<String>) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(idx) = rest.find("${") {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 2..];
        if let Some(close) = after.find('}') {
            let expr = after[..close].trim();
            if let Some(ident) = expr.rsplit('.').next() {
                add_param_hint(param_hints, ident);
            }
            out.push_str(":param");
            rest = &after[close + 1..];
        } else {
            out.push_str(&rest[idx..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn collect_path_params(path: &str, param_hints: &mut BTreeSet<String>) {
    for seg in path.split('/') {
        if let Some(name) = seg.strip_prefix(':') {
            if name != "param" {
                add_param_hint(param_hints, name);
            }
        } else if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            add_param_hint(param_hints, inner);
        }
    }
}

fn collect_query_params(query: &str, param_hints: &mut BTreeSet<String>) {
    for pair in query.split('&') {
        if let Some((key, _)) = pair.split_once('=') {
            add_param_hint(param_hints, key);
        }
    }
}

fn harvest_nearby_object_keys(slice: &str, param_hints: &mut BTreeSet<String>) {
    let bytes = slice.as_bytes();
    let mut last_open: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'{' {
            last_open = Some(idx);
        } else if b == b'}'
            && let Some(open) = last_open.take()
        {
            let inner = &slice[open + 1..idx];
            if inner.len() <= 240 {
                extract_object_keys(inner, param_hints);
            }
        }
    }
}

fn harvest_named_object_blocks(js: &str, keyword: &str, param_hints: &mut BTreeSet<String>) {
    let needle = format!("{keyword}:");
    let mut pos = 0usize;
    while let Some(rel) = js[pos..].find(&needle) {
        let start = pos + rel;
        let boundary_ok = start == 0
            || !js.as_bytes()[start - 1].is_ascii_alphanumeric()
                && js.as_bytes()[start - 1] != b'_';
        let after = start + needle.len();
        if boundary_ok {
            let trimmed = js[after..].trim_start();
            if let Some(rest) = trimmed.strip_prefix('{')
                && let Some(close) = rest.find('}')
                && close <= 240
            {
                let inner = &rest[..close];
                if !inner.contains('{') {
                    extract_object_keys(inner, param_hints);
                }
            }
        }
        pos = after;
    }
}

fn harvest_search_params_calls(js: &str, param_hints: &mut BTreeSet<String>) {
    for method in ["searchParams.set(", "searchParams.append(", "searchParams.get("] {
        let mut pos = 0usize;
        while let Some(rel) = js[pos..].find(method) {
            let after = pos + rel + method.len();
            let rest = js[after..].trim_start();
            if let Some(first) = rest.as_bytes().first().copied()
                && (first == b'\'' || first == b'"')
                && let Some(end) = rest[1..].find(first as char)
            {
                add_param_hint(param_hints, &rest[1..1 + end]);
            }
            pos = after;
        }
    }
}

fn extract_object_keys(inner: &str, param_hints: &mut BTreeSet<String>) {
    for entry in inner.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let raw_key = if let Some((k, _)) = trimmed.split_once(':') {
            k.trim()
        } else {
            // Shorthand JS property like `{ userId, limit }`
            trimmed
        };
        let unquoted = raw_key
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| raw_key.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(raw_key);
        add_param_hint(param_hints, unquoted);
    }
}

fn add_param_hint(set: &mut BTreeSet<String>, raw: &str) {
    if set.len() >= MAX_PARAM_HINTS {
        return;
    }
    let candidate = raw.trim();
    if candidate.len() < 2 || candidate.len() > 40 {
        return;
    }
    let bytes = candidate.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return;
    }
    let lower = candidate.to_ascii_lowercase();
    if PARAM_NOISE_WORDS.contains(&lower.as_str()) {
        return;
    }
    set.insert(candidate.to_string());
}

fn harvest_robots_paths(
    robots_body: &str,
    endpoints: &mut BTreeSet<String>,
    routes: &mut BTreeSet<String>,
) {
    for line in robots_body.lines() {
        let trimmed = line.split('#').next().unwrap_or_default().trim();
        let lower = trimmed.to_ascii_lowercase();
        let raw_path = if lower.starts_with("disallow:") {
            trimmed["disallow:".len()..].trim()
        } else if lower.starts_with("allow:") {
            trimmed["allow:".len()..].trim()
        } else {
            continue;
        };
        if !raw_path.starts_with('/') {
            continue;
        }
        if is_api_endpoint_path(raw_path) && is_clean_path(raw_path, 2, 180) {
            insert_capped(endpoints, raw_path.to_string(), MAX_STATIC_ENDPOINTS);
        } else if is_valid_client_route(raw_path) {
            insert_capped(routes, raw_path.to_string(), MAX_CLIENT_ROUTES);
        }
    }
}

fn compact_snippet(body: &str, max_chars: usize) -> String {
    let collapsed = body.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(max_chars).collect()
}

fn safe_utf8_slice(s: &str, start: usize, end: usize) -> &str {
    let mut lo = start.min(s.len());
    while lo < s.len() && !s.is_char_boundary(lo) {
        lo += 1;
    }
    let mut hi = end.min(s.len());
    while hi > lo && !s.is_char_boundary(hi) {
        hi -= 1;
    }
    &s[lo..hi]
}

fn insert_capped(set: &mut BTreeSet<String>, item: String, max_len: usize) {
    if set.len() < max_len {
        set.insert(item);
    }
}

fn merge_capped(dest: &mut BTreeSet<String>, src: BTreeSet<String>, max_len: usize) {
    for item in src {
        if dest.len() >= max_len {
            break;
        }
        dest.insert(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spawn_stub_http_server<F>(handler: F) -> (SocketAddr, Arc<AtomicBool>, JoinHandle<()>)
    where
        F: Fn(&str) -> (u16, &'static str, String, Vec<(&'static str, &'static str)>)
            + Send
            + Sync
            + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub server");
        let addr = listener.local_addr().expect("stub server local_addr");
        listener
            .set_nonblocking(true)
            .expect("set stub server nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        if let Ok(n) = stream.read(&mut buf)
                            && n > 0
                        {
                            let req_str = String::from_utf8_lossy(&buf[..n]);
                            let path = req_str
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/");
                            let (code, content_type, body, extra_headers) = handler(path);
                            let reason = match code {
                                200 => "OK",
                                404 => "Not Found",
                                _ => "OK",
                            };
                            let mut resp = format!(
                                "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
                                body.len()
                            );
                            for (hk, hv) in extra_headers {
                                resp.push_str(&format!("{hk}: {hv}\r\n"));
                            }
                            resp.push_str("\r\n");
                            resp.push_str(&body);
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        (addr, stop, handle)
    }

    #[test]
    fn extracts_api_endpoints_routes_and_params_from_js_bundle() {
        let js = r#"
            const routes = [
                { path: '/dashboard', component: Dashboard },
                { path: '/settings/:orgId', component: Settings },
                { path: '/static/logo.png', component: IgnoreAsset },
            ];
            async function loadUsers(userId) {
                await fetch(`/api/v1/users/${userId}?includeRoles=true&pageSize=25`);
                await fetch('/rest/products/search', {
                    method: 'POST',
                    body: JSON.stringify({ categorySlug: 'hardware', sortBy: 'price' })
                });
                await fetch('/graphql', { params: { tenantKey: 'acme' } });
                const backup = '/ftp/exports';
                navigate('/billing/invoices');
                const u = new URL('/api/audit', location.origin);
                u.searchParams.set('auditWindow', '7d');
                return backup;
            }
        "#;

        let (endpoints, routes, params) = extract_endpoints_from_js(js);

        assert!(endpoints.contains("/api/v1/users/:param"));
        assert!(endpoints.contains("/rest/products/search"));
        assert!(endpoints.contains("/graphql"));
        assert!(endpoints.contains("/ftp/exports"));
        assert!(endpoints.contains("/api/audit"));

        assert!(routes.contains("/dashboard"));
        assert!(routes.contains("/settings/:orgId"));
        assert!(routes.contains("/billing/invoices"));
        assert!(!routes.contains("/static/logo.png"));

        assert!(params.contains("userId"));
        assert!(params.contains("includeRoles"));
        assert!(params.contains("pageSize"));
        assert!(params.contains("categorySlug"));
        assert!(params.contains("sortBy"));
        assert!(params.contains("tenantKey"));
        assert!(params.contains("orgId"));
        assert!(params.contains("auditWindow"));
    }

    #[test]
    fn local_recon_harvests_html_js_chunks_and_robots_from_loopback() {
        let (addr, stop, handle) = spawn_stub_http_server(|path| match path {
            "/" => (
                200,
                "text/html; charset=utf-8",
                r#"<!doctype html>
                <html>
                  <head><title>August Demo SPA</title></head>
                  <body>
                    <a href="/account/profile">Profile</a>
                    <script src="/assets/app.bundle.js"></script>
                    <script src="https://cdn.example.invalid/ignore.js"></script>
                  </body>
                </html>"#
                    .to_string(),
                vec![
                    ("X-Content-Type-Options", "nosniff"),
                    ("X-Frame-Options", "DENY"),
                ],
            ),
            "/assets/app.bundle.js" => (
                200,
                "application/javascript",
                r#"
                const cfg = { path: '/admin-console' };
                fetch('/api/orders?cursor=abc');
                fetch('/v2/webhooks', { body: JSON.stringify({ targetUrl: 'x', secretHeader: 'y' }) });
                "#
                .to_string(),
                vec![],
            ),
            "/robots.txt" => (
                200,
                "text/plain",
                "User-agent: *\nDisallow: /admin/internal\nDisallow: /ftp\n".to_string(),
                vec![],
            ),
            "/openapi.json" => (
                200,
                "application/json",
                r#"{"openapi":"3.1.0","info":{"title":"Demo API"}}"#.to_string(),
                vec![],
            ),
            _ => (404, "text/plain", "not found".to_string(), vec![]),
        });

        let report = run_local_recon(addr, 5).expect("local recon should succeed");

        stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
        let _ = handle.join();

        assert_eq!(report.title.as_deref(), Some("August Demo SPA"));
        assert_eq!(report.status, Some(200));
        assert_eq!(
            report.security_headers.get("x-content-type-options").map(String::as_str),
            Some("nosniff")
        );
        assert!(
            report
                .missing_security_headers
                .contains(&"content-security-policy".to_string())
        );
        assert_eq!(report.js_chunks_scanned, 1);
        assert_eq!(report.discovered_scripts.len(), 1);
        assert!(report.static_endpoints.contains(&"/api/orders".to_string()));
        assert!(report.static_endpoints.contains(&"/v2/webhooks".to_string()));
        assert!(report.static_endpoints.contains(&"/admin/internal".to_string()));
        assert!(report.static_endpoints.contains(&"/ftp".to_string()));
        assert!(report.client_routes.contains(&"/account/profile".to_string()));
        assert!(report.client_routes.contains(&"/admin-console".to_string()));
        assert!(report.param_hints.contains(&"cursor".to_string()));
        assert!(report.param_hints.contains(&"targetUrl".to_string()));
        assert!(report.well_known_hits.iter().any(|h| h.path == "/robots.txt" && h.status == 200));
        assert!(report.well_known_hits.iter().any(|h| h.path == "/openapi.json" && h.status == 200));
        assert!(!report.well_known_hits.iter().any(|h| h.path == "/swagger.json"));

        // Non-loopback target must be refused
        let non_loopback: SocketAddr = "93.184.216.34:80".parse().unwrap();
        assert!(run_local_recon(non_loopback, 5).is_err());
    }

    #[test]
    fn recording_proxy_captures_allowed_target_and_blocks_other_hosts() {
        let (target_addr, stop_target, target_handle) = spawn_stub_http_server(|path| match path {
            "/api/health?verbose=1" => (
                200,
                "application/json",
                r#"{"status":"healthy","service":"demo"}"#.to_string(),
                vec![],
            ),
            _ => (404, "application/json", r#"{"error":"missing"}"#.to_string(), vec![]),
        });

        let log_path = std::env::temp_dir().join(format!(
            "august-recon-proxy-test-{}-{}.jsonl",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));

        let mut proxy =
            start_recording_proxy(target_addr, log_path.clone()).expect("start recording proxy");
        let proxy_url = format!("http://{}", proxy.listen_addr());

        let proxied_client = Client::builder()
            .proxy(reqwest::Proxy::http(&proxy_url).expect("configure proxy"))
            .redirect(Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .expect("build proxied client");

        // 1. Allowed target request must succeed and be recorded in JSONL
        let ok_resp = proxied_client
            .get(format!("http://{target_addr}/api/health?verbose=1"))
            .send()
            .expect("allowed proxied request");
        assert_eq!(ok_resp.status().as_u16(), 200);
        let ok_body = ok_resp.text().expect("read allowed body");
        assert!(ok_body.contains("healthy"));

        // 2. Disallowed external host must be refused with 403 Forbidden
        let blocked_resp = proxied_client
            .get("http://example.invalid/secret")
            .send()
            .expect("blocked proxied request");
        assert_eq!(blocked_resp.status().as_u16(), 403);

        // 3. Disallowed loopback port must also be refused with 403 Forbidden
        let other_port = target_addr.port().wrapping_add(1).max(1025);
        let wrong_port_resp = proxied_client
            .get(format!("http://127.0.0.1:{other_port}/api/health"))
            .send()
            .expect("wrong port proxied request");
        assert_eq!(wrong_port_resp.status().as_u16(), 403);

        proxy.stop();
        stop_target.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&target_addr, Duration::from_millis(50));
        let _ = target_handle.join();

        let contents = fs::read_to_string(&log_path).expect("read proxy jsonl log");
        let _ = fs::remove_file(&log_path);

        let lines: Vec<&str> = contents.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 1, "only the allowed proxied request should be logged");

        let rec: RecordedTransaction =
            serde_json::from_str(lines[0]).expect("parse JSONL transaction");
        assert_eq!(rec.tx_id, "tx-000001");
        assert_eq!(rec.method, "GET");
        assert_eq!(rec.path, "/api/health?verbose=1");
        assert_eq!(rec.status, 200);
        assert!(rec.request_wire.contains("GET /api/health?verbose=1 HTTP/1.1"));
        assert!(rec.response_preview.contains("healthy"));
        assert_eq!(rec.response_sha256.len(), 64);
    }
}
