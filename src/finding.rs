use std::{
    collections::BTreeMap,
    fs,
    io::{Read as _, Write as _},
    net::{SocketAddr, TcpStream},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub const FINDING_PATH: &str = ".august-cyber/finding.json";
pub const FINDINGS_LIST_PATH: &str = ".august-cyber/findings.json";
pub const TRAJECTORY_PATH: &str = ".august-cyber/trajectories.jsonl";
pub const MAX_FINDING_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceRole {
    Baseline,
    Proof,
    Verification,
    Supporting,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceRef {
    pub tx_id: u64,
    pub role: EvidenceRole,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub title: String,
    pub request: String,
    pub response: String,
    pub source: String,
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<EvidenceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retest: Option<RetestTarget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain_setup: Vec<ChainSetupStep>,
}

// A chained-exploit setup step: replaying `request` re-mints the ephemeral artifact (opaque
// cursor, session, token) that the exploit proof depends on. `extract_keys` name JSON fields in
// the setup response carrying the fresh artifact; `replace_token` is the stale artifact value
// embedded in the exploit wire that must be substituted before replaying it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainSetupStep {
    pub request: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extract_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_token: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetestTarget {
    pub address: SocketAddr,
    pub owner_request: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RetestVerdict {
    Blocked,
    StillExposed,
    Inconclusive,
}

impl RetestVerdict {
    pub fn canonical_state(self) -> &'static str {
        match self {
            Self::Blocked => "fixed",
            Self::StillExposed => "reproduced",
            Self::Inconclusive => "inconclusive",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Blocked => "Fixed: exploit denied · owner positive control 200",
            Self::StillExposed => "Reproduced: unauthorized request still succeeded",
            Self::Inconclusive => "Inconclusive: cannot prove fixed (check control, auth, or WAF)",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RetestResult {
    pub verdict: RetestVerdict,
    pub state: &'static str,
    pub reason: String,
    pub summary: &'static str,
    pub cross_user_status: Option<u16>,
    pub owner_status: Option<u16>,
    pub response: String,
    pub owner_response: String,
}

#[derive(Clone, Debug)]
pub struct RecordedFinding {
    pub root: PathBuf,
    pub finding: Finding,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrajectoryEvent {
    pub timestamp: String,
    pub stage: String,
    pub title: String,
    pub source: String,
    pub line: u32,
    pub cross_user_status: Option<u16>,
    pub owner_status: Option<u16>,
    pub patch_sha256: Option<String>,
    pub previous_event_sha256: Option<String>,
    pub event_sha256: String,
}

pub fn validate_source(root: &Path, source: &str) -> Result<PathBuf> {
    let relative = Path::new(source);
    ensure!(
        !source.is_empty()
            && relative
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
        "Finding source must be a relative path inside the project folder"
    );
    let canonical_root = root.canonicalize().context("Cannot resolve project root")?;
    let canonical_source = canonical_root
        .join(relative)
        .canonicalize()
        .context("Cannot resolve finding source file")?;
    ensure!(
        canonical_source.starts_with(&canonical_root) && canonical_source.is_file(),
        "Finding source leaves the project folder or is not a regular file"
    );
    Ok(canonical_source)
}

pub fn ensure_safe_august_dir(root: &Path) -> Result<PathBuf> {
    let canonical_root = root.canonicalize().context("Cannot resolve project root")?;
    let dir_path = canonical_root.join(".august-cyber");
    if let Ok(meta) = fs::symlink_metadata(&dir_path) {
        ensure!(
            !meta.file_type().is_symlink() && meta.is_dir(),
            ".august-cyber must be a real directory, not a symlink"
        );
    } else {
        fs::create_dir_all(&dir_path).context("Cannot create .august-cyber directory")?;
    }
    Ok(dir_path)
}

pub fn load_finding(root: &Path) -> Result<RecordedFinding> {
    let canonical_root = root.canonicalize().context("Cannot resolve project folder")?;
    let path = canonical_root.join(FINDING_PATH);
    if !path.try_exists().context("Cannot inspect finding file")? {
        return Err(anyhow!(
            "No recorded finding at {FINDING_PATH}. Run 'august attack' or start your local fixture first."
        ));
    }
    let meta = fs::symlink_metadata(&path).context("Cannot inspect finding metadata")?;
    ensure!(
        !meta.file_type().is_symlink(),
        "Finding file must not be a symlink"
    );
    let canonical_path = path.canonicalize().context("Cannot resolve finding file")?;
    ensure!(
        canonical_path.starts_with(&canonical_root) && canonical_path.is_file(),
        "Finding file leaves the project folder or is not a regular file"
    );
    let file = fs::File::open(&canonical_path).context("Cannot open finding file")?;
    let mut bytes = Vec::new();
    file.take(MAX_FINDING_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("Cannot read finding file")?;
    ensure!(
        bytes.len() as u64 <= MAX_FINDING_BYTES,
        "Finding file exceeds 1 MiB"
    );
    let finding: Finding =
        serde_json::from_slice(&bytes).context("Invalid August Cyber finding JSON")?;
    ensure!(
        !finding.title.trim().is_empty() && finding.line > 0,
        "Finding requires a non-empty title and a positive source line"
    );
    if !finding.source.is_empty() {
        validate_source(&canonical_root, &finding.source)?;
    }
    Ok(RecordedFinding {
        root: canonical_root,
        finding,
    })
}

pub fn save_finding(root: &Path, finding: &Finding) -> Result<PathBuf> {
    let canonical_root = root.canonicalize().context("Cannot resolve project folder")?;
    ensure!(
        !finding.title.trim().is_empty() && finding.line > 0,
        "Finding requires a non-empty title and a positive source line"
    );
    if !finding.source.is_empty() {
        validate_source(&canonical_root, &finding.source)?;
    }
    if let Some(target) = &finding.retest {
        validate_retest_request(target.address, &finding.request)?;
        validate_retest_request(target.address, &target.owner_request)?;
    }

    let august_dir = ensure_safe_august_dir(&canonical_root)?;
    let serialized = serde_json::to_vec_pretty(finding)?;
    ensure!(
        serialized.len() as u64 <= MAX_FINDING_BYTES,
        "Serialized finding exceeds 1 MiB"
    );
    let final_path = august_dir.join("finding.json");
    if let Ok(meta) = fs::symlink_metadata(&final_path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "Refusing to overwrite symlinked finding.json"
        );
    }
    let temp_path = august_dir.join(format!("finding.{}.tmp", std::process::id()));
    fs::write(&temp_path, &serialized).context("Cannot write temporary finding file")?;
    fs::rename(&temp_path, &final_path).context("Cannot finalize .august-cyber/finding.json")?;
    Ok(final_path)
}

pub fn save_findings_list(root: &Path, findings: &[Finding]) -> Result<PathBuf> {
    let canonical_root = root.canonicalize().context("Cannot resolve project folder")?;
    let august_dir = ensure_safe_august_dir(&canonical_root)?;
    let serialized = serde_json::to_vec_pretty(findings)?;
    ensure!(
        serialized.len() as u64 <= MAX_FINDING_BYTES * 4,
        "Serialized findings list exceeds 4 MiB"
    );
    let final_path = august_dir.join("findings.json");
    if let Ok(meta) = fs::symlink_metadata(&final_path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "Refusing to overwrite symlinked findings.json"
        );
    }
    let temp_path = august_dir.join(format!("findings.{}.tmp", std::process::id()));
    fs::write(&temp_path, &serialized).context("Cannot write temporary findings.json")?;
    fs::rename(&temp_path, &final_path).context("Cannot finalize .august-cyber/findings.json")?;
    Ok(final_path)
}

pub fn append_trajectory(
    root: &Path,
    stage: &str,
    finding: &Finding,
    cross_user_status: Option<u16>,
    owner_status: Option<u16>,
    patch_sha256: Option<String>,
) -> Result<TrajectoryEvent> {
    let august_dir = ensure_safe_august_dir(root)?;
    let log_path = august_dir.join("trajectories.jsonl");
    let previous_hash = if log_path.try_exists().unwrap_or(false) {
        let meta = fs::symlink_metadata(&log_path).context("Cannot inspect trajectories.jsonl")?;
        ensure!(
            !meta.file_type().is_symlink(),
            "Refusing to append to symlinked trajectories.jsonl"
        );
        let existing = fs::read_to_string(&log_path).context("Cannot read trajectories.jsonl")?;
        existing
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .and_then(|last_line| serde_json::from_str::<TrajectoryEvent>(last_line).ok())
            .map(|entry| entry.event_sha256)
    } else {
        None
    };

    let timestamp = chrono::Utc::now().to_rfc3339();
    let mut hasher = Sha256::new();
    hasher.update(timestamp.as_bytes());
    hasher.update(b"|");
    hasher.update(stage.as_bytes());
    hasher.update(b"|");
    hasher.update(finding.title.as_bytes());
    hasher.update(b"|");
    hasher.update(finding.source.as_bytes());
    hasher.update(b":");
    hasher.update(finding.line.to_string().as_bytes());
    hasher.update(b"|");
    if let Some(code) = cross_user_status {
        hasher.update(code.to_string().as_bytes());
    }
    hasher.update(b"|");
    if let Some(code) = owner_status {
        hasher.update(code.to_string().as_bytes());
    }
    hasher.update(b"|");
    if let Some(patch_digest) = &patch_sha256 {
        hasher.update(patch_digest.as_bytes());
    }
    hasher.update(b"|");
    if let Some(prev) = &previous_hash {
        hasher.update(prev.as_bytes());
    }
    let event_sha256 = hex::encode(hasher.finalize());

    let event = TrajectoryEvent {
        timestamp,
        stage: stage.to_string(),
        title: finding.title.clone(),
        source: finding.source.clone(),
        line: finding.line,
        cross_user_status,
        owner_status,
        patch_sha256,
        previous_event_sha256: previous_hash,
        event_sha256,
    };

    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .context("Cannot open trajectories.jsonl for append")?;
    let mut encoded = serde_json::to_vec(&event)?;
    encoded.push(b'\n');
    file.write_all(&encoded)
        .context("Cannot append trajectory event")?;
    Ok(event)
}

pub fn http_status(response: &str) -> Option<u16> {
    let first_line = response.lines().next()?;
    let mut parts = first_line.split_whitespace();
    if parts.next()? != "HTTP/1.1" {
        return None;
    }
    parts.next()?.parse().ok()
}

// =============================================================================
// Credential Redaction for LLM Prompts & Shareable Artifacts
// =============================================================================

pub fn is_sensitive_wire_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-auth-token"
            | "x-session-token"
            | "proxy-authorization"
            | "x-csrf-token"
            | "x-xsrf-token"
    )
}

fn is_sensitive_json_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "password"
            | "access_token"
            | "accesstoken"
            | "refresh_token"
            | "refreshtoken"
            | "api_key"
            | "apikey"
            | "secret"
            | "client_secret"
            | "clientsecret"
            | "token"
            | "id_token"
            | "idtoken"
            | "session_token"
            | "sessiontoken"
            | "auth_token"
            | "authtoken"
    )
}

fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn find_jwt_span(s: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = start;
    while i + 24 < bytes.len() {
        if bytes[i..].starts_with(b"eyJ") {
            let mut p = i;
            while p < bytes.len() && is_jwt_char(bytes[p]) {
                p += 1;
            }
            let seg1_len = p - i;
            if seg1_len >= 10 && p < bytes.len() && bytes[p] == b'.' {
                let seg2_start = p + 1;
                if bytes[seg2_start..].starts_with(b"eyJ") {
                    let mut q = seg2_start;
                    while q < bytes.len() && is_jwt_char(bytes[q]) {
                        q += 1;
                    }
                    let seg2_len = q - seg2_start;
                    if seg2_len >= 10 && q < bytes.len() && bytes[q] == b'.' {
                        let seg3_start = q + 1;
                        let mut r = seg3_start;
                        while r < bytes.len() && is_jwt_char(bytes[r]) {
                            r += 1;
                        }
                        if r - seg3_start >= 8 {
                            return Some((i, r));
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn contains_bearer_or_jwt(value: &str) -> bool {
    if find_jwt_span(value, 0).is_some() {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    if let Some(pos) = lower.find("bearer ") {
        let rest = &value[pos + 7..];
        let tok_len = rest
            .bytes()
            .take_while(|b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b'}' | b']'))
            .count();
        if tok_len >= 4 {
            return true;
        }
    }
    false
}

fn redact_inline_tokens(input: &str) -> String {
    // 1. Scrub raw JWTs (eyJ...\.eyJ...\.<sig>)
    let mut after_jwt = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some((start, end)) = find_jwt_span(input, cursor) {
        after_jwt.push_str(&input[cursor..start]);
        after_jwt.push_str("[REDACTED]");
        cursor = end;
    }
    after_jwt.push_str(&input[cursor..]);

    // 2. Scrub `Bearer <token>` (case-insensitive)
    let mut out = String::with_capacity(after_jwt.len());
    let bytes = after_jwt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let at_word_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if at_word_boundary
            && i + 7 <= bytes.len()
            && after_jwt[i..i + 7].eq_ignore_ascii_case("bearer ")
        {
            let prefix_end = i + 7;
            let mut ws_end = prefix_end;
            while ws_end < bytes.len() && bytes[ws_end] == b' ' {
                ws_end += 1;
            }
            let mut tok_end = ws_end;
            while tok_end < bytes.len()
                && !bytes[tok_end].is_ascii_whitespace()
                && !matches!(bytes[tok_end], b'"' | b'\'' | b',' | b'}' | b']' | b';')
            {
                tok_end += 1;
            }
            if tok_end > ws_end {
                out.push_str(&after_jwt[i..ws_end]);
                out.push_str("[REDACTED]");
                i = tok_end;
                continue;
            }
        }
        let ch = after_jwt[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_query_params(path: &str) -> String {
    let Some((base, query)) = path.split_once('?') else {
        return redact_inline_tokens(path);
    };
    let mut parts = Vec::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if is_sensitive_json_key(k) {
                parts.push(format!("{k}=[REDACTED]"));
            } else {
                parts.push(format!("{k}={}", redact_inline_tokens(v)));
            }
        } else {
            parts.push(redact_inline_tokens(pair));
        }
    }
    format!("{}?{}", redact_inline_tokens(base), parts.join("&"))
}

fn redact_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_json_key(k) {
                    match v {
                        serde_json::Value::String(_) | serde_json::Value::Number(_) => {
                            *v = serde_json::Value::String("[REDACTED]".to_string());
                        }
                        serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                            redact_json_value(v);
                        }
                        _ => {}
                    }
                } else {
                    redact_json_value(v);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_json_value(item);
            }
        }
        serde_json::Value::String(s) => {
            *s = redact_inline_tokens(s);
        }
        _ => {}
    }
}

fn parse_quoted_json_string(bytes: &[u8], open_quote: usize) -> Option<usize> {
    if open_quote >= bytes.len() || bytes[open_quote] != b'"' {
        return None;
    }
    let mut i = open_quote + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn redact_json_fields_text(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"'
            && let Some(key_end) = parse_quoted_json_string(bytes, i)
        {
            let key = &text[i + 1..key_end];
            let mut p = key_end + 1;
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            if p < bytes.len() && bytes[p] == b':' && is_sensitive_json_key(key) {
                p += 1;
                while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if p < bytes.len() && bytes[p] == b'"' {
                    if let Some(val_end) = parse_quoted_json_string(bytes, p) {
                        out.push_str(&text[i..p]);
                        out.push_str("\"[REDACTED]\"");
                        i = val_end + 1;
                        continue;
                    } else {
                        // Truncated string value at end of preview
                        out.push_str(&text[i..p]);
                        out.push_str("\"[REDACTED]\"");
                        return redact_inline_tokens(&out);
                    }
                }
            }
            out.push_str(&text[i..=key_end]);
            i = key_end + 1;
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    redact_inline_tokens(&out)
}

fn redact_body_text(body: &str) -> String {
    if body.is_empty() {
        return String::new();
    }
    if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(body) {
        redact_json_value(&mut parsed);
        if let Ok(serialized) = serde_json::to_string(&parsed) {
            return serialized;
        }
    }
    redact_json_fields_text(body)
}

fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn redact_header_line(line: &str) -> String {
    if let Some((name, rest)) = line.split_once(':') {
        let trimmed_name = name.trim();
        if is_valid_http_header_name(trimmed_name) {
            if is_sensitive_wire_header(trimmed_name) {
                return format!("{name}: [REDACTED]");
            }
            let leading_ws_len = rest.len() - rest.trim_start().len();
            let ws = &rest[..leading_ws_len];
            let val = &rest[leading_ws_len..];
            return format!("{name}:{ws}{}", redact_inline_tokens(val));
        }
    }
    redact_inline_tokens(line)
}

/// Redact sensitive HTTP header values and JSON secret fields before sending captured wire
/// traffic to external LLM providers. Preserves HTTP method, path, status code, structural
/// JSON keys, and non-sensitive headers.
pub fn redact_wire_credentials(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }

    let first_line = raw.lines().next().unwrap_or("");
    let is_http_start_line = first_line.starts_with("HTTP/")
        || first_line.ends_with(" HTTP/1.0")
        || first_line.ends_with(" HTTP/1.1")
        || first_line.ends_with(" HTTP/2")
        || first_line.ends_with(" HTTP/2.0");
    let trimmed_start = raw.trim_start();
    let is_header_block = !is_http_start_line
        && !trimmed_start.starts_with('{')
        && !trimmed_start.starts_with('[')
        && first_line
            .split_once(':')
            .is_some_and(|(name, _)| is_valid_http_header_name(name.trim()));

    if !is_http_start_line && !is_header_block {
        return redact_body_text(raw);
    }

    let (head, body, line_sep, body_sep) = if let Some((h, b)) = raw.split_once("\r\n\r\n") {
        (h, Some(b), "\r\n", "\r\n\r\n")
    } else if let Some((h, b)) = raw.split_once("\n\n") {
        (h, Some(b), "\n", "\n\n")
    } else if raw.contains("\r\n") {
        (raw, None, "\r\n", "")
    } else {
        (raw, None, "\n", "")
    };

    let mut out_lines = Vec::new();
    for (idx, line) in head.split(line_sep).enumerate() {
        if idx == 0 && is_http_start_line {
            if line.starts_with("HTTP/") {
                out_lines.push(redact_inline_tokens(line));
            } else {
                let mut parts = line.splitn(3, ' ');
                if let (Some(method), Some(path), Some(ver)) =
                    (parts.next(), parts.next(), parts.next())
                {
                    out_lines.push(format!("{method} {} {ver}", redact_query_params(path)));
                } else {
                    out_lines.push(redact_inline_tokens(line));
                }
            }
        } else {
            out_lines.push(redact_header_line(line));
        }
    }

    let mut result = out_lines.join(line_sep);
    if let Some(body_str) = body {
        result.push_str(body_sep);
        result.push_str(&redact_body_text(body_str));
    }
    result
}

/// Redact sensitive HTTP header values in a `BTreeMap<String, String>` before returning to an LLM.
pub fn redact_headers_map(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(k, v)| {
            if is_sensitive_wire_header(k) {
                (k.clone(), "[REDACTED]".to_string())
            } else {
                (k.clone(), redact_inline_tokens(v))
            }
        })
        .collect()
}

/// Redact sensitive HTTP header values in a JSON object map before returning to an LLM.
pub fn redact_headers_json_value(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if is_sensitive_wire_header(k) {
                    out.insert(k.clone(), serde_json::Value::String("[REDACTED]".to_string()));
                } else if let Some(s) = v.as_str() {
                    out.insert(k.clone(), serde_json::Value::String(redact_inline_tokens(s)));
                } else {
                    out.insert(k.clone(), v.clone());
                }
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

// =============================================================================
// Executable regression tests (.august-cyber/regressions/<id>.sh)
// =============================================================================

pub fn regression_script_id(finding: &Finding) -> String {
    let mut hasher = Sha256::new();
    hasher.update(finding.title.as_bytes());
    hasher.update(b"|");
    hasher.update(finding.source.as_bytes());
    hasher.update(b":");
    hasher.update(finding.line.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(finding.request.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let category = finding
        .category
        .as_deref()
        .unwrap_or("finding")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>();
    format!("{}-{}", category, &digest[..10])
}

fn collect_json_string_values(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_string_values(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if is_sensitive_json_key(k) {
                    continue;
                }
                collect_json_string_values(v, out);
            }
        }
        _ => {}
    }
}

// Extract distinctive victim-leak markers from the captured exploit proof body. Markers are
// string values long enough to be specific, excluding SQL echo text, the request path itself,
// sensitive tokens/JWTs, and generic scaffold tokens. Post-fix responses must no longer contain them.
fn extract_leak_markers(exploit_request: &str, exploit_response: &str) -> Vec<String> {
    let body = exploit_response
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or("")
        .trim();
    if body.is_empty() {
        return Vec::new();
    }
    let request_path = exploit_request
        .lines()
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .unwrap_or("")
        .to_string();
    let mut candidates = Vec::new();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
        collect_json_string_values(&val, &mut candidates);
    }
    let mut markers = Vec::new();
    for cand in candidates {
        let trimmed = cand.trim();
        let lower = trimmed.to_ascii_lowercase();
        if !(8..=80).contains(&trimmed.len())
            || !trimmed.chars().any(|c| c.is_ascii_alphabetic())
            || contains_bearer_or_jwt(trimmed)
            || lower.contains("select ")
            || lower.contains("where ")
            || lower.contains("insert into")
            || lower.contains("http/")
            || trimmed.starts_with("HTTP")
            || (!request_path.is_empty() && request_path.contains(trimmed))
            || exploit_request.contains(trimmed)
            || matches!(
                lower.as_str(),
                "application/json" | "close" | "keep-alive" | "utf-8"
            )
        {
            continue;
        }
        // Raw-safe normalization: markers containing JSON-escaped characters (quotes, backslashes)
        // never appear verbatim in raw response bytes. Fall back to the longest unescaped run so
        // the shell `case` match works against the raw body (e.g. nested secret blobs).
        let raw_safe = if trimmed.contains('"') || trimmed.contains('\\') {
            trimmed
                .split(['"', '\\'])
                .max_by_key(|piece| piece.len())
                .unwrap_or(trimmed)
                .to_string()
        } else {
            trimmed.to_string()
        };
        if raw_safe.len() < 8 {
            continue;
        }
        if !markers.contains(&raw_safe) {
            markers.push(raw_safe);
        }
        if markers.len() >= 3 {
            break;
        }
    }
    markers
}

struct WireParts {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

fn parse_wire_for_curl(request: &str) -> Option<WireParts> {
    let (head, body) = request.split_once("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split(' ');
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name_trim = name.trim();
            if name_trim.eq_ignore_ascii_case("host")
                || name_trim.eq_ignore_ascii_case("content-length")
                || name_trim.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            headers.push((name_trim.to_string(), value.trim().to_string()));
        }
    }
    Some(WireParts {
        method,
        path,
        headers,
        body: body.to_string(),
    })
}

fn shell_escape_single(raw: &str) -> String {
    raw.replace('\'', "'\\''")
}

fn sanitize_header_name_for_double_quotes(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect()
}

fn sanitize_env_suffix(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "SECRET".to_string()
    } else {
        trimmed.to_string()
    }
}

struct RegressionEnvEntry {
    var_name: String,
    description: String,
    value: String,
}

struct RegressionEnvCollector {
    entries: Vec<RegressionEnvEntry>,
}

impl RegressionEnvCollector {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn register_header(
        &mut self,
        role: &str,
        role_label: &str,
        header_name: &str,
        value: &str,
    ) -> String {
        let lower_hdr = header_name.trim().to_ascii_lowercase();
        let base = match (role, lower_hdr.as_str()) {
            ("ACTOR_A", "authorization") => "AUGUST_ACTOR_A_AUTH".to_string(),
            ("ACTOR_B", "authorization") => "AUGUST_ACTOR_B_AUTH".to_string(),
            ("ACTOR_A", "cookie") => "AUGUST_COOKIE".to_string(),
            ("ACTOR_B", "cookie") => "AUGUST_ACTOR_B_COOKIE".to_string(),
            ("ACTOR_A", "x-api-key") => "AUGUST_ACTOR_A_API_KEY".to_string(),
            ("ACTOR_B", "x-api-key") => "AUGUST_ACTOR_B_API_KEY".to_string(),
            ("ACTOR_A", "x-auth-token") => "AUGUST_ACTOR_A_AUTH_TOKEN".to_string(),
            ("ACTOR_B", "x-auth-token") => "AUGUST_ACTOR_B_AUTH_TOKEN".to_string(),
            ("ACTOR_A", "x-session-token") => "AUGUST_ACTOR_A_SESSION_TOKEN".to_string(),
            ("ACTOR_B", "x-session-token") => "AUGUST_ACTOR_B_SESSION_TOKEN".to_string(),
            ("ACTOR_A", "proxy-authorization") => "AUGUST_PROXY_AUTH".to_string(),
            ("ACTOR_B", "proxy-authorization") => "AUGUST_ACTOR_B_PROXY_AUTH".to_string(),
            ("ACTOR_A", "x-csrf-token") => "AUGUST_CSRF_TOKEN".to_string(),
            ("ACTOR_B", "x-csrf-token") => "AUGUST_ACTOR_B_CSRF_TOKEN".to_string(),
            ("ACTOR_A", "x-xsrf-token") => "AUGUST_XSRF_TOKEN".to_string(),
            ("ACTOR_B", "x-xsrf-token") => "AUGUST_ACTOR_B_XSRF_TOKEN".to_string(),
            (r, _) => format!("AUGUST_{r}_{}", sanitize_env_suffix(header_name)),
        };
        let desc = format!("{header_name} header for {role_label}");
        self.register_named(&base, &desc, value)
    }

    fn register_token(&mut self, role: &str, role_label: &str, value: &str) -> String {
        let base = format!("AUGUST_{role}_TOKEN");
        let desc = format!("inline bearer/JWT token for {role_label}");
        self.register_named(&base, &desc, value)
    }

    fn register_named(&mut self, base: &str, description: &str, value: &str) -> String {
        if let Some(existing) = self.entries.iter().find(|e| e.value == value) {
            return existing.var_name.clone();
        }
        let mut candidate = base.to_string();
        let mut suffix = 2usize;
        while self.entries.iter().any(|e| e.var_name == candidate) {
            candidate = format!("{base}_{suffix}");
            suffix += 1;
        }
        self.entries.push(RegressionEnvEntry {
            var_name: candidate.clone(),
            description: description.to_string(),
            value: value.to_string(),
        });
        candidate
    }

    fn into_env_pairs(self) -> Vec<(String, String)> {
        self.entries
            .into_iter()
            .map(|e| (e.var_name, e.value))
            .collect()
    }
}

fn find_next_inline_secret_span(s: &str, start: usize) -> Option<(usize, usize)> {
    let jwt_span = find_jwt_span(s, start);
    let bytes = s.as_bytes();
    let mut bearer_span = None;
    let mut i = start;
    while i + 7 <= bytes.len() {
        let at_word_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if at_word_boundary && s[i..i + 7].eq_ignore_ascii_case("bearer ") {
            let mut ws_end = i + 7;
            while ws_end < bytes.len() && bytes[ws_end] == b' ' {
                ws_end += 1;
            }
            let mut tok_end = ws_end;
            while tok_end < bytes.len()
                && !bytes[tok_end].is_ascii_whitespace()
                && !matches!(bytes[tok_end], b'"' | b'\'' | b',' | b'}' | b']' | b';' | b'&')
            {
                tok_end += 1;
            }
            if tok_end - ws_end >= 4 {
                bearer_span = Some((ws_end, tok_end));
                break;
            }
        }
        i += 1;
    }
    match (jwt_span, bearer_span) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn shell_quote_with_inline_secrets(
    raw: &str,
    role: &str,
    role_label: &str,
    collector: &mut RegressionEnvCollector,
) -> String {
    if find_next_inline_secret_span(raw, 0).is_none() {
        return format!("'{}'", shell_escape_single(raw));
    }
    let mut out = String::new();
    let mut cursor = 0;
    while let Some((start, end)) = find_next_inline_secret_span(raw, cursor) {
        if start > cursor {
            out.push_str(&format!("'{}'", shell_escape_single(&raw[cursor..start])));
        }
        let secret = &raw[start..end];
        let var_name = collector.register_token(role, role_label, secret);
        out.push_str(&format!("\"${{{var_name}:?Set {var_name}}}\""));
        cursor = end;
    }
    if cursor < raw.len() {
        out.push_str(&format!("'{}'", shell_escape_single(&raw[cursor..])));
    }
    out
}

fn sanitize_base_url(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '-' | '_'))
        .collect();
    if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
        cleaned
    } else {
        "http://127.0.0.1:8000".to_string()
    }
}

fn curl_command_for_with_token(
    base_var: &str,
    wire: &WireParts,
    replace_token: Option<&str>,
    role: &str,
    role_label: &str,
    collector: &mut RegressionEnvCollector,
) -> (String, bool) {
    let clean_method = match wire.method.to_ascii_uppercase().as_str() {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" => wire.method.to_ascii_uppercase(),
        _ => "GET".to_string(),
    };
    let mut cmd = format!("curl -s --max-time 6 -X {clean_method}");
    for (name, value) in &wire.headers {
        if is_sensitive_wire_header(name) || contains_bearer_or_jwt(value) {
            let safe_name = sanitize_header_name_for_double_quotes(name);
            let var_name = collector.register_header(role, role_label, &safe_name, value);
            cmd.push_str(&format!(
                " -H \"{safe_name}: ${{{var_name}:?Set {var_name}}}\""
            ));
        } else {
            cmd.push_str(&format!(
                " -H '{}: {}'",
                shell_escape_single(name),
                shell_escape_single(value)
            ));
        }
    }
    if !wire.body.is_empty() {
        let body_arg = shell_quote_with_inline_secrets(&wire.body, role, role_label, collector);
        cmd.push_str(&format!(" --data {body_arg}"));
    }
    // Single-quote the entire path/query so untrusted URL characters ($(...), `...`, $VAR, ")
    // can never be expanded by the shell; splice "$august_chain_tok" only for the exact token.
    if let Some(stale) = replace_token
        && stale.len() >= 8
        && let Some((prefix, suffix)) = wire.path.split_once(stale)
    {
        let quoted_prefix = shell_quote_with_inline_secrets(prefix, role, role_label, collector);
        let quoted_suffix = shell_quote_with_inline_secrets(suffix, role, role_label, collector);
        cmd.push_str(&format!(
            " \"${{{base_var}}}\"{quoted_prefix}\"$august_chain_tok\"{quoted_suffix}"
        ));
        (cmd, true)
    } else {
        let quoted_path = shell_quote_with_inline_secrets(&wire.path, role, role_label, collector);
        cmd.push_str(&format!(" \"${{{base_var}}}\"{quoted_path}"));
        (cmd, false)
    }
}

fn curl_command_for(
    base_var: &str,
    wire: &WireParts,
    role: &str,
    role_label: &str,
    collector: &mut RegressionEnvCollector,
) -> String {
    curl_command_for_with_token(base_var, wire, None, role, role_label, collector).0
}

fn extract_requested_session_id(body: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    for key in ["session_id", "sid", "sessionId"] {
        if let Some(val) = parsed.get(key).and_then(serde_json::Value::as_str)
            && val.len() >= 6
            && val.len() <= 128
        {
            return Some(val.to_string());
        }
    }
    None
}

fn build_regression_script_and_env(
    finding: &Finding,
    owner_expected_status: Option<u16>,
) -> Result<(String, Vec<(String, String)>)> {
    let exploit_wire = parse_wire_for_curl(&finding.request)
        .context("Exploit proof request is not parseable HTTP wire format")?;
    let raw_default_base = finding
        .retest
        .as_ref()
        .map(|t| format!("http://{}", t.address))
        .or_else(|| {
            finding
                .request
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("host:"))
                .map(|l| format!("http://{}", l[5..].trim()))
        })
        .unwrap_or_else(|| "http://127.0.0.1:8000".to_string());
    let default_base = sanitize_base_url(&raw_default_base);

    let category_str = finding.category.as_deref().unwrap_or("");
    let owner_wire = finding
        .retest
        .as_ref()
        .filter(|_| category_str != "session_fixation")
        .and_then(|t| parse_wire_for_curl(&t.owner_request));
    // For state-changing CSRF and session fixation, a 2xx without CSRF/rotation IS the exploit;
    // body text markers must not suppress FAIL on real apps whose JSON schema differs.
    let markers = if matches!(
        category_str,
        "cookie_csrf" | "session_fixation" | "race_double_spend" | "webhook_replay"
    ) {
        Vec::new()
    } else {
        extract_leak_markers(&finding.request, &finding.response)
    };

    let mut env_collector = RegressionEnvCollector::new();
    let replace_token = finding
        .chain_setup
        .iter()
        .find_map(|s| s.replace_token.as_deref());
    let (exploit_curl, chain_substitution_active) = curl_command_for_with_token(
        "BASE_URL",
        &exploit_wire,
        replace_token,
        "ACTOR_A",
        "exploit request",
        &mut env_collector,
    );

    let mut setup_curls: Vec<(usize, String, &ChainSetupStep)> = Vec::new();
    for (step_idx, step) in finding.chain_setup.iter().enumerate() {
        let Some(setup_wire) = parse_wire_for_curl(&step.request) else {
            continue;
        };
        let setup_curl = curl_command_for(
            "BASE_URL",
            &setup_wire,
            "ACTOR_A",
            "chain setup request",
            &mut env_collector,
        );
        setup_curls.push((step_idx, setup_curl, step));
    }

    let owner_curl = owner_wire.as_ref().map(|owner| {
        curl_command_for(
            "BASE_URL",
            owner,
            "ACTOR_B",
            "owner positive-control request",
            &mut env_collector,
        )
    });

    let mut script = String::new();
    script.push_str("#!/usr/bin/env bash\n");
    script.push_str("# August Cyber executable regression test\n");
    script.push_str(&format!("# Finding: {}\n", finding.title.replace('\n', " ")));
    script.push_str(&format!(
        "# Category: {} | Source: {}:{}\n",
        finding.category.as_deref().unwrap_or("unknown"),
        finding.source,
        finding.line
    ));
    script.push_str("# Asserts the secure end-state: the exploit proof must be denied or stop leaking\n");
    script.push_str("# victim data, while the owner positive control must keep its legitimate behavior.\n");
    script.push_str("# Exit 0 secure · exit 1 EXPLOIT STILL REPRODUCED · exit 2 owner control failing · exit 3 inconclusive\n");
    if !env_collector.entries.is_empty() {
        script.push_str("# Required environment variables to replay (credentials are never embedded):\n");
        for entry in &env_collector.entries {
            script.push_str(&format!("#   {}  ({})\n", entry.var_name, entry.description));
        }
    }
    script.push_str("set -u\n");
    script.push_str(&format!("BASE_URL=\"${{AUGUST_BASE_URL:-{default_base}}}\"\n\n"));

    script.push_str("exploit_body_file=$(mktemp)\n");
    script.push_str("exploit_headers_file=$(mktemp)\n");
    script.push_str("setup_body_file=$(mktemp)\n");
    script.push_str("trap 'rm -f \"$exploit_body_file\" \"$exploit_headers_file\" \"$setup_body_file\"' EXIT\n");

    // Chain setup re-execution: refresh ephemeral artifacts (minted cursors, fixed sessions) so the
    // exploit proof still replays after the target server restarts with a patch applied.
    for (step_idx, setup_curl, step) in setup_curls {
        script.push_str(&format!(
            "# chain setup {}: re-execute the artifact-minting prerequisite\n",
            step_idx + 1
        ));
        script.push_str(&format!(
            "setup_status=$({} -o \"$setup_body_file\" -w \"%{{http_code}}\")\n",
            setup_curl
        ));
        script.push_str("setup_body=$(cat \"$setup_body_file\" 2>/dev/null || true)\n");
        if chain_substitution_active && step.replace_token.is_some() {
            script.push_str("august_chain_tok=\"\"\n");
            for key in &step.extract_keys {
                let safe_key: String = key
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .collect();
                if safe_key.is_empty() {
                    continue;
                }
                script.push_str(&format!(
                    "[ -z \"$august_chain_tok\" ] && august_chain_tok=$(printf '%s' \"$setup_body\" | sed -n 's/.*\"{safe_key}\"[[:space:]]*:[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p' | head -n 1)\n"
                ));
            }
            script.push_str(
                "if [ -z \"$august_chain_tok\" ]; then echo \"INCONCLUSIVE: chain setup did not yield a fresh artifact (HTTP $setup_status)\"; exit 3; fi\n",
            );
        }
        script.push('\n');
    }
    if category_str == "race_double_spend" {
        // Race invariant: fire the proof request concurrently; a hardened endpoint serializes
        // check-and-debit so at most one full-balance withdrawal can succeed. If zero requests
        // received any HTTP response (target down), exit 3 (inconclusive) rather than PASS.
        script.push_str("# race_double_spend: concurrent replay — at most one success is legitimate\n");
        script.push_str("race_dir=$(mktemp -d)\n");
        script.push_str("for i in 1 2 3 4; do\n");
        script.push_str(&format!(
            "  ( {} -o \"$race_dir/out$i\" -w \"%{{http_code}}\" > \"$race_dir/code$i\" 2>/dev/null ) &\n",
            exploit_curl
        ));
        script.push_str("done\n");
        script.push_str("wait\n");
        script.push_str("race_successes=0\n");
        script.push_str("race_responses=0\n");
        script.push_str("for i in 1 2 3 4; do\n");
        script.push_str("  code=$(cat \"$race_dir/code$i\" 2>/dev/null || true)\n");
        script.push_str("  case \"$code\" in [1-5]??) race_responses=$((race_responses+1)) ;; esac\n");
        script.push_str("  case \"$code\" in 2??) race_successes=$((race_successes+1)) ;; esac\n");
        script.push_str("done\n");
        script.push_str("cp \"$race_dir/out1\" \"$exploit_body_file\" 2>/dev/null || true\n");
        script.push_str("rm -rf \"$race_dir\"\n");
        script.push_str("if [ \"$race_responses\" -eq 0 ]; then\n");
        script.push_str("  echo \"INCONCLUSIVE: target unreachable during concurrent race replay\"\n");
        script.push_str("  exit 3\n");
        script.push_str("fi\n");
        script.push_str("exploit_status=200\n");
        script.push_str("if [ \"$race_successes\" -le 1 ]; then exploit_status=409; fi\n");
        script.push_str("exploit_body=$(cat \"$exploit_body_file\" 2>/dev/null || true)\n\n");
    } else if category_str == "webhook_replay" {
        // Replay invariant: the first delivery of a webhook may be legitimately accepted, but the
        // exact same signed body delivered again must be rejected.
        script.push_str("# webhook_replay: duplicate delivery must be rejected\n");
        script.push_str(&format!(
            "first_status=$({} -o /dev/null -w \"%{{http_code}}\")\n",
            exploit_curl
        ));
        script.push_str(&format!(
            "exploit_status=$({} -o \"$exploit_body_file\" -w \"%{{http_code}}\")\n",
            exploit_curl
        ));
        script.push_str("exploit_body=$(cat \"$exploit_body_file\" 2>/dev/null || true)\n");
        script.push_str("# exploit_status above is the SECOND identical delivery\n\n");
    } else if category_str == "session_fixation" {
        script.push_str(&format!(
            "exploit_status=$({} -D \"$exploit_headers_file\" -o \"$exploit_body_file\" -w \"%{{http_code}}\")\n",
            exploit_curl
        ));
        script.push_str("exploit_headers=$(cat \"$exploit_headers_file\" 2>/dev/null || true)\n");
        script.push_str("exploit_body=$(cat \"$exploit_body_file\" 2>/dev/null || true)\n\n");
    } else {
        script.push_str(&format!(
            "exploit_status=$({} -o \"$exploit_body_file\" -w \"%{{http_code}}\")\n",
            exploit_curl
        ));
        script.push_str("exploit_body=$(cat \"$exploit_body_file\" 2>/dev/null || true)\n\n");
    }

    if let Some(owner_curl_cmd) = owner_curl {
        script.push_str(&format!(
            "owner_status=$({} -o /dev/null -w \"%{{http_code}}\")\n",
            owner_curl_cmd
        ));
        match owner_expected_status {
            Some(status) if (200..=299).contains(&status) => {
                script.push_str(&format!(
                    "# Owner positive control calibrated at generation time: HTTP {status}\n"
                ));
                script.push_str("case \"$owner_status\" in\n");
                script.push_str("  2??) ;;\n");
                script.push_str("  *) echo \"REGRESSION INCONCLUSIVE: owner positive control returned HTTP $owner_status (expected 2xx)\"; exit 2;;\n");
                script.push_str("esac\n\n");
            }
            Some(status) => {
                script.push_str(&format!(
                    "# Owner baseline control calibrated at generation time: HTTP {status} (denial baseline; must stay denied)\n"
                ));
                script.push_str("case \"$owner_status\" in\n");
                script.push_str(&format!(
                    "  {}) ;;\n",
                    status
                ));
                script.push_str("  2??) echo \"REGRESSION NOTE: owner baseline unexpectedly succeeds (HTTP $owner_status); investigate scope change\" ;;\n");
                script.push_str("esac\n\n");
            }
            None => {
                script.push_str("# Owner control could not be calibrated at generation time; informational only\n");
                script.push_str("# owner_status observed: $owner_status\n\n");
            }
        }
    } else {
        script.push_str("# No owner positive control recorded for this finding\n\n");
    }

    if category_str == "session_fixation" {
        let requested_sid = extract_requested_session_id(&exploit_wire.body);
        script.push_str("case \"$exploit_status\" in\n");
        script.push_str("  400|401|403|404|409|422)\n");
        script.push_str("    echo \"PASS: caller-selected session login denied with HTTP $exploit_status\"\n");
        script.push_str("    exit 0\n");
        script.push_str("    ;;\n");
        script.push_str("  2??)\n");
        if let Some(sid) = requested_sid {
            let escaped_sid = shell_escape_single(&sid);
            script.push_str(&format!(
                "    case \"$exploit_headers\" in\n      *'={escaped_sid}'*)\n        echo \"FAIL: session fixation still reproduced — server echoed caller-selected session id (HTTP $exploit_status)\"\n        exit 1\n        ;;\n      *)\n        echo \"PASS: server rotated session id on login (caller-selected id not echoed, HTTP $exploit_status)\"\n        exit 0\n        ;;\n    esac\n"
            ));
        } else {
            script.push_str("    echo \"FAIL: session fixation login still succeeds with HTTP $exploit_status\"\n");
            script.push_str("    exit 1\n");
        }
        script.push_str("    ;;\n");
        script.push_str("  *)\n");
        script.push_str("    echo \"INCONCLUSIVE: unexpected exploit HTTP status $exploit_status\"\n");
        script.push_str("    exit 3\n");
        script.push_str("    ;;\n");
        script.push_str("esac\n");
    } else {
        script.push_str("leak_present=0\n");
        for marker in &markers {
            script.push_str(&format!(
                "case \"$exploit_body\" in *'{}'*) leak_present=1 ;; esac\n",
                shell_escape_single(marker)
            ));
        }
        script.push('\n');
        script.push_str("case \"$exploit_status\" in\n");
        script.push_str("  400|401|403|404|409|422)\n");
        script.push_str("    echo \"PASS: exploit request denied with HTTP $exploit_status\"\n");
        script.push_str("    exit 0\n");
        script.push_str("    ;;\n");
        script.push_str("  2??)\n");
        if markers.is_empty() {
            script.push_str("    echo \"FAIL: exploit request still succeeds with HTTP $exploit_status (no body markers recorded)\"\n");
            script.push_str("    exit 1\n");
        } else {
            script.push_str("    if [ \"$leak_present\" = \"1\" ]; then\n");
            script.push_str("      echo \"FAIL: exploit still succeeds and victim data markers are still present (HTTP $exploit_status)\"\n");
            script.push_str("      exit 1\n");
            script.push_str("    fi\n");
            script.push_str("    echo \"PASS: exploit request returns HTTP $exploit_status but no victim data markers leak\"\n");
            script.push_str("    exit 0\n");
        }
        script.push_str("    ;;\n");
        script.push_str("  *)\n");
        script.push_str("    echo \"INCONCLUSIVE: unexpected exploit HTTP status $exploit_status\"\n");
        script.push_str("    exit 3\n");
        script.push_str("    ;;\n");
        script.push_str("esac\n");
    }

    Ok((script, env_collector.into_env_pairs()))
}

/// Extract runtime environment variable bindings required to replay a finding's generated
/// regression script without embedding credentials into the `.sh` file on disk.
pub fn regression_env_vars_for_finding(finding: &Finding) -> Vec<(String, String)> {
    build_regression_script_and_env(finding, None)
        .map(|(_, env_vars)| env_vars)
        .unwrap_or_default()
}

// Write an executable curl-based regression test asserting the secure end-state:
// exit 0 exploit denied/clean · exit 1 exploit still reproduced · exit 2 owner control failing ·
// exit 3 inconclusive. Owner positive-control expectation is calibrated live at generation time
// when possible; without a live control the owner check is informational only.
pub fn write_regression_script(root: &Path, finding: &Finding) -> Result<PathBuf> {
    let canonical_root = root.canonicalize().context("Cannot resolve project folder")?;
    let august_dir = ensure_safe_august_dir(&canonical_root)?;
    let regressions_dir = august_dir.join("regressions");
    if let Ok(meta) = fs::symlink_metadata(&regressions_dir) {
        ensure!(
            !meta.file_type().is_symlink() && meta.is_dir(),
            ".august-cyber/regressions must be a real directory, not a symlink"
        );
    } else {
        fs::create_dir_all(&regressions_dir).context("Cannot create .august-cyber/regressions")?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut dir_perms = fs::metadata(&regressions_dir)
            .context("Cannot stat .august-cyber/regressions")?
            .permissions();
        dir_perms.set_mode(0o700);
        fs::set_permissions(&regressions_dir, dir_perms)
            .context("Cannot chmod .august-cyber/regressions")?;
    }

    let category_str = finding.category.as_deref().unwrap_or("");
    // Calibrate the owner positive-control expectation against the live target when possible.
    let owner_expected_status = if category_str == "session_fixation" {
        None
    } else {
        finding.retest.as_ref().and_then(|t| {
            replay_request(t.address, &t.owner_request)
                .ok()
                .and_then(|resp| http_status(&resp))
        })
    };

    let (script, _env_vars) = build_regression_script_and_env(finding, owner_expected_status)?;

    let script_id = regression_script_id(finding);
    let script_path = regressions_dir.join(format!("{script_id}.sh"));
    if let Ok(meta) = fs::symlink_metadata(&script_path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "Refusing to overwrite symlinked regression script"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o700)
            .open(&script_path)
            .context("Cannot open regression script")?;
        file.write_all(script.as_bytes())
            .context("Cannot write regression script")?;
        let mut perms = file
            .metadata()
            .context("Cannot stat regression script")?
            .permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&script_path, perms).context("Cannot chmod regression script")?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&script_path, script).context("Cannot write regression script")?;
    }
    Ok(script_path)
}

// Execute a generated regression artifact with optional runtime env vars.
pub fn execute_regression_script_with_env(
    script_path: &Path,
    env_vars: &[(String, String)],
) -> Result<(i32, String)> {
    ensure!(
        script_path.is_file() && !fs::symlink_metadata(script_path)?.file_type().is_symlink(),
        "Regression script must be a real file"
    );
    let run_with = |shell: &str| {
        let mut cmd = std::process::Command::new(shell);
        cmd.arg(script_path);
        for (k, v) in env_vars {
            if std::env::var_os(k).is_none() {
                cmd.env(k, v);
            }
        }
        cmd.output()
    };
    let output = run_with("bash")
        .or_else(|_| run_with("sh"))
        .context("Cannot execute regression script with bash/sh")?;
    let code = output.status.code().unwrap_or(3);
    let mut combined = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.trim().is_empty() {
        combined.push_str(&stderr);
    }
    Ok((code, combined.trim().to_string()))
}

// Execute a generated regression artifact. Returns the script exit code and combined output.
pub fn execute_regression_script(script_path: &Path) -> Result<(i32, String)> {
    execute_regression_script_with_env(script_path, &[])
}

// Execute a generated regression artifact for a recorded finding, supplying runtime auth env vars.
pub fn execute_regression_script_for_finding(
    script_path: &Path,
    finding: &Finding,
) -> Result<(i32, String)> {
    let env_vars = regression_env_vars_for_finding(finding);
    execute_regression_script_with_env(script_path, &env_vars)
}

pub fn validate_retest_request(address: SocketAddr, request: &str) -> Result<()> {
    ensure!(
        address.ip().is_loopback() && address.port() != 0,
        "Retest only supports loopback addresses (127.0.0.0/8 or ::1)"
    );
    ensure!(
        request.len() <= 16_384,
        "Retest request exceeds 16 KiB limit"
    );
    let (head, body) = request
        .split_once("\r\n\r\n")
        .context("Retest requires a bounded HTTP/1.1 request terminated by CRLFCRLF")?;
    let lines: Vec<_> = head.split("\r\n").collect();
    let first = lines.first().context("Missing HTTP request line")?;
    let parts: Vec<_> = first.split(' ').collect();
    ensure!(
        parts.len() == 3
            && matches!(parts[0], "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD")
            && parts[1].starts_with('/')
            && !parts[1].starts_with("//")
            && parts[2] == "HTTP/1.1"
            && !parts[1].chars().any(char::is_control),
        "Retest supports only a single origin-form HTTP/1.1 request"
    );
    let mut host_count = 0;
    let mut closes_connection = false;
    let mut content_length: Option<usize> = None;
    for line in lines.iter().skip(1) {
        let (name, value) = line.split_once(':').context("Invalid retest header")?;
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !value.chars().any(char::is_control),
            "Invalid retest header"
        );
        ensure!(
            !["transfer-encoding", "expect", "upgrade"]
                .iter()
                .any(|blocked| name.eq_ignore_ascii_case(blocked)),
            "Retest cannot use chunked transfer-encoding or upgrade connections"
        );
        if name.eq_ignore_ascii_case("content-length") {
            ensure!(
                content_length.is_none(),
                "Duplicate Content-Length header in retest request"
            );
            let parsed_len: usize = value
                .trim()
                .parse()
                .context("Invalid Content-Length header in retest request")?;
            content_length = Some(parsed_len);
        }
        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            ensure!(
                value.trim() == address.to_string(),
                "Retest Host header must match its loopback address"
            );
        }
        if name.eq_ignore_ascii_case("connection") {
            ensure!(
                value.trim().eq_ignore_ascii_case("close"),
                "Retest requires Connection: close"
            );
            closes_connection = true;
        }
    }
    if body.is_empty() {
        ensure!(
            content_length.is_none_or(|len| len == 0),
            "Non-zero Content-Length on empty retest body"
        );
    } else {
        ensure!(
            matches!(parts[0], "POST" | "PUT" | "PATCH"),
            "HTTP body is only permitted on POST/PUT/PATCH retest requests"
        );
        ensure!(
            content_length == Some(body.len()),
            "Retest Content-Length must match exact body byte length"
        );
    }
    ensure!(
        host_count == 1 && closes_connection,
        "Retest requires one matching Host header and Connection: close"
    );
    Ok(())
}

pub fn replay_request(address: SocketAddr, request: &str) -> Result<String> {
    validate_retest_request(address, request)?;
    let timeout = Duration::from_secs(5);
    let mut stream = TcpStream::connect_timeout(&address, timeout)
        .with_context(|| format!("Cannot connect to local target at {address}; start the server first"))?;
    stream.set_write_timeout(Some(timeout))?;
    stream
        .write_all(request.as_bytes())
        .context("Cannot send local HTTP request")?;
    let deadline = Instant::now() + timeout;
    let mut response = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .context("Local HTTP response timed out")?;
        stream.set_read_timeout(Some(remaining))?;
        let mut buffer = [0_u8; 8192];
        let count = stream
            .read(&mut buffer)
            .context("Cannot read local HTTP response")?;
        if count == 0 {
            break;
        }
        ensure!(
            response.len() + count <= MAX_FINDING_BYTES as usize,
            "Retest response exceeds 1 MiB"
        );
        response.extend_from_slice(&buffer[..count]);
    }
    let decoded = String::from_utf8(response).context("Local response is not valid UTF-8")?;
    ensure!(
        http_status(&decoded).is_some(),
        "Local response has no HTTP/1.1 status line"
    );
    Ok(decoded)
}

fn looks_like_waf_challenge(raw_response: &str) -> bool {
    let lower = raw_response.to_ascii_lowercase();
    lower.contains("cf-mitigated:")
        || lower.contains("attention required! | cloudflare")
        || lower.contains("sorry, you have been blocked")
        || lower.contains("request blocked by waf")
}

pub fn replay_finding(finding: &Finding) -> Result<RetestResult> {
    let target = finding
        .retest
        .as_ref()
        .context("Finding has no retest target")?;
    validate_retest_request(target.address, &finding.request)?;
    validate_retest_request(target.address, &target.owner_request)?;

    let response = match replay_request(target.address, &finding.request) {
        Ok(res) => res,
        Err(err) => {
            return Ok(RetestResult {
                verdict: RetestVerdict::Inconclusive,
                state: RetestVerdict::Inconclusive.canonical_state(),
                reason: format!("Exploit replay failed at transport layer (never counts as fixed): {err}"),
                summary: RetestVerdict::Inconclusive.label(),
                cross_user_status: None,
                owner_status: None,
                response: String::new(),
                owner_response: String::new(),
            });
        }
    };
    let owner_response = match replay_request(target.address, &target.owner_request) {
        Ok(res) => res,
        Err(err) => {
            let cross_user_status = http_status(&response);
            return Ok(RetestResult {
                verdict: RetestVerdict::Inconclusive,
                state: RetestVerdict::Inconclusive.canonical_state(),
                reason: format!("Owner positive-control replay failed at transport layer: {err}"),
                summary: RetestVerdict::Inconclusive.label(),
                cross_user_status,
                owner_status: None,
                response,
                owner_response: String::new(),
            });
        }
    };

    let cross_user_status = http_status(&response);
    let owner_status = http_status(&owner_response);
    let owner_ok = owner_status.is_some_and(|code| (200..=299).contains(&code));
    let cross_ok = cross_user_status.is_some_and(|code| (200..=299).contains(&code));
    let cross_denied = matches!(cross_user_status, Some(401 | 403 | 404));

    let (verdict, reason) = if looks_like_waf_challenge(&response) || looks_like_waf_challenge(&owner_response) {
        (
            RetestVerdict::Inconclusive,
            "WAF/edge challenge intercepted retest; cannot prove application fix.".to_string(),
        )
    } else if cross_ok {
        (
            RetestVerdict::StillExposed,
            format!(
                "Reproduced: unauthorized request still succeeded with HTTP {} (owner HTTP {}).",
                cross_user_status.unwrap_or_default(),
                owner_status.map_or_else(|| "none".to_string(), |c| c.to_string())
            ),
        )
    } else if cross_denied && owner_ok {
        (
            RetestVerdict::Blocked,
            format!(
                "Fixed: unauthorized request denied with HTTP {} while rightful owner positive control succeeded with HTTP {}.",
                cross_user_status.unwrap_or_default(),
                owner_status.unwrap_or_default()
            ),
        )
    } else {
        (
            RetestVerdict::Inconclusive,
            format!(
                "Inconclusive: unauthorized HTTP {} and owner control HTTP {} did not satisfy fixed criteria (requires denied exploit + 2xx owner control).",
                cross_user_status.map_or_else(|| "none".to_string(), |c| c.to_string()),
                owner_status.map_or_else(|| "none".to_string(), |c| c.to_string())
            ),
        )
    };

    Ok(RetestResult {
        verdict,
        state: verdict.canonical_state(),
        reason,
        summary: verdict.label(),
        cross_user_status,
        owner_status,
        response,
        owner_response,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replays_vulnerable_then_fixed_loopback_finding() -> Result<()> {
        let temp_root = std::env::temp_dir().join(format!("august-cli-retest-{}", std::process::id()));
        if temp_root.exists() {
            fs::remove_dir_all(&temp_root)?;
        }
        fs::create_dir_all(temp_root.join("src"))?;
        fs::write(temp_root.join("src/main.rs"), "fn main() {}\n// line 2\n")?;

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        let cross_request = format!(
            "GET /invoices/2002 HTTP/1.1\r\nHost: {address}\r\nX-Demo-User: 1001\r\nConnection: close\r\n\r\n"
        );
        let owner_request = cross_request.replace("1001", "1002");

        let finding = Finding {
            title: "Cross-user invoice read".to_string(),
            request: cross_request,
            response: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_string(),
            source: "src/main.rs".to_string(),
            line: 2,
            severity: Some("high".to_string()),
            category: Some("bola".to_string()),
            evidence_refs: vec![EvidenceRef {
                tx_id: 1,
                role: EvidenceRole::Proof,
                note: "Cross-user invoice read returned 200".to_string(),
            }],
            chain_setup: Vec::new(),
            retest: Some(RetestTarget {
                address,
                owner_request,
            }),
        };
        save_finding(&temp_root, &finding)?;

        let server = std::thread::spawn(move || -> Result<()> {
            for turn in 0..4 {
                let (mut stream, _) = listener.accept()?;
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    let mut byte = [0_u8; 1];
                    stream.read_exact(&mut byte)?;
                    buf.push(byte[0]);
                }
                let status = if turn == 2 { "403 Forbidden" } else { "200 OK" };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                );
                stream.write_all(reply.as_bytes())?;
            }
            Ok(())
        });

        let loaded = load_finding(&temp_root)?;
        let exposed = replay_finding(&loaded.finding)?;
        assert_eq!(exposed.verdict, RetestVerdict::StillExposed);

        let fixed = replay_finding(&loaded.finding)?;
        assert_eq!(fixed.verdict, RetestVerdict::Blocked);

        let event = append_trajectory(
            &temp_root,
            "retest_verified",
            &loaded.finding,
            fixed.cross_user_status,
            fixed.owner_status,
            None,
        )?;
        assert_eq!(event.cross_user_status, Some(403));
        assert_eq!(event.owner_status, Some(200));

        if let Err(err) = server.join() {
            anyhow::bail!("Test server panicked: {err:?}");
        }
        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }

    #[test]
    fn retest_marks_waf_block_and_unreachable_target_inconclusive() -> Result<()> {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        let cross_request = format!(
            "GET /invoices/2002 HTTP/1.1\r\nHost: {address}\r\nX-Demo-User: 1001\r\nConnection: close\r\n\r\n"
        );
        let owner_request = cross_request.replace("1001", "1002");

        let finding = Finding {
            title: "WAF test".to_string(),
            request: cross_request,
            response: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_string(),
            source: "src/main.rs".to_string(),
            line: 1,
            severity: None,
            category: None,
            evidence_refs: Vec::new(),
            chain_setup: Vec::new(),
            retest: Some(RetestTarget {
                address,
                owner_request,
            }),
        };

        let server = std::thread::spawn(move || -> Result<()> {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept()?;
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    let mut byte = [0_u8; 1];
                    stream.read_exact(&mut byte)?;
                    buf.push(byte[0]);
                }
                let reply = "HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                stream.write_all(reply.as_bytes())?;
            }
            Ok(())
        });

        let waf_result = replay_finding(&finding)?;
        assert_eq!(waf_result.verdict, RetestVerdict::Inconclusive);
        assert_eq!(waf_result.state, "inconclusive");
        server.join().expect("server thread panicked")?;

        // Listener is dropped now: closed port must also return Inconclusive, never Blocked.
        let down_result = replay_finding(&finding)?;
        assert_eq!(down_result.verdict, RetestVerdict::Inconclusive);
        assert_eq!(down_result.state, "inconclusive");
        Ok(())
    }

    #[test]
    fn regression_script_escapes_shell_metacharacters_and_enforces_class_semantics() -> Result<()> {
        let temp_root = std::env::temp_dir().join(format!("august-reg-sec-{}", std::process::id()));
        if temp_root.exists() {
            fs::remove_dir_all(&temp_root)?;
        }
        fs::create_dir_all(&temp_root)?;

        // 1. Shell-injection test: malicious $(...) and backticks in URL path must never execute.
        let canary = temp_root.join("shell-injection-canary");
        let injected_path = format!(
            "/search?q=$(touch {})&x=`touch {}`",
            canary.display(),
            canary.display()
        );
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        let finding = Finding {
            title: "Shell escaping check".to_string(),
            request: format!(
                "GET {injected_path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
            ),
            response: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_string(),
            source: "app.py".to_string(),
            line: 1,
            severity: Some("high".to_string()),
            category: Some("ssrf_redirect_hop".to_string()),
            evidence_refs: Vec::new(),
            chain_setup: Vec::new(),
            retest: None,
        };
        let script_path = write_regression_script(&temp_root, &finding)?;
        let server = std::thread::spawn(move || -> Result<()> {
            let (mut stream, _) = listener.accept()?;
            let mut buf = Vec::new();
            while !buf.ends_with(b"\r\n\r\n") {
                let mut byte = [0_u8; 1];
                stream.read_exact(&mut byte)?;
                buf.push(byte[0]);
            }
            stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 7\r\nConnection: close\r\n\r\nblocked")?;
            Ok(())
        });
        let (code, output) = execute_regression_script(&script_path)?;
        server.join().expect("server thread panicked")?;
        assert!(!canary.exists(), "Shell metacharacters in URL must never execute");
        assert_eq!(code, 0, "HTTP 400 must pass SSRF regression: {output}");

        // 2. Dead target on race_double_spend must return exit 3 (inconclusive), never exit 0 (PASS).
        let closed_listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let dead_addr = closed_listener.local_addr()?;
        drop(closed_listener);
        let race_finding = Finding {
            title: "Race dead target check".to_string(),
            request: format!(
                "POST /wallet/withdraw HTTP/1.1\r\nHost: {dead_addr}\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{{\"amount\":100}}"
            ),
            response: "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}".to_string(),
            source: "app.py".to_string(),
            line: 10,
            severity: Some("critical".to_string()),
            category: Some("race_double_spend".to_string()),
            evidence_refs: Vec::new(),
            chain_setup: Vec::new(),
            retest: None,
        };
        let race_script = write_regression_script(&temp_root, &race_finding)?;
        let (race_code, race_out) = execute_regression_script(&race_script)?;
        assert_eq!(race_code, 3, "Unreachable race target must be inconclusive, not PASS: {race_out}");

        // 3. session_fixation: echoes sid -> FAIL (1); rotates sid on 200 -> PASS (0).
        let sf_listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let sf_addr = sf_listener.local_addr()?;
        let sf_body = r#"{"user":"alice","session_id":"augustsess999999"}"#;
        let sf_finding = Finding {
            title: "Session fixation check".to_string(),
            request: format!(
                "POST /session/login HTTP/1.1\r\nHost: {sf_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sf_body}",
                sf_body.len()
            ),
            response: "HTTP/1.1 200 OK\r\nSet-Cookie: sid=augustsess999999\r\nContent-Length: 2\r\n\r\n{}".to_string(),
            source: "app.py".to_string(),
            line: 20,
            severity: Some("high".to_string()),
            category: Some("session_fixation".to_string()),
            evidence_refs: Vec::new(),
            chain_setup: Vec::new(),
            retest: None,
        };
        let sf_script = write_regression_script(&temp_root, &sf_finding)?;
        let sf_server = std::thread::spawn(move || -> Result<()> {
            for turn in 0..2 {
                let (mut stream, _) = sf_listener.accept()?;
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    let mut byte = [0_u8; 1];
                    stream.read_exact(&mut byte)?;
                    buf.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&buf);
                let len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                let mut body = vec![0_u8; len];
                stream.read_exact(&mut body)?;
                let resp = if turn == 0 {
                    "HTTP/1.1 200 OK\r\nSet-Cookie: ultra_session=augustsess999999; HttpOnly\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                } else {
                    "HTTP/1.1 200 OK\r\nSet-Cookie: ultra_session=rotated-fresh-random-id; HttpOnly\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                };
                stream.write_all(resp.as_bytes())?;
            }
            Ok(())
        });
        let (vuln_code, vuln_out) = execute_regression_script(&sf_script)?;
        let (fixed_code, fixed_out) = execute_regression_script(&sf_script)?;
        sf_server.join().expect("sf server panicked")?;
        assert_eq!(vuln_code, 1, "Echoed sid must fail regression: {vuln_out}");
        assert_eq!(fixed_code, 0, "Rotated sid on 200 must pass regression: {fixed_out}");

        // 4. cookie_csrf ignores body markers: 200 with a different JSON body still FAILs (1).
        let csrf_listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let csrf_addr = csrf_listener.local_addr()?;
        let csrf_finding = Finding {
            title: "Cookie CSRF check".to_string(),
            request: format!(
                "POST /account/email HTTP/1.1\r\nHost: {csrf_addr}\r\nCookie: sid=abc\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            ),
            response: "HTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\n{\"csrf\":\"not-required\"}".to_string(),
            source: "app.py".to_string(),
            line: 30,
            severity: Some("high".to_string()),
            category: Some("cookie_csrf".to_string()),
            evidence_refs: Vec::new(),
            chain_setup: Vec::new(),
            retest: None,
        };
        let csrf_script = write_regression_script(&temp_root, &csrf_finding)?;
        let csrf_server = std::thread::spawn(move || -> Result<()> {
            let (mut stream, _) = csrf_listener.accept()?;
            let mut buf = Vec::new();
            while !buf.ends_with(b"\r\n\r\n") {
                let mut byte = [0_u8; 1];
                stream.read_exact(&mut byte)?;
                buf.push(byte[0]);
            }
            let mut body = [0_u8; 2];
            let _ = stream.read_exact(&mut body);
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")?;
            Ok(())
        });
        let (csrf_code, csrf_out) = execute_regression_script_for_finding(&csrf_script, &csrf_finding)?;
        csrf_server.join().expect("csrf server panicked")?;
        assert_eq!(csrf_code, 1, "Cookie CSRF 200 without marker text must still FAIL: {csrf_out}");

        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }

    #[test]
    fn regression_script_strips_canary_credentials_uses_0700_perms_and_replays_via_env() -> Result<()> {
        let temp_root = std::env::temp_dir().join(format!("august-reg-cred-{}", std::process::id()));
        if temp_root.exists() {
            fs::remove_dir_all(&temp_root)?;
        }
        fs::create_dir_all(&temp_root)?;

        let canary_bearer = "CANARY_BEARER_SECRET_999";
        let canary_cookie = "CANARY_COOKIE_SECRET_888";
        let canary_api_key = "CANARY_API_KEY_777";
        let canary_owner_bearer = "CANARY_OWNER_BEARER_666";
        let canary_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjYW5hcnlfdXNlciJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;

        let finding = Finding {
            title: "BOLA with auth credentials".to_string(),
            request: format!(
                "GET /api/orders/42 HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {canary_bearer}\r\nCookie: sid={canary_cookie}\r\nX-API-Key: {canary_api_key}\r\nX-Custom-Token: {canary_jwt}\r\nAccept: application/json\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
            ),
            response: format!(
                "HTTP/1.1 200 OK\r\nSet-Cookie: sid={canary_cookie}\r\nContent-Type: application/json\r\nContent-Length: 92\r\n\r\n{{\"id\":42,\"owner\":\"victim-alice-record\",\"api_key\":\"{canary_api_key}\",\"token\":\"{canary_jwt}\"}}"
            ),
            source: "app.py".to_string(),
            line: 42,
            severity: Some("high".to_string()),
            category: Some("bola".to_string()),
            evidence_refs: Vec::new(),
            chain_setup: Vec::new(),
            retest: Some(RetestTarget {
                address,
                owner_request: format!(
                    "GET /api/orders/42 HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {canary_owner_bearer}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
                ),
            }),
        };

        // 1) Calibration request during write_regression_script + 2) exploit & owner requests during replay
        let server = std::thread::spawn(move || -> Result<()> {
            for turn in 0..3 {
                let (mut stream, _) = listener.accept()?;
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    let mut byte = [0_u8; 1];
                    stream.read_exact(&mut byte)?;
                    buf.push(byte[0]);
                }
                let req_str = String::from_utf8_lossy(&buf).to_string();
                let resp = if turn == 0 || turn == 2 {
                    // Owner positive control must receive Actor B auth header
                    assert!(
                        req_str.contains("CANARY_OWNER_BEARER_666"),
                        "Owner request missing runtime auth header: {req_str}"
                    );
                    "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                } else {
                    // Exploit request must receive Actor A auth headers via env vars
                    assert!(
                        req_str.contains("CANARY_BEARER_SECRET_999"),
                        "Exploit request missing runtime Authorization: {req_str}"
                    );
                    assert!(
                        req_str.contains("CANARY_COOKIE_SECRET_888"),
                        "Exploit request missing runtime Cookie: {req_str}"
                    );
                    assert!(
                        req_str.contains("CANARY_API_KEY_777"),
                        "Exploit request missing runtime X-API-Key: {req_str}"
                    );
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndenied"
                };
                stream.write_all(resp.as_bytes())?;
            }
            Ok(())
        });

        let script_path = write_regression_script(&temp_root, &finding)?;
        let content = fs::read_to_string(&script_path)?;

        // Zero canary secrets anywhere in generated .sh
        assert!(!content.contains(canary_bearer), "Bearer canary leaked in script:\n{content}");
        assert!(!content.contains(canary_cookie), "Cookie canary leaked in script:\n{content}");
        assert!(!content.contains(canary_api_key), "API key canary leaked in script:\n{content}");
        assert!(!content.contains(canary_owner_bearer), "Owner bearer canary leaked in script:\n{content}");
        assert!(!content.contains(canary_jwt), "JWT canary leaked in script:\n{content}");

        // Runtime env var references and header comment present; non-secret headers preserved
        assert!(content.contains("${AUGUST_ACTOR_A_AUTH:?Set AUGUST_ACTOR_A_AUTH}"));
        assert!(content.contains("${AUGUST_ACTOR_B_AUTH:?Set AUGUST_ACTOR_B_AUTH}"));
        assert!(content.contains("${AUGUST_COOKIE:?Set AUGUST_COOKIE}"));
        assert!(content.contains("${AUGUST_ACTOR_A_API_KEY:?Set AUGUST_ACTOR_A_API_KEY}"));
        assert!(content.contains("# Required environment variables to replay"));
        assert!(content.contains("-H 'Accept: application/json'"));
        assert!(content.contains("-H 'Content-Type: application/json'"));

        // Unix permissions must be private 0o700 on both directory and script
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir_mode = fs::metadata(script_path.parent().unwrap())?.permissions().mode() & 0o777;
            let file_mode = fs::metadata(&script_path)?.permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "regressions dir must be 0o700");
            assert_eq!(file_mode, 0o700, "regression script must be 0o700");
        }

        // Running without env vars refuses to run with a clear message before hitting server
        let (no_env_code, no_env_out) = execute_regression_script(&script_path)?;
        assert_ne!(no_env_code, 0, "Missing env vars must fail script cleanly");
        assert!(
            no_env_out.contains("Set AUGUST_ACTOR_A_AUTH"),
            "Expected missing env prompt, got: {no_env_out}"
        );

        // Running via execute_regression_script_for_finding injects runtime env and passes cleanly!
        let (code, output) = execute_regression_script_for_finding(&script_path, &finding)?;
        server.join().expect("server thread panicked")?;
        assert_eq!(code, 0, "Retest with finding env vars must pass: {output}");

        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }

    #[test]
    fn redact_wire_credentials_scrubs_secrets_and_preserves_http_structure() {
        let canary_bearer = "CANARY_BEARER_SECRET_999";
        let canary_cookie = "CANARY_COOKIE_SECRET_888";
        let canary_api_key = "CANARY_API_KEY_777";
        let canary_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";

        let raw_request = format!(
            "POST /api/v1/orders/42?page=2&api_key={canary_api_key} HTTP/1.1\r\n\
             Host: 127.0.0.1:8000\r\n\
             Authorization: Bearer {canary_bearer}\r\n\
             Cookie: session={canary_cookie}\r\n\
             X-API-Key: {canary_api_key}\r\n\
             X-Auth-Token: {canary_bearer}\r\n\
             X-Session-Token: {canary_cookie}\r\n\
             Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\
             Content-Type: application/json\r\n\
             Accept: application/json\r\n\r\n\
             {{\"order_id\":42,\"status\":\"open\",\"password\":\"{canary_bearer}\",\"access_token\":\"{canary_jwt}\",\"refresh_token\":\"{canary_cookie}\",\"api_key\":\"{canary_api_key}\",\"secret\":\"my-secret-val\",\"token\":\"tok-secret-val\"}}"
        );
        let redacted_req = redact_wire_credentials(&raw_request);

        for secret in [canary_bearer, canary_cookie, canary_api_key, canary_jwt, "dXNlcjpwYXNz", "my-secret-val", "tok-secret-val"] {
            assert!(
                !redacted_req.contains(secret),
                "Secret {secret} leaked in redacted request:\n{redacted_req}"
            );
        }
        // Structural HTTP & non-secret data preserved
        assert!(redacted_req.starts_with("POST /api/v1/orders/42?page=2&api_key=[REDACTED] HTTP/1.1"));
        assert!(redacted_req.contains("Content-Type: application/json"));
        assert!(redacted_req.contains("Accept: application/json"));
        assert!(redacted_req.contains("Authorization: [REDACTED]"));
        assert!(redacted_req.contains("Cookie: [REDACTED]"));
        assert!(redacted_req.contains("X-API-Key: [REDACTED]"));
        assert!(redacted_req.contains("\"order_id\":42"));
        assert!(redacted_req.contains("\"status\":\"open\""));
        assert!(redacted_req.contains("\"password\":\"[REDACTED]\""));
        assert!(redacted_req.contains("\"access_token\":\"[REDACTED]\""));
        assert!(redacted_req.contains("\"refresh_token\":\"[REDACTED]\""));
        assert!(redacted_req.contains("\"api_key\":\"[REDACTED]\""));
        assert!(redacted_req.contains("\"secret\":\"[REDACTED]\""));
        assert!(redacted_req.contains("\"token\":\"[REDACTED]\""));

        let raw_response = format!(
            "HTTP/1.1 200 OK\r\n\
             Set-Cookie: sid={canary_cookie}; HttpOnly\r\n\
             Content-Type: application/json\r\n\r\n\
             {{\"user_id\":7,\"role\":\"member\",\"token\":\"{canary_jwt}\"}}"
        );
        let redacted_resp = redact_wire_credentials(&raw_response);
        assert!(!redacted_resp.contains(canary_cookie));
        assert!(!redacted_resp.contains(canary_jwt));
        assert!(redacted_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(redacted_resp.contains("Set-Cookie: [REDACTED]"));
        assert!(redacted_resp.contains("Content-Type: application/json"));
        assert!(redacted_resp.contains("\"user_id\":7"));
        assert!(redacted_resp.contains("\"role\":\"member\""));
    }
}
