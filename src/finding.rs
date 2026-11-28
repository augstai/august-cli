use std::{
    fs,
    io::{Read as _, Write as _},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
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
            for v in map.values() {
                collect_json_string_values(v, out);
            }
        }
        _ => {}
    }
}

// Extract distinctive victim-leak markers from the captured exploit proof body. Markers are
// string values long enough to be specific, excluding SQL echo text, the request path itself,
// and generic scaffold tokens. Post-fix responses must no longer contain them.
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
) -> (String, bool) {
    let clean_method = match wire.method.to_ascii_uppercase().as_str() {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" => wire.method.to_ascii_uppercase(),
        _ => "GET".to_string(),
    };
    let mut cmd = format!("curl -s --max-time 6 -X {clean_method}");
    for (name, value) in &wire.headers {
        cmd.push_str(&format!(
            " -H '{}: {}'",
            shell_escape_single(name),
            shell_escape_single(value)
        ));
    }
    if !wire.body.is_empty() {
        cmd.push_str(&format!(
            " --data '{}'",
            shell_escape_single(&wire.body)
        ));
    }
    // Single-quote the entire path/query so untrusted URL characters ($(...), `...`, $VAR, ")
    // can never be expanded by the shell; splice "$august_chain_tok" only for the exact token.
    if let Some(stale) = replace_token
        && stale.len() >= 8
        && let Some((prefix, suffix)) = wire.path.split_once(stale)
    {
        cmd.push_str(&format!(
            " \"${{{base_var}}}\"'{}'\"$august_chain_tok\"'{}'",
            shell_escape_single(prefix),
            shell_escape_single(suffix)
        ));
        (cmd, true)
    } else {
        cmd.push_str(&format!(
            " \"${{{base_var}}}\"'{}'",
            shell_escape_single(&wire.path)
        ));
        (cmd, false)
    }
}

fn curl_command_for(base_var: &str, wire: &WireParts) -> String {
    curl_command_for_with_token(base_var, wire, None).0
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
    // For state-changing CSRF and session fixation, a 2xx without CSRF/rotation IS the exploit;
    // body text markers must not suppress FAIL on real apps whose JSON schema differs.
    let markers = if matches!(category_str, "cookie_csrf" | "session_fixation" | "race_double_spend" | "webhook_replay") {
        Vec::new()
    } else {
        extract_leak_markers(&finding.request, &finding.response)
    };

    let replace_token = finding
        .chain_setup
        .iter()
        .find_map(|s| s.replace_token.as_deref());
    let (exploit_curl, chain_substitution_active) =
        curl_command_for_with_token("BASE_URL", &exploit_wire, replace_token);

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
    script.push_str("set -u\n");
    script.push_str(&format!("BASE_URL=\"${{AUGUST_BASE_URL:-{default_base}}}\"\n\n"));

    script.push_str("exploit_body_file=$(mktemp)\n");
    script.push_str("exploit_headers_file=$(mktemp)\n");
    script.push_str("setup_body_file=$(mktemp)\n");
    script.push_str("trap 'rm -f \"$exploit_body_file\" \"$exploit_headers_file\" \"$setup_body_file\"' EXIT\n");

    // Chain setup re-execution: refresh ephemeral artifacts (minted cursors, fixed sessions) so the
    // exploit proof still replays after the target server restarts with a patch applied.
    for (step_idx, step) in finding.chain_setup.iter().enumerate() {
        let Some(setup_wire) = parse_wire_for_curl(&step.request) else {
            continue;
        };
        let setup_curl = curl_command_for("BASE_URL", &setup_wire);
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

    if let Some(owner) = &owner_wire {
        let owner_curl = curl_command_for("BASE_URL", owner);
        script.push_str(&format!(
            "owner_status=$({} -o /dev/null -w \"%{{http_code}}\")\n",
            owner_curl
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

    let script_id = regression_script_id(finding);
    let script_path = regressions_dir.join(format!("{script_id}.sh"));
    if let Ok(meta) = fs::symlink_metadata(&script_path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "Refusing to overwrite symlinked regression script"
        );
    }
    fs::write(&script_path, script).context("Cannot write regression script")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut perms = fs::metadata(&script_path)
            .context("Cannot stat regression script")?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).context("Cannot chmod regression script")?;
    }
    Ok(script_path)
}

// Execute a generated regression artifact. Returns the script exit code and combined output.
pub fn execute_regression_script(script_path: &Path) -> Result<(i32, String)> {
    ensure!(
        script_path.is_file() && !fs::symlink_metadata(script_path)?.file_type().is_symlink(),
        "Regression script must be a real file"
    );
    let output = std::process::Command::new("bash")
        .arg(script_path)
        .output()
        .or_else(|_| std::process::Command::new("sh").arg(script_path).output())
        .context("Cannot execute regression script with bash/sh")?;
    let code = output.status.code().unwrap_or(3);
    let mut combined = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.trim().is_empty() {
        combined.push_str(&stderr);
    }
    Ok((code, combined.trim().to_string()))
}

pub fn validate_retest_request(address: SocketAddr, request: &str) -> Result<()> {
    ensure!(
        address.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) && address.port() != 0,
        "Retest only supports explicit 127.0.0.1 loopback addresses"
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
        let (csrf_code, csrf_out) = execute_regression_script(&csrf_script)?;
        csrf_server.join().expect("csrf server panicked")?;
        assert_eq!(csrf_code, 1, "Cookie CSRF 200 without marker text must still FAIL: {csrf_out}");

        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }
}
