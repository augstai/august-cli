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
}
