use std::{
    collections::BTreeMap,
    fs,
    io::Read as _,
    path::Path,
    process::Command,
};

use anyhow::{Context as _, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::finding::ensure_safe_august_dir;

pub const MAX_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_LINE_BYTES: usize = 128 * 1024;
pub const MAX_ROWS: usize = 500;
const REVIEWS_FILE: &str = "reviews.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Review {
    Candidate,
    Confirmed,
    Dismissed,
}

impl Review {
    pub fn label(self) -> &'static str {
        match self {
            Self::Candidate => "Candidate · needs human review",
            Self::Confirmed => "Confirmed by reviewer",
            Self::Dismissed => "Dismissed by reviewer",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Observation {
    pub fingerprint: String,
    pub scanner: &'static str,
    pub title: String,
    pub target: String,
    pub severity: String,
    pub identifier: String,
    pub module: String,
    pub timestamp: String,
    pub source: String,
    pub line: usize,
    pub review: Review,
}

#[derive(Default, Debug, Serialize)]
pub struct Imports {
    pub observations: Vec<Observation>,
    pub files_loaded: usize,
    pub notices: Vec<String>,
}

#[derive(Default, Debug, Serialize, Deserialize)]
struct ReviewStore {
    entries: BTreeMap<String, ReviewRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReviewRecord {
    status: Review,
    updated_at: String,
}

// Scanner-controlled strings can contain secrets even when they look like canonical IDs.
fn identifier(value: Option<&Value>) -> String {
    let raw = value.and_then(Value::as_str).unwrap_or_default();
    match raw {
        "" => String::new(),
        "august-local-inert-marker"
        | "local-marker"
        | "generic-api-key"
        | "SCAN"
        | "DNS_NAME"
        | "IP_ADDRESS"
        | "IP_RANGE"
        | "OPEN_TCP_PORT"
        | "URL"
        | "URL_UNVERIFIED"
        | "HTTP_RESPONSE"
        | "FINDING"
        | "VULNERABILITY"
        | "TECHNOLOGY"
        | "PROTOCOL"
        | "EMAIL_ADDRESS"
        | "SOCIAL"
        | "STORAGE_BUCKET"
        | "SEED"
        | "http"
        | "httpx"
        | "excavate" => raw.into(),
        _ => "[custom metadata omitted]".into(),
    }
}

fn first_string<'a>(values: &[Option<&'a Value>]) -> Option<&'a Value> {
    values
        .iter()
        .copied()
        .flatten()
        .find(|value| value.as_str().is_some_and(|raw| !raw.trim().is_empty()))
}

fn bbot_payload(value: &Value) -> &Value {
    [value.get("data_json"), value.get("data")]
        .into_iter()
        .flatten()
        .find(|data| {
            data.as_str().is_some_and(|raw| !raw.trim().is_empty())
                || first_string(&[data.get("url"), data.get("host"), data.get("severity")])
                    .is_some()
        })
        .unwrap_or(&Value::Null)
}

fn severity(value: Option<&Value>) -> String {
    let raw = value
        .and_then(Value::as_str)
        .filter(|text| text.len() <= 8)
        .unwrap_or_default()
        .to_ascii_lowercase();
    match raw.as_str() {
        "info" | "low" | "medium" | "high" | "critical" | "unknown" => raw,
        _ => "unknown".into(),
    }
}

fn timestamp(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    if let Some(seconds) = value
        .as_f64()
        .filter(|num| num.is_finite() && *num >= 0.0 && *num <= 253_402_300_799.0)
    {
        return chrono::DateTime::from_timestamp(
            seconds as i64,
            (seconds.fract() * 1_000_000_000.0) as u32,
        )
        .map(|parsed| parsed.to_rfc3339())
        .unwrap_or_default();
    }
    value
        .as_str()
        .filter(|text| text.len() <= 64)
        .and_then(|text| chrono::DateTime::parse_from_rfc3339(text).ok())
        .map(|parsed| parsed.to_rfc3339())
        .unwrap_or_default()
}

// Display origins only: URL paths and query strings can carry reset tokens or credentials.
fn target(value: Option<&Value>) -> String {
    let Some(raw) = value
        .and_then(Value::as_str)
        .filter(|raw| raw.len() <= 4096)
    else {
        return String::new();
    };
    if raw.contains("://") {
        let Ok(parsed_url) = url::Url::parse(raw) else {
            return "[target omitted]".into();
        };
        if matches!(parsed_url.scheme(), "http" | "https") && parsed_url.host().is_some() {
            let origin = parsed_url.origin().ascii_serialization();
            return if origin.len() <= 300 {
                origin
            } else {
                "[target omitted]".into()
            };
        }
        return "[non-HTTP target omitted]".into();
    }
    if raw.len() <= 253
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_:[]".contains(&byte))
    {
        raw.into()
    } else {
        "[target omitted]".into()
    }
}

fn compute_fingerprint(
    scanner: &str,
    source: &str,
    line: usize,
    title: &str,
    endpoint: &str,
    identifier_val: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(scanner.as_bytes());
    hasher.update(b"|");
    hasher.update(source.as_bytes());
    hasher.update(b":");
    hasher.update(line.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(title.as_bytes());
    hasher.update(b"|");
    hasher.update(endpoint.as_bytes());
    hasher.update(b"|");
    hasher.update(identifier_val.as_bytes());
    let digest = hex::encode(hasher.finalize());
    digest[..16].to_string()
}

fn parse_row(
    value: &Value,
    scanner: &'static str,
    source: &str,
    line: usize,
) -> Result<Observation> {
    ensure!(value.is_object(), "row is not a JSON object");
    let (title, endpoint, row_severity, row_identifier, module) = if scanner == "BBOT" {
        let event_type = value
            .get("type")
            .and_then(Value::as_str)
            .context("BBOT row has no type")?;
        ensure!(!event_type.is_empty(), "BBOT row has an empty type");
        let data = bbot_payload(value);
        let endpoint = if data.is_string()
            && matches!(
                event_type,
                "DNS_NAME"
                    | "IP_ADDRESS"
                    | "IP_RANGE"
                    | "OPEN_TCP_PORT"
                    | "URL"
                    | "URL_UNVERIFIED"
            ) {
            target(Some(data))
        } else {
            target(first_string(&[
                data.get("url"),
                data.get("host"),
                value.get("host"),
            ]))
        };
        (
            identifier(value.get("type")),
            endpoint,
            severity(data.get("severity")),
            identifier(value.get("id")),
            identifier(value.get("module")),
        )
    } else if scanner == "Katana" {
        ensure!(
            value["kind"] == "endpoint",
            "Katana row requires endpoint kind"
        );
        (
            "Endpoint discovery".into(),
            target(value.get("host")),
            "info".into(),
            identifier(first_string(&[
                value.get("route_id"),
                value.get("route_hash"),
            ])),
            String::new(),
        )
    } else if scanner == "Gitleaks" {
        ensure!(
            value["kind"] == "secret-candidate",
            "Gitleaks row requires secret-candidate kind"
        );
        let rule = value
            .get("rule_id")
            .and_then(Value::as_str)
            .context("Gitleaks row has no rule_id")?;
        ensure!(
            !rule.is_empty()
                && rule.len() <= 160
                && rule
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte)),
            "Gitleaks rule_id must be a bounded canonical identifier"
        );
        (
            "Secret candidate".into(),
            String::new(),
            "unknown".into(),
            identifier(value.get("rule_id")),
            String::new(),
        )
    } else {
        let template = value
            .get("template-id")
            .and_then(Value::as_str)
            .context("Nuclei row has no template-id")?;
        ensure!(!template.is_empty(), "Nuclei row has an empty template-id");
        (
            identifier(value.get("template-id")),
            target(first_string(&[value.get("matched-at"), value.get("host")])),
            severity(value["info"].get("severity")),
            identifier(value.get("template-id")),
            identifier(value.get("matcher-name")),
        )
    };

    let fingerprint =
        compute_fingerprint(scanner, source, line, &title, &endpoint, &row_identifier);

    Ok(Observation {
        fingerprint,
        scanner,
        title,
        target: endpoint,
        severity: row_severity,
        identifier: row_identifier,
        module,
        timestamp: timestamp(value.get("timestamp")),
        source: source.into(),
        line,
        review: Review::Candidate,
    })
}

fn parse(bytes: &[u8], scanner: &'static str, source: &str) -> Result<Vec<Observation>> {
    ensure!(bytes.len() as u64 <= MAX_BYTES, "file exceeds 8 MiB");
    let mut observations = Vec::new();
    // Reject the whole file on any invalid row rather than showing a partial scan.
    for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        ensure!(index <= MAX_ROWS, "file exceeds 500 rows");
        ensure!(
            line.len() <= MAX_LINE_BYTES,
            "line {} exceeds 128 KiB",
            index + 1
        );
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        ensure!(observations.len() < MAX_ROWS, "file exceeds 500 rows");
        let value: Value = serde_json::from_slice(line)
            .with_context(|| format!("invalid JSON at line {}", index + 1))?;
        observations.push(
            parse_row(&value, scanner, source, index + 1)
                .with_context(|| format!("invalid scanner record at line {}", index + 1))?,
        );
    }
    Ok(observations)
}

#[cfg(unix)]
fn open_import(root: &Path, name: &str) -> Result<Option<fs::File>> {
    use std::{
        ffi::{CStr, CString},
        os::{
            fd::{AsRawFd as _, FromRawFd as _},
            unix::fs::OpenOptionsExt as _,
        },
    };

    fn open_child(parent: &fs::File, child_name: &CStr, directory: bool) -> std::io::Result<fs::File> {
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | if directory {
                libc::O_DIRECTORY
            } else {
                libc::O_NONBLOCK
            };
        // SAFETY: parent fd is valid and open, child_name is NUL-terminated, and O_NOFOLLOW blocks symlink traversal at every hop.
        let descriptor = unsafe { libc::openat(parent.as_raw_fd(), child_name.as_ptr(), flags) };
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { fs::File::from_raw_fd(descriptor) })
    }

    let root_fd = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(root)
        .context("cannot safely open project folder")?;
    let directory = match open_child(&root_fd, c".august-cyber", true) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).context("cannot safely open .august-cyber; symlinks are not allowed");
        }
    };
    let c_name = CString::new(name)?;
    match open_child(&directory, &c_name, false) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).context("cannot safely open import file; symlinks are not allowed")
        }
    }
}

#[cfg(not(unix))]
fn open_import(_root: &Path, _name: &str) -> Result<Option<fs::File>> {
    bail!("Scanner imports require Unix race-safe O_NOFOLLOW confinement")
}

fn load_review_store(root: &Path) -> ReviewStore {
    let Some(file) = open_import(root, REVIEWS_FILE).ok().flatten() else {
        return ReviewStore::default();
    };
    let mut bytes = Vec::new();
    if file.take(512 * 1024).read_to_end(&mut bytes).is_err() {
        return ReviewStore::default();
    }
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub fn load(root: &Path) -> Imports {
    let mut result = Imports::default();
    let reviews = load_review_store(root);

    for (scanner, name) in [
        ("BBOT", "bbot.jsonl"),
        ("Nuclei", "nuclei.jsonl"),
        ("Katana", "katana.jsonl"),
        ("Gitleaks", "gitleaks.jsonl"),
    ] {
        let source = format!(".august-cyber/{name}");
        let loaded = (|| -> Result<Option<Vec<Observation>>> {
            let Some(file) = open_import(root, name)? else {
                return Ok(None);
            };
            let metadata = file.metadata()?;
            ensure!(metadata.is_file(), "import is not a regular file");
            ensure!(metadata.len() <= MAX_BYTES, "file exceeds 8 MiB");
            let mut bytes = Vec::new();
            file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
            Ok(Some(parse(&bytes, scanner, &source)?))
        })();

        match loaded {
            Ok(Some(mut rows)) => {
                result.files_loaded += 1;
                for row in &mut rows {
                    if let Some(saved) = reviews.entries.get(&row.fingerprint) {
                        row.review = saved.status;
                    }
                }
                if result.observations.len() + rows.len() <= MAX_ROWS * 2 {
                    result.observations.extend(rows);
                } else {
                    result.notices.push(format!(
                        "{source}: skipped; limit is 1,000 total observations"
                    ));
                }
            }
            Ok(None) => {}
            Err(error) => result
                .notices
                .push(format!("{source}: rejected ({error:#})")),
        }
    }
    result
}

pub fn save_review_decision(root: &Path, selector: &str, decision: Review) -> Result<Observation> {
    let mut imports = load(root);
    ensure!(
        !imports.observations.is_empty(),
        "No scanner observations loaded in .august-cyber/"
    );

    let matched_index = if let Ok(one_based) = selector.parse::<usize>() {
        ensure!(
            one_based >= 1 && one_based <= imports.observations.len(),
            "Observation index {one_based} is out of range (1..={})",
            imports.observations.len()
        );
        one_based - 1
    } else {
        imports
            .observations
            .iter()
            .position(|obs| obs.fingerprint.starts_with(selector))
            .with_context(|| format!("No observation matches '{selector}'"))?
    };

    let august_dir = ensure_safe_august_dir(root)?;
    let mut store = load_review_store(root);
    let target_obs = &mut imports.observations[matched_index];
    target_obs.review = decision;

    if decision == Review::Candidate {
        store.entries.remove(&target_obs.fingerprint);
    } else {
        store.entries.insert(
            target_obs.fingerprint.clone(),
            ReviewRecord {
                status: decision,
                updated_at: chrono::Utc::now().to_rfc3339(),
            },
        );
    }

    let reviews_path = august_dir.join(REVIEWS_FILE);
    if let Ok(meta) = fs::symlink_metadata(&reviews_path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "Refusing to overwrite symlinked reviews.json"
        );
    }
    let temp_path = august_dir.join(format!("reviews.{}.tmp", std::process::id()));
    let encoded = serde_json::to_vec_pretty(&store)?;
    fs::write(&temp_path, encoded).context("Cannot write temporary reviews.json")?;
    fs::rename(&temp_path, &reviews_path).context("Cannot finalize reviews.json")?;

    Ok(target_obs.clone())
}

pub fn run_local_scanners(root: &Path) -> Result<(String, Imports)> {
    let canonical_root = root.canonicalize().context("Cannot resolve project folder")?;
    let demo_runner = canonical_root.join("scanners").join("run_all.py");
    if demo_runner.is_file() {
        let output = Command::new("python3")
            .arg(&demo_runner)
            .current_dir(&canonical_root)
            .output()
            .context("Failed to execute python3 scanners/run_all.py")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("scanners/run_all.py failed: {}", stderr.trim());
        }
        let imports = load(&canonical_root);
        return Ok((
            "Executed sandboxed local scanner suite (scanners/run_all.py)".to_string(),
            imports,
        ));
    }

    let imports = load(&canonical_root);
    Ok((
        "Loaded existing scanner imports from .august-cyber/".to_string(),
        imports,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_secrets_and_persists_human_review() -> Result<()> {
        let secret = "sk_live_SYNTHETIC_ONLY_DO_NOT_USE_0123456789";
        let temp_root = std::env::temp_dir().join(format!("august-cli-scan-{}", std::process::id()));
        if temp_root.exists() {
            fs::remove_dir_all(&temp_root)?;
        }
        fs::create_dir_all(temp_root.join(".august-cyber"))?;

        let nuclei_row = serde_json::json!({
            "template-id": "august-local-inert-marker",
            "matcher-name": secret,
            "info": { "severity": "high", "name": secret },
            "matched-at": format!("https://example.invalid/reset?token={secret}")
        });
        fs::write(
            temp_root.join(".august-cyber/nuclei.jsonl"),
            format!("{}\n", serde_json::to_string(&nuclei_row)?),
        )?;

        let initial = load(&temp_root);
        assert_eq!(initial.files_loaded, 1);
        assert_eq!(initial.observations.len(), 1);
        let serialized_debug = format!("{:?}", initial.observations[0]);
        assert!(!serialized_debug.contains(secret));
        assert_eq!(initial.observations[0].target, "https://example.invalid");
        assert_eq!(initial.observations[0].review, Review::Candidate);

        let updated = save_review_decision(&temp_root, "1", Review::Confirmed)?;
        assert_eq!(updated.review, Review::Confirmed);

        let reloaded = load(&temp_root);
        assert_eq!(reloaded.observations[0].review, Review::Confirmed);

        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }
}
