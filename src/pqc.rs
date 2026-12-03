use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{TcpStream, ToSocketAddrs as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail};
use chrono::Utc;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::banner::Style;

const DEFAULT_MAX_SCAN_FILES: usize = 25_000;
const MAX_SOURCE_BYTES: u64 = 512 * 1024;
const MAX_PEM_INSPECT_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
const MAX_FINDINGS: usize = 500;

const ADVISORY_REFERENCE: &str =
    "Dec 2, 2026 NSA/CISA + 8-tech-giant joint PQC migration advisory · NIST FIPS 203/204/205";

const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".august-cyber",
    "node_modules",
    "target",
    ".next",
    "dist",
    "build",
    "out",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    "coverage",
    ".turbo",
    ".cache",
];

const IGNORED_LOCKFILES: &[&str] = &[
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "cargo.lock",
    "poetry.lock",
    "pipfile.lock",
    "composer.lock",
    "gemfile.lock",
    "go.sum",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqcFormat {
    Terminal,
    Json,
    Cbom,
    Html,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PqcSurface {
    Tls,
    Ssh,
    JwtAuth,
    SigningKeys,
    RepoCrypto,
    Mcp,
}

impl PqcSurface {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tls => "TLS & Transport KEX",
            Self::Ssh => "SSH Transport & Host Keys",
            Self::JwtAuth => "JWT / OAuth & API Auth",
            Self::SigningKeys => "Signing, Certs & Wallet Keys",
            Self::RepoCrypto => "Repo Crypto Libs & Configs",
            Self::Mcp => "MCP Servers & Endpoints",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Ssh => "ssh",
            Self::JwtAuth => "jwt_auth",
            Self::SigningKeys => "signing_keys",
            Self::RepoCrypto => "repo_crypto",
            Self::Mcp => "mcp",
        }
    }

    pub const ALL: [PqcSurface; 6] = [
        PqcSurface::Tls,
        PqcSurface::Ssh,
        PqcSurface::JwtAuth,
        PqcSurface::SigningKeys,
        PqcSurface::RepoCrypto,
        PqcSurface::Mcp,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    VulnerableHndl,
    VulnerableAuth,
    Inventory,
    PqHybrid,
    PqNative,
}

impl FindingStatus {
    pub fn badge(self) -> &'static str {
        match self {
            Self::VulnerableHndl => "HNDL RISK",
            Self::VulnerableAuth => "QUANTUM-VULN",
            Self::Inventory => "INVENTORY",
            Self::PqHybrid => "PQ HYBRID",
            Self::PqNative => "PQ NATIVE",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct PqcFinding {
    pub id: String,
    pub rule_id: String,
    pub surface: PqcSurface,
    pub status: FindingStatus,
    pub algorithm: String,
    pub primitive: String,
    pub classical_security_level: Option<u32>,
    pub nist_quantum_security_level: u32,
    pub oid: Option<String>,
    pub crypto_functions: Vec<String>,
    pub location: String,
    pub line: Option<u32>,
    pub occurrences: usize,
    pub title: String,
    pub detail: String,
    pub recommendation: String,
    pub migration_priority: u8,
}

#[derive(Clone, Debug, Serialize)]
pub struct TlsProbeResult {
    pub target: String,
    pub host: String,
    pub port: u16,
    pub reachable: bool,
    pub tls_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub kex_group: Option<String>,
    pub pq_hybrid_kex: bool,
    pub cert_key_type: Option<String>,
    pub cert_key_bits: Option<u32>,
    pub cert_sig_algorithm: Option<String>,
    pub cert_subject: Option<String>,
    pub cert_issuer: Option<String>,
    pub cert_not_after: Option<String>,
    pub cdn_provider: Option<String>,
    pub cdn_note: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SshProbeResult {
    pub target: String,
    pub host: String,
    pub port: u16,
    pub reachable: bool,
    pub server_banner: Option<String>,
    pub kex_algorithms: Vec<String>,
    pub pq_kex_algorithms: Vec<String>,
    pub host_key_algorithms: Vec<String>,
    pub pq_hybrid_kex: bool,
    pub legacy_algorithms: Vec<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct McpProbeResult {
    pub url: String,
    pub reachable: bool,
    pub tls: Option<TlsProbeResult>,
    pub oauth_protected_resource_url: Option<String>,
    pub oauth_metadata_url: Option<String>,
    pub jwks_uri: Option<String>,
    pub discovered_signing_algs: Vec<String>,
    pub pq_signing_algs: Vec<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SurfaceSummary {
    pub surface: PqcSurface,
    pub label: String,
    pub status: String,
    pub hndl_count: usize,
    pub auth_signing_count: usize,
    pub inventory_count: usize,
    pub pq_adopted_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct PqcSummary {
    pub score: u8,
    pub grade: String,
    pub grade_label: String,
    pub total_findings: usize,
    pub hndl_count: usize,
    pub auth_signing_count: usize,
    pub inventory_count: usize,
    pub pq_adopted_count: usize,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub truncated: bool,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MigrationStep {
    pub priority: u8,
    pub standard: String,
    pub window: String,
    pub surface: String,
    pub action: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct PqcReport {
    pub schema_version: String,
    pub scanned_at: String,
    pub scanner_version: String,
    pub advisory_reference: String,
    pub repo_path: Option<String>,
    pub summary: PqcSummary,
    pub surfaces: Vec<SurfaceSummary>,
    pub findings: Vec<PqcFinding>,
    pub tls_probes: Vec<TlsProbeResult>,
    pub ssh_probes: Vec<SshProbeResult>,
    pub mcp_probes: Vec<McpProbeResult>,
    pub discovered_mcp_urls: Vec<String>,
    pub migration_priorities: Vec<MigrationStep>,
    pub guidance: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct PqcScanOptions {
    pub repo_path: Option<PathBuf>,
    pub tls_targets: Vec<String>,
    pub ssh_targets: Vec<String>,
    pub mcp_targets: Vec<String>,
    pub timeout_secs: u64,
    pub max_files: usize,
}

impl Default for PqcScanOptions {
    fn default() -> Self {
        Self {
            repo_path: None,
            tls_targets: Vec::new(),
            ssh_targets: Vec::new(),
            mcp_targets: Vec::new(),
            timeout_secs: 8,
            max_files: DEFAULT_MAX_SCAN_FILES,
        }
    }
}

pub struct RepoScanOutcome {
    pub findings: Vec<PqcFinding>,
    pub discovered_mcp_urls: Vec<String>,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub truncated: bool,
}

fn finding_fingerprint(rule_id: &str, location: &str, algorithm: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(location.as_bytes());
    hasher.update(b"|");
    hasher.update(algorithm.as_bytes());
    hex::encode(hasher.finalize())[..16].to_string()
}

fn should_skip_dir(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    IGNORED_DIRS.contains(&lower.as_str())
}

fn is_ignored_file(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    IGNORED_LOCKFILES.contains(&lower.as_str())
        || lower.ends_with(".min.js")
        || lower.ends_with(".min.mjs")
        || lower.ends_with(".bundle.js")
        || lower.ends_with(".map")
        || lower.ends_with(".wasm")
        || lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".gif")
        || lower.ends_with(".ico")
        || lower.ends_with(".pdf")
        || lower.ends_with(".zip")
        || lower.ends_with(".tar")
        || lower.ends_with(".gz")
        || lower.ends_with(".sqlite")
        || lower.ends_with(".db")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Source,
    Manifest,
    PemOrKey,
    InfraConfig,
    McpConfig,
}

fn classify_file(path: &Path) -> Option<FileKind> {
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if is_ignored_file(file_name) {
        return None;
    }
    let lower_name = file_name.to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if matches!(ext.as_str(), "pem" | "crt" | "cer" | "key" | "pub") {
        return Some(FileKind::PemOrKey);
    }

    if matches!(
        lower_name.as_str(),
        "mcp.json"
            | ".mcp.json"
            | "mcp-servers.json"
            | "claude_desktop_config.json"
    ) || (lower_name.ends_with(".json") && lower_name.contains("mcp"))
    {
        return Some(FileKind::McpConfig);
    }

    if matches!(
        lower_name.as_str(),
        "package.json"
            | "cargo.toml"
            | "requirements.txt"
            | "pyproject.toml"
            | "go.mod"
            | "pom.xml"
    ) {
        return Some(FileKind::Manifest);
    }

    if matches!(
        lower_name.as_str(),
        "nginx.conf" | "caddyfile" | "haproxy.cfg" | "sshd_config" | "ssh_config"
    ) || matches!(ext.as_str(), "tf" | "tfvars" | "yaml" | "yml" | "conf")
    {
        return Some(FileKind::InfraConfig);
    }

    if matches!(
        ext.as_str(),
        "js" | "jsx"
            | "mjs"
            | "cjs"
            | "ts"
            | "tsx"
            | "mts"
            | "cts"
            | "py"
            | "go"
            | "rs"
            | "java"
            | "kt"
            | "rb"
            | "php"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "cxx"
            | "hpp"
            | "hh"
            | "cs"
    ) {
        return Some(FileKind::Source);
    }

    None
}

fn collect_pqc_files(
    root: &Path,
    current: &Path,
    max_files: usize,
    acc: &mut Vec<(PathBuf, FileKind)>,
    skipped: &mut usize,
) -> Result<()> {
    let entries = match fs::read_dir(current) {
        Ok(iter) => iter,
        Err(_) => return Ok(()),
    };
    let mut sorted_paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|item| item.path()))
        .collect();
    sorted_paths.sort();

    for path in sorted_paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let dir_name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if !should_skip_dir(dir_name) && path.starts_with(root) {
                collect_pqc_files(root, &path, max_files, acc, skipped)?;
            }
        } else if meta.is_file() {
            let Some(kind) = classify_file(&path) else {
                continue;
            };
            let cap = if kind == FileKind::PemOrKey {
                MAX_PEM_INSPECT_BYTES as u64
            } else {
                MAX_SOURCE_BYTES
            };
            if meta.len() > cap && kind != FileKind::PemOrKey {
                *skipped += 1;
                continue;
            }
            if acc.len() >= max_files {
                *skipped += 1;
            } else {
                acc.push((path, kind));
            }
        }
    }
    Ok(())
}

struct FindingBuilder<'a> {
    map: &'a mut BTreeMap<(String, String), PqcFinding>,
}

impl<'a> FindingBuilder<'a> {
    fn push(&mut self, finding: PqcFinding) {
        let key = (finding.location.clone(), finding.rule_id.clone());
        if let Some(existing) = self.map.get_mut(&key) {
            existing.occurrences += 1;
        } else if self.map.len() < MAX_FINDINGS {
            self.map.insert(key, finding);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    rule_id: &str,
    surface: PqcSurface,
    status: FindingStatus,
    algorithm: &str,
    primitive: &str,
    classical_security_level: Option<u32>,
    nist_quantum_security_level: u32,
    oid: Option<&str>,
    crypto_functions: &[&str],
    location: &str,
    line: Option<u32>,
    title: String,
    detail: String,
    recommendation: &str,
    migration_priority: u8,
) -> PqcFinding {
    PqcFinding {
        id: finding_fingerprint(rule_id, location, algorithm),
        rule_id: rule_id.to_string(),
        surface,
        status,
        algorithm: algorithm.to_string(),
        primitive: primitive.to_string(),
        classical_security_level,
        nist_quantum_security_level,
        oid: oid.map(str::to_string),
        crypto_functions: crypto_functions.iter().map(|s| (*s).to_string()).collect(),
        location: location.to_string(),
        line,
        occurrences: 1,
        title,
        detail,
        recommendation: recommendation.to_string(),
        migration_priority,
    }
}

fn contains_token_ci(haystack: &str, token: &str) -> bool {
    let h = haystack.as_bytes();
    let t = token.as_bytes();
    if t.is_empty() || h.len() < t.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    for idx in 0..=(h.len() - t.len()) {
        if h[idx..idx + t.len()].eq_ignore_ascii_case(t) {
            let left_ok = idx == 0 || !is_word(h[idx - 1]);
            let right_ok = idx + t.len() == h.len() || !is_word(h[idx + t.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

fn contains_quoted_or_typed_alg(line: &str, alg: &str) -> bool {
    let quoted_double = format!("\"{alg}\"");
    let quoted_single = format!("'{alg}'");
    let backtick = format!("`{alg}`");
    let rust_enum = format!("::{alg}");
    let dot_enum = format!(".{alg}");
    let signing_method = format!("SigningMethod{alg}");
    let yaml_alg = format!("alg: {alg}");
    let yaml_algorithm = format!("algorithm: {alg}");
    line.contains(&quoted_double)
        || line.contains(&quoted_single)
        || line.contains(&backtick)
        || line.contains(&rust_enum)
        || line.contains(&dot_enum)
        || line.contains(&signing_method)
        || line.contains(&yaml_alg)
        || line.contains(&yaml_algorithm)
}

/// Strictly inspects PEM headers and OpenSSH `.pub` key type prefixes ONLY.
/// NEVER decrypts, parses private key ASN.1 scalars, or copies base64 key bodies.
fn scan_pem_headers_only(path: &Path, rel: &str, out: &mut FindingBuilder<'_>) {
    let Ok(file) = fs::File::open(path) else {
        return;
    };
    let mut reader = BufReader::new(file.take(MAX_PEM_INSPECT_BYTES as u64));
    let mut line_buf = String::new();
    let mut line_no: u32 = 0;

    loop {
        line_buf.clear();
        let Ok(n) = reader.read_line(&mut line_buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line_buf.trim();

        if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("-----") {
            let label = trimmed
                .trim_start_matches("-----BEGIN ")
                .trim_end_matches("-----")
                .trim();
            match label {
                "RSA PRIVATE KEY" => out.push(make_finding(
                    "pqc/pem-rsa-private-key",
                    PqcSurface::SigningKeys,
                    FindingStatus::VulnerableAuth,
                    "RSA",
                    "pke",
                    Some(112),
                    0,
                    Some("1.2.840.113549.1.1.1"),
                    &["sign", "decrypt"],
                    rel,
                    Some(line_no),
                    "PEM RSA private key header detected in repository".to_string(),
                    "Header-only detection (key material never read or printed). Classical RSA keys are Shor-vulnerable; also ensure private keys are stored in a secrets manager, not source control.".to_string(),
                    "Remove private keys from repo storage; inventory RSA key purpose and plan migration to FIPS 204 ML-DSA (signing) or FIPS 203 ML-KEM (key transport).",
                    2,
                )),
                "EC PRIVATE KEY" => out.push(make_finding(
                    "pqc/pem-ec-private-key",
                    PqcSurface::SigningKeys,
                    FindingStatus::VulnerableAuth,
                    "ECDSA",
                    "signature",
                    Some(128),
                    0,
                    Some("1.2.840.10045.2.1"),
                    &["sign", "keyderive"],
                    rel,
                    Some(line_no),
                    "PEM Elliptic Curve private key header detected".to_string(),
                    "Header-only detection (key material never read or printed). Classical EC private keys are Shor-vulnerable.".to_string(),
                    "Move private key material into KMS/secrets manager and plan crypto-agile migration to NIST FIPS 204 ML-DSA / FIPS 203 ML-KEM.",
                    2,
                )),
                "DSA PRIVATE KEY" => out.push(make_finding(
                    "pqc/pem-dsa-private-key",
                    PqcSurface::SigningKeys,
                    FindingStatus::VulnerableAuth,
                    "DSA",
                    "signature",
                    Some(80),
                    0,
                    Some("1.2.840.10040.4.1"),
                    &["sign"],
                    rel,
                    Some(line_no),
                    "Legacy PEM DSA private key header detected".to_string(),
                    "Header-only detection (key material never read or printed). DSA is deprecated classically and broken by quantum computers.".to_string(),
                    "Retire DSA keys immediately; migrate to Ed25519/ECDSA with crypto-agility toward FIPS 204 ML-DSA.",
                    1,
                )),
                "PRIVATE KEY" | "ENCRYPTED PRIVATE KEY" | "OPENSSH PRIVATE KEY" => out.push(make_finding(
                    "pqc/pem-private-key",
                    PqcSurface::SigningKeys,
                    FindingStatus::Inventory,
                    "PKCS8-PrivateKey",
                    "other",
                    None,
                    0,
                    None,
                    &["sign", "decrypt"],
                    rel,
                    Some(line_no),
                    format!("PEM {label} header detected (key bytes not inspected)"),
                    "Header-only detection (private key material never decrypted or printed). Verify key algorithm in KMS/owner tooling and keep private keys out of git.".to_string(),
                    "Inventory key algorithm and rotation schedule; ensure key is managed outside source control and target FIPS 203/204 migration.",
                    2,
                )),
                "RSA PUBLIC KEY" => out.push(make_finding(
                    "pqc/pem-rsa-public-key",
                    PqcSurface::SigningKeys,
                    FindingStatus::VulnerableAuth,
                    "RSA",
                    "pke",
                    Some(112),
                    0,
                    Some("1.2.840.113549.1.1.1"),
                    &["verify", "encrypt"],
                    rel,
                    Some(line_no),
                    "PEM RSA public key header detected".to_string(),
                    "Classical RSA public key detected from PEM header.".to_string(),
                    "Track in CBOM; prioritize migration if used for encryption/key-wrapping (FIPS 203 ML-KEM) or long-lived roots (FIPS 204/205).",
                    2,
                )),
                "PUBLIC KEY" => out.push(make_finding(
                    "pqc/pem-public-key",
                    PqcSurface::SigningKeys,
                    FindingStatus::Inventory,
                    "SPKI-PublicKey",
                    "other",
                    None,
                    0,
                    None,
                    &["verify", "encrypt"],
                    rel,
                    Some(line_no),
                    "PEM SubjectPublicKeyInfo public key header detected".to_string(),
                    "Public key file inventoried from PEM header.".to_string(),
                    "Record algorithm/key-lifetime in CBOM and plan crypto-agile rotation to FIPS 203/204.",
                    3,
                )),
                "CERTIFICATE" => out.push(make_finding(
                    "pqc/pem-certificate",
                    PqcSurface::SigningKeys,
                    FindingStatus::Inventory,
                    "X.509-Certificate",
                    "signature",
                    Some(112),
                    0,
                    None,
                    &["verify"],
                    rel,
                    Some(line_no),
                    "PEM X.509 certificate header detected".to_string(),
                    "X.509 certificate inventoried from PEM header. Classical RSA/ECDSA certificate chains require CA/PKI migration planning.".to_string(),
                    "Inventory certificate lifetime and issuing CA; prioritize long-lived roots/mTLS CAs for FIPS 204 ML-DSA / FIPS 205 SLH-DSA.",
                    3,
                )),
                _ => {}
            }
            continue;
        }

        // OpenSSH public key one-liner prefixes (public key type token only, never the key blob)
        if let Some((alg, rule, status, prio, bits)) = if trimmed.starts_with("ssh-rsa ") {
            Some(("SSH-RSA", "pqc/openssh-pub-rsa", FindingStatus::VulnerableAuth, 2, Some(112)))
        } else if trimmed.starts_with("ssh-dss ") {
            Some(("SSH-DSA", "pqc/openssh-pub-dsa", FindingStatus::VulnerableAuth, 1, Some(80)))
        } else if trimmed.starts_with("ecdsa-sha2-nistp256 ")
            || trimmed.starts_with("ecdsa-sha2-nistp384 ")
            || trimmed.starts_with("ecdsa-sha2-nistp521 ")
        {
            Some(("SSH-ECDSA", "pqc/openssh-pub-ecdsa", FindingStatus::VulnerableAuth, 2, Some(128)))
        } else if trimmed.starts_with("ssh-ed25519 ") || trimmed.starts_with("sk-ssh-ed25519") {
            Some(("SSH-Ed25519", "pqc/openssh-pub-ed25519", FindingStatus::VulnerableAuth, 3, Some(128)))
        } else {
            None
        } {
            out.push(make_finding(
                rule,
                PqcSurface::Ssh,
                status,
                alg,
                "signature",
                bits,
                0,
                None,
                &["verify"],
                rel,
                Some(line_no),
                format!("OpenSSH public key ({alg}) inventoried"),
                format!("Classical OpenSSH public key prefix `{alg}` detected (key blob omitted)."),
                "Prioritize SSH transport KEX upgrade first (OpenSSH 9.9+ mlkem768x25519-sha256); plan SSH user/host key rotation as FIPS 204 OpenSSH key types standardize.",
                prio,
            ));
        }
    }
}

fn scan_manifest(path: &Path, rel: &str, out: &mut FindingBuilder<'_>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let lower = content.to_ascii_lowercase();

    // PQC libraries first
    const PQ_LIBS: &[(&str, &str, &str, u32)] = &[
        ("@noble/post-quantum", "ML-KEM/ML-DSA", "kem", 3),
        ("rustls-post-quantum", "X25519MLKEM768", "kem", 3),
        ("liboqs", "ML-KEM/ML-DSA", "kem", 3),
        ("pqcrypto", "ML-KEM/ML-DSA", "kem", 3),
        ("ml-kem", "ML-KEM", "kem", 3),
        ("ml-dsa", "ML-DSA", "signature", 3),
        ("slh-dsa", "SLH-DSA", "signature", 3),
        ("fips203", "ML-KEM", "kem", 3),
        ("fips204", "ML-DSA", "signature", 3),
        ("fips205", "SLH-DSA", "signature", 3),
        ("cloudflare/circl", "X25519MLKEM768/CIRCL", "kem", 3),
        ("mlkem", "ML-KEM", "kem", 3),
    ];
    for (pkg, alg, prim, qlevel) in PQ_LIBS {
        if lower.contains(pkg) {
            let line = find_line_ci(&content, pkg);
            out.push(make_finding(
                &format!("pqc/lib-pq-{}", pkg.replace(['/', '@', '.'], "-")),
                PqcSurface::RepoCrypto,
                FindingStatus::PqNative,
                alg,
                prim,
                Some(128),
                *qlevel,
                None,
                &["encapsulate", "decapsulate", "sign", "verify"],
                rel,
                line,
                format!("Post-quantum crypto dependency detected: {pkg}"),
                format!("Manifest references PQC-capable library `{pkg}`."),
                "Keep PQC library updated to finalized NIST FIPS 203/204/205 parameter sets and verify hybrid deployment in production.",
                4,
            ));
        }
    }

    // Classical crypto & JWT libraries
    const CLASSICAL_LIBS: &[(&str, PqcSurface, &str, &str, &str)] = &[
        ("jsonwebtoken", PqcSurface::JwtAuth, "JWT-Asymmetric", "signature", "Verify JWT signing uses crypto-agile algorithm negotiation and rotate hardcoded RS256/ES256 when FIPS 204 JWS support lands."),
        ("pyjwt", PqcSurface::JwtAuth, "JWT-Asymmetric", "signature", "Inventory JWT signing algorithms (RS256/ES256/EdDSA); keep key rotation automated via JWKS."),
        ("golang-jwt", PqcSurface::JwtAuth, "JWT-Asymmetric", "signature", "Inventory JWT signing methods (RS256/ES256/EdDSA) and avoid pinning non-rotatable keys."),
        ("nimbus-jose-jwt", PqcSurface::JwtAuth, "JWT-Asymmetric", "signature", "Inventory JWS/JWE algorithms; prioritize JWE RSA-OAEP/ECDH key-wrapping migration to FIPS 203."),
        ("firebase/php-jwt", PqcSurface::JwtAuth, "JWT-Asymmetric", "signature", "Inventory RS256/ES256 JWT keys and enable JWKS-based key rotation."),
        ("node-rsa", PqcSurface::RepoCrypto, "RSA", "pke", "Replace legacy node-rsa encryption with WebCrypto/hybrid KEM (FIPS 203 ML-KEM) for HNDL protection."),
        ("secp256k1", PqcSurface::SigningKeys, "secp256k1", "signature", "secp256k1 signing/wallet keys are quantum-vulnerable; inventory public-key exposure and track ecosystem PQ migration."),
        ("elliptic", PqcSurface::RepoCrypto, "ECDSA/ECDH", "signature", "Legacy elliptic JS library; audit ECDH key exchange usage for HNDL exposure and migrate toward FIPS 203/204."),
        ("ed25519-dalek", PqcSurface::SigningKeys, "Ed25519", "signature", "Classical Ed25519 signing crate; plan crypto-agile envelope supporting FIPS 204 ML-DSA."),
        ("x25519-dalek", PqcSurface::RepoCrypto, "X25519", "key-agree", "Classical X25519 key agreement; pair with FIPS 203 ML-KEM-768 (X25519MLKEM768) for HNDL-sensitive data."),
        ("p256", PqcSurface::RepoCrypto, "ECDSA-P256", "signature", "NIST P-256 crate; review ECDH vs ECDSA usage and plan FIPS 203/204 transition."),
        ("k256", PqcSurface::SigningKeys, "secp256k1", "signature", "secp256k1 crate; inventory signing/wallet keys and avoid reusing long-lived exposed public keys."),
        ("pycryptodome", PqcSurface::RepoCrypto, "RSA/ECC", "pke", "Audit RSA/ECC usage in pycryptodome; prioritize HNDL key-transport migration to FIPS 203 ML-KEM."),
        ("cryptography", PqcSurface::RepoCrypto, "RSA/ECC/Ed25519", "other", "Python cryptography package; track OpenSSL 3.5+ ML-KEM/ML-DSA bindings for hybrid migration."),
        ("bouncycastle", PqcSurface::RepoCrypto, "RSA/ECC", "other", "Bouncy Castle supports FIPS 203/204/205 in newer releases; upgrade and enable ML-KEM/ML-DSA where applicable."),
    ];
    for (pkg, surface, alg, prim, rec) in CLASSICAL_LIBS {
        if contains_manifest_dep(&content, pkg) {
            let line = find_line_ci(&content, pkg);
            out.push(make_finding(
                &format!("pqc/dep-{}", pkg.replace(['/', '@', '.'], "-")),
                *surface,
                FindingStatus::Inventory,
                alg,
                prim,
                Some(128),
                0,
                None,
                &["sign", "verify"],
                rel,
                line,
                format!("Classical cryptography dependency in manifest: {pkg}"),
                format!("Manifest `{rel}` declares `{pkg}`."),
                rec,
                3,
            ));
        }
    }
}

fn contains_manifest_dep(content: &str, dep: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    let needle = dep.to_ascii_lowercase();
    for line in lower.lines() {
        let t = line.trim();
        if t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        if t.contains(&format!("\"{needle}\""))
            || t.starts_with(&format!("{needle} "))
            || t.starts_with(&format!("{needle}="))
            || t.starts_with(&format!("{needle}>"))
            || t.starts_with(&format!("{needle}<"))
            || t.starts_with(&format!("{needle}~"))
            || t.contains(&format!("/{needle}"))
            || t.contains(&format!(">{needle}<"))
            || t == needle
        {
            return true;
        }
    }
    false
}

fn find_line_ci(content: &str, needle: &str) -> Option<u32> {
    let lower_needle = needle.to_ascii_lowercase();
    content
        .lines()
        .enumerate()
        .find(|(_, line)| line.to_ascii_lowercase().contains(&lower_needle))
        .map(|(i, _)| (i + 1) as u32)
}

fn scan_mcp_config(
    path: &Path,
    rel: &str,
    out: &mut FindingBuilder<'_>,
    discovered_mcp_urls: &mut BTreeSet<String>,
) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };

    if let Ok(parsed) = serde_json::from_str::<Value>(&content) {
        let mut urls = Vec::new();
        collect_mcp_urls_from_json(&parsed, &mut urls);
        for url_str in urls {
            discovered_mcp_urls.insert(url_str.clone());
            let line = find_line_ci(&content, &url_str);
            if url_str.starts_with("http://") {
                out.push(make_finding(
                    "pqc/mcp-plaintext-endpoint",
                    PqcSurface::Mcp,
                    FindingStatus::VulnerableHndl,
                    "Plaintext-HTTP",
                    "other",
                    Some(0),
                    0,
                    None,
                    &["other"],
                    rel,
                    line,
                    format!("Unencrypted HTTP MCP server endpoint configured: {url_str}"),
                    "MCP SSE / Streamable HTTP transport uses plaintext HTTP with no TLS or PQ key exchange.".to_string(),
                    "Switch MCP transport to HTTPS with TLS 1.3 + X25519MLKEM768 hybrid key exchange, or restrict strictly to loopback stdio.",
                    1,
                ));
            } else {
                out.push(make_finding(
                    "pqc/mcp-remote-endpoint",
                    PqcSurface::Mcp,
                    FindingStatus::Inventory,
                    "TLS/OAuth-MCP",
                    "key-agree",
                    Some(128),
                    0,
                    None,
                    &["encapsulate", "verify"],
                    rel,
                    line,
                    format!("Remote MCP server endpoint configured: {url_str}"),
                    "Remote MCP endpoint discovered; probe live TLS hybrid KEX and OAuth/JWKS signing algorithms with `august pqc --mcp <url>`.".to_string(),
                    "Verify TLS 1.3 X25519MLKEM768 hybrid KEX on the MCP gateway and ensure OAuth/JWT signing keys support crypto-agile rotation.",
                    2,
                ));
            }
        }
    }

    // Also run source/JWT pattern checks on MCP config text (e.g. RS256/ES256 OAuth settings)
    scan_code_text(&content, rel, Some(PqcSurface::Mcp), out, discovered_mcp_urls);
}

fn collect_mcp_urls_from_json(value: &Value, urls: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "url" | "serverurl" | "server_url" | "endpoint" | "sseurl" | "sse_url" | "httpurl" | "http_url"
                ) && let Some(s) = v.as_str()
                    && (s.starts_with("https://") || s.starts_with("http://"))
                {
                    urls.push(s.to_string());
                } else {
                    collect_mcp_urls_from_json(v, urls);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_mcp_urls_from_json(item, urls);
            }
        }
        _ => {}
    }
}

fn scan_infra_config(
    path: &Path,
    rel: &str,
    out: &mut FindingBuilder<'_>,
    discovered_mcp_urls: &mut BTreeSet<String>,
) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };

    for (idx, line) in content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        // Hybrid PQ TLS / SSH already enabled in config
        if lower.contains("x25519mlkem768") || lower.contains("secp256r1mlkem768") {
            out.push(make_finding(
                "pqc/config-tls-pq-hybrid",
                PqcSurface::Tls,
                FindingStatus::PqHybrid,
                "X25519MLKEM768",
                "kem",
                Some(128),
                3,
                Some("2.16.840.1.101.3.4.4.2"),
                &["encapsulate", "decapsulate"],
                rel,
                Some(line_no),
                "Hybrid PQ TLS key exchange configured (X25519MLKEM768)".to_string(),
                format!("Config line enables NIST FIPS 203 hybrid TLS group in `{rel}`."),
                "Maintain TLS 1.3 hybrid KEX and verify live negotiation with `august pqc --target <host>`.",
                4,
            ));
            continue;
        }

        if lower.contains("mlkem768x25519") || lower.contains("sntrup761x25519") {
            let alg = if lower.contains("mlkem768x25519") {
                "mlkem768x25519-sha256"
            } else {
                "sntrup761x25519-sha512"
            };
            out.push(make_finding(
                "pqc/config-ssh-pq-hybrid",
                PqcSurface::Ssh,
                FindingStatus::PqHybrid,
                alg,
                "kem",
                Some(128),
                3,
                None,
                &["encapsulate", "decapsulate"],
                rel,
                Some(line_no),
                format!("Hybrid PQ SSH KEX configured ({alg})"),
                format!("SSH configuration explicitly enables `{alg}`."),
                "Prefer `mlkem768x25519-sha256` (OpenSSH 9.9+ / FIPS 203) first in KexAlgorithms.",
                4,
            ));
            continue;
        }

        // Nginx / Envoy classical ECDH curves without PQ hybrid
        if lower.contains("ssl_ecdh_curve") || lower.contains("ecdh_curves") {
            out.push(make_finding(
                "pqc/config-tls-classical-curves",
                PqcSurface::Tls,
                FindingStatus::VulnerableHndl,
                "ECDH-Classical",
                "key-agree",
                Some(128),
                0,
                Some("1.3.101.110"),
                &["keyderive"],
                rel,
                Some(line_no),
                "TLS proxy restricts ECDH curves to classical-only groups".to_string(),
                format!("`{rel}:{line_no}` sets classical ECDH curves without X25519MLKEM768."),
                "Enable OpenSSL 3.5+/BoringSSL hybrid group `X25519MLKEM768` ahead of `X25519:prime256v1` in TLS 1.3 config.",
                1,
            ));
        }

        // Nginx / Envoy TLS 1.2 without TLS 1.3
        if lower.starts_with("ssl_protocols") && !lower.contains("tlsv1.3") {
            out.push(make_finding(
                "pqc/config-tls-no-1-3",
                PqcSurface::Tls,
                FindingStatus::VulnerableHndl,
                "TLS-1.2-Classical",
                "key-agree",
                Some(112),
                0,
                None,
                &["keyderive"],
                rel,
                Some(line_no),
                "TLS config omits TLSv1.3 (required for hybrid PQ key exchange)".to_string(),
                format!("`{rel}:{line_no}` does not include `TLSv1.3`."),
                "Enable TLSv1.3 alongside X25519MLKEM768 hybrid key exchange (NIST FIPS 203).",
                1,
            ));
        }

        // sshd_config classical-only KexAlgorithms
        if lower.starts_with("kexalgorithms") {
            out.push(make_finding(
                "pqc/config-ssh-classical-kex",
                PqcSurface::Ssh,
                FindingStatus::VulnerableHndl,
                "SSH-Classical-KEX",
                "key-agree",
                Some(128),
                0,
                None,
                &["keyderive"],
                rel,
                Some(line_no),
                "SSH KexAlgorithms configured without PQ hybrid KEX".to_string(),
                format!("`{rel}:{line_no}` pins classical SSH KEX algorithms without `mlkem768x25519-sha256` or `sntrup761x25519-sha512`."),
                "Upgrade OpenSSH to 9.9+ and prepend `mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com` to KexAlgorithms.",
                1,
            ));
        }

        // Terraform KMS / TLS resources
        if lower.contains("rsa_2048")
            || lower.contains("rsa_3072")
            || lower.contains("rsa_4096")
            || lower.contains("rsa_sign_")
            || lower.contains("rsa_decrypt_")
        {
            let is_decrypt = lower.contains("decrypt") || lower.contains("oaep");
            out.push(make_finding(
                "pqc/iac-kms-rsa",
                PqcSurface::SigningKeys,
                if is_decrypt {
                    FindingStatus::VulnerableHndl
                } else {
                    FindingStatus::VulnerableAuth
                },
                "RSA-KMS",
                "pke",
                Some(112),
                0,
                Some("1.2.840.113549.1.1.1"),
                if is_decrypt {
                    &["decrypt", "encrypt"]
                } else {
                    &["sign", "verify"]
                },
                rel,
                Some(line_no),
                "Infrastructure-as-Code provisions classical RSA KMS/TLS key".to_string(),
                format!("IaC spec at `{rel}:{line_no}` uses classical RSA asymmetric key spec."),
                if is_decrypt {
                    "Prioritize migrating RSA decryption/key-wrapping keys to envelope encryption + FIPS 203 ML-KEM."
                } else {
                    "Track KMS signing key in CBOM; prepare crypto-agile migration to FIPS 204 ML-DSA as cloud KMS adds support."
                },
                if is_decrypt { 1 } else { 2 },
            ));
        }

        if lower.contains("ecc_nist_p256")
            || lower.contains("ecc_nist_p384")
            || lower.contains("ecc_secg_p256k1")
            || lower.contains("ec_sign_")
        {
            let alg = if lower.contains("p256k1") {
                "secp256k1-KMS"
            } else {
                "ECDSA-KMS"
            };
            out.push(make_finding(
                "pqc/iac-kms-ecc",
                PqcSurface::SigningKeys,
                FindingStatus::VulnerableAuth,
                alg,
                "signature",
                Some(128),
                0,
                Some("1.2.840.10045.3.1.7"),
                &["sign", "verify"],
                rel,
                Some(line_no),
                format!("Infrastructure-as-Code provisions classical {alg} key"),
                format!("IaC spec at `{rel}:{line_no}` uses quantum-vulnerable elliptic-curve KMS key."),
                "Inventory KMS signing key usage and prepare crypto-agile rotation to FIPS 204 ML-DSA.",
                2,
            ));
        }

        if (lower.contains("tls_private_key") || lower.contains("algorithm:"))
            && (lower.contains("\"rsa\"")
                || lower.contains("\"ecdsa\"")
                || lower.contains("\"ed25519\"")
                || lower.contains("algorithm: rsa")
                || lower.contains("algorithm: ecdsa")
                || lower.contains("algorithm: ed25519"))
        {
            let alg = if lower.contains("rsa") {
                "RSA"
            } else if lower.contains("ecdsa") {
                "ECDSA"
            } else {
                "Ed25519"
            };
            out.push(make_finding(
                &format!("pqc/iac-cert-{}", alg.to_ascii_lowercase()),
                PqcSurface::SigningKeys,
                FindingStatus::VulnerableAuth,
                alg,
                "signature",
                Some(128),
                0,
                None,
                &["keygen", "sign"],
                rel,
                Some(line_no),
                format!("IaC/K8s certificate or key resource specifies classical {alg}"),
                format!("`{rel}:{line_no}` provisions a classical `{alg}` key/certificate."),
                "Automate short-lived cert rotation (ACME/cert-manager) and plan PKI transition to FIPS 204 ML-DSA.",
                3,
            ));
        }
    }

    // Also inspect generic code/JWT/MCP patterns inside YAML/TF configs, skipping hybrid KEX lines already handled above
    let remaining_lines: String = content
        .lines()
        .map(|l| {
            let ll = l.to_ascii_lowercase();
            if ll.contains("x25519mlkem768")
                || ll.contains("secp256r1mlkem768")
                || ll.contains("mlkem768x25519")
                || ll.contains("sntrup761x25519")
            {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    scan_code_text(&remaining_lines, rel, None, out, discovered_mcp_urls);
}

fn scan_source_file(
    path: &Path,
    rel: &str,
    out: &mut FindingBuilder<'_>,
    discovered_mcp_urls: &mut BTreeSet<String>,
) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    scan_code_text(&content, rel, None, out, discovered_mcp_urls);
}

fn scan_code_text(
    content: &str,
    rel: &str,
    surface_override: Option<PqcSurface>,
    out: &mut FindingBuilder<'_>,
    discovered_mcp_urls: &mut BTreeSet<String>,
) {
    for (idx, line) in content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        // 1. Adopted PQC & Hybrid algorithms FIRST (prevents false classical hits on hybrid names!)
        let mut line_has_pq_hybrid = false;
        if lower.contains("x25519mlkem768")
            || lower.contains("secp256r1mlkem768")
            || lower.contains("mlkem768x25519")
            || lower.contains("sntrup761x25519")
            || lower.contains("sntrup761")
        {
            line_has_pq_hybrid = true;
            let (alg, surf) = if lower.contains("x25519mlkem768") {
                ("X25519MLKEM768", PqcSurface::Tls)
            } else if lower.contains("secp256r1mlkem768") {
                ("SecP256r1MLKEM768", PqcSurface::Tls)
            } else if lower.contains("mlkem768x25519") {
                ("mlkem768x25519-sha256", PqcSurface::Ssh)
            } else {
                ("sntrup761x25519-sha512", PqcSurface::Ssh)
            };
            out.push(make_finding(
                &format!("pqc/adopted-hybrid-{}", alg.to_ascii_lowercase()),
                surface_override.unwrap_or(surf),
                FindingStatus::PqHybrid,
                alg,
                "kem",
                Some(128),
                3,
                Some("2.16.840.1.101.3.4.4.2"),
                &["encapsulate", "decapsulate"],
                rel,
                Some(line_no),
                format!("Hybrid PQ key exchange referenced: {alg}"),
                format!("Adopted hybrid PQ/classical algorithm `{alg}` detected at `{rel}:{line_no}`."),
                "Keep hybrid PQ KEX enabled and verify negotiation in staging/production.",
                4,
            ));
        }

        if !line_has_pq_hybrid
            && (contains_token_ci(trimmed, "ML-KEM")
                || lower.contains("ml_kem")
                || lower.contains("mlkem768")
                || lower.contains("mlkem1024")
                || lower.contains("mlkem512")
                || lower.contains("fips 203")
                || lower.contains("fips203"))
        {
            let qlevel = if lower.contains("1024") {
                5
            } else if lower.contains("512") {
                1
            } else {
                3
            };
            out.push(make_finding(
                "pqc/adopted-ml-kem",
                surface_override.unwrap_or(PqcSurface::RepoCrypto),
                FindingStatus::PqNative,
                "ML-KEM",
                "kem",
                Some(128),
                qlevel,
                Some("2.16.840.1.101.3.4.4.2"),
                &["keygen", "encapsulate", "decapsulate"],
                rel,
                Some(line_no),
                "NIST FIPS 203 ML-KEM adoption detected".to_string(),
                format!("Reference to NIST FIPS 203 ML-KEM found at `{rel}:{line_no}`."),
                "Verify finalized FIPS 203 parameter sets (ML-KEM-768/1024) are used in production.",
                4,
            ));
        }

        if contains_token_ci(trimmed, "ML-DSA")
            || lower.contains("ml_dsa")
            || lower.contains("mldsa44")
            || lower.contains("mldsa65")
            || lower.contains("mldsa87")
            || lower.contains("fips 204")
            || lower.contains("fips204")
        {
            let qlevel = if lower.contains("87") {
                5
            } else if lower.contains("44") {
                1
            } else {
                3
            };
            out.push(make_finding(
                "pqc/adopted-ml-dsa",
                surface_override.unwrap_or(PqcSurface::SigningKeys),
                FindingStatus::PqNative,
                "ML-DSA",
                "signature",
                Some(128),
                qlevel,
                Some("2.16.840.1.101.3.4.3.18"),
                &["keygen", "sign", "verify"],
                rel,
                Some(line_no),
                "NIST FIPS 204 ML-DSA adoption detected".to_string(),
                format!("Reference to NIST FIPS 204 ML-DSA found at `{rel}:{line_no}`."),
                "Verify finalized FIPS 204 parameter sets (ML-DSA-65/87) and test signature size budgets in headers/tokens.",
                4,
            ));
        }

        if contains_token_ci(trimmed, "SLH-DSA")
            || lower.contains("slh_dsa")
            || lower.contains("slhdsa")
            || lower.contains("fips 205")
            || lower.contains("fips205")
        {
            out.push(make_finding(
                "pqc/adopted-slh-dsa",
                surface_override.unwrap_or(PqcSurface::SigningKeys),
                FindingStatus::PqNative,
                "SLH-DSA",
                "signature",
                Some(128),
                3,
                Some("2.16.840.1.101.3.4.3.20"),
                &["keygen", "sign", "verify"],
                rel,
                Some(line_no),
                "NIST FIPS 205 SLH-DSA adoption detected".to_string(),
                format!("Reference to NIST FIPS 205 stateless hash-based signatures found at `{rel}:{line_no}`."),
                "Ideal for long-lived root certificates, firmware, and software artifact signing.",
                4,
            ));
        }

        // 2. JWT / API Login Signing Algorithms
        for (alg, rule, family, oid) in [
            ("RS256", "pqc/jwt-rs256", "RSA", Some("1.2.840.113549.1.1.11")),
            ("RS384", "pqc/jwt-rs384", "RSA", Some("1.2.840.113549.1.1.12")),
            ("RS512", "pqc/jwt-rs512", "RSA", Some("1.2.840.113549.1.1.13")),
            ("PS256", "pqc/jwt-ps256", "RSA-PSS", Some("1.2.840.113549.1.1.10")),
            ("PS384", "pqc/jwt-ps384", "RSA-PSS", Some("1.2.840.113549.1.1.10")),
            ("PS512", "pqc/jwt-ps512", "RSA-PSS", Some("1.2.840.113549.1.1.10")),
            ("ES256", "pqc/jwt-es256", "ECDSA-P256", Some("1.2.840.10045.4.3.2")),
            ("ES384", "pqc/jwt-es384", "ECDSA-P384", Some("1.2.840.10045.4.3.3")),
            ("ES512", "pqc/jwt-es512", "ECDSA-P521", Some("1.2.840.10045.4.3.4")),
            ("ES256K", "pqc/jwt-es256k", "ECDSA-secp256k1", Some("1.3.132.0.10")),
            ("EdDSA", "pqc/jwt-eddsa", "Ed25519/Ed448", Some("1.3.101.112")),
        ] {
            if contains_quoted_or_typed_alg(trimmed, alg) {
                out.push(make_finding(
                    rule,
                    surface_override.unwrap_or(PqcSurface::JwtAuth),
                    FindingStatus::VulnerableAuth,
                    alg,
                    "signature",
                    Some(if alg.contains("384") { 192 } else if alg.contains("512") { 256 } else { 128 }),
                    0,
                    oid,
                    &["sign", "verify"],
                    rel,
                    Some(line_no),
                    format!("JWT/JWS asymmetric signing algorithm {alg} ({family})"),
                    format!("Auth/JWT code at `{rel}:{line_no}` uses quantum-vulnerable `{alg}` signatures. Short-lived tokens are not HNDL-vulnerable today, but hardcoded signing algorithms slow future migration."),
                    "Ensure JWKS rotation + algorithm agility (do not hardcode single alg without versioned key IDs); plan migration to FIPS 204 ML-DSA JWS profiles.",
                    3,
                ));
            }
        }

        // 3. RSA Encryption / OAEP / PKCS1 (HNDL risk) & RSA Keygen/Signing
        if contains_token_ci(trimmed, "RSA-OAEP")
            || lower.contains("rsa_oaep")
            || lower.contains("rsaes-oaep")
            || lower.contains("pkcs1v15")
            || lower.contains("pkcs1_oaep")
            || lower.contains("rsa_pkcs1_oaep_padding")
            || lower.contains("rsa_pkcs1_padding")
        {
            out.push(make_finding(
                "pqc/rsa-encryption",
                surface_override.unwrap_or(PqcSurface::RepoCrypto),
                FindingStatus::VulnerableHndl,
                "RSA-OAEP",
                "pke",
                Some(112),
                0,
                Some("1.2.840.113549.1.1.7"),
                &["encrypt", "decrypt"],
                rel,
                Some(line_no),
                "RSA asymmetric encryption / key wrapping detected (HNDL risk)".to_string(),
                format!("RSA encryption/padding usage at `{rel}:{line_no}` is vulnerable to Harvest-Now-Decrypt-Later if protecting long-lived secrets or wire payloads."),
                "Migrate key wrapping / asymmetric encryption to hybrid X25519+ML-KEM-768 (NIST FIPS 203) + AES-256-GCM.",
                1,
            ));
        }

        if lower.contains("rsa.generate_private_key")
            || lower.contains("rsa.generatekey")
            || lower.contains("generatekeypair('rsa'")
            || lower.contains("generatekeypair(\"rsa\"")
            || lower.contains("generatekeypairsync('rsa'")
            || lower.contains("generatekeypairsync(\"rsa\"")
            || lower.contains("keypairgenerator.getinstance(\"rsa\"")
            || lower.contains("rsaprivatekey::new")
            || lower.contains("rsa_generate_key")
            || lower.contains("evp_pkey_rsa")
            || lower.contains("rsacryptoserviceprovider")
            || lower.contains("rsa.create(")
            || lower.contains("openssl::pkey::rsa")
            || contains_token_ci(trimmed, "RSASSA-PKCS1-v1_5")
            || contains_token_ci(trimmed, "RSA-PSS")
        {
            out.push(make_finding(
                "pqc/rsa-keygen-or-sign",
                surface_override.unwrap_or(PqcSurface::SigningKeys),
                FindingStatus::VulnerableAuth,
                "RSA",
                "pke",
                Some(112),
                0,
                Some("1.2.840.113549.1.1.1"),
                &["keygen", "sign", "verify"],
                rel,
                Some(line_no),
                "Classical RSA key generation or signing detected".to_string(),
                format!("RSA primitive detected at `{rel}:{line_no}`."),
                "Separate encryption vs signing use cases: move key transport to FIPS 203 ML-KEM first, and build crypto-agility toward FIPS 204 ML-DSA for signatures.",
                2,
            ));
        }

        // 4. secp256k1 (Wallet / Blockchain / Signing Keys)
        if contains_token_ci(trimmed, "secp256k1") || lower.contains("k256::") {
            out.push(make_finding(
                "pqc/ecdsa-secp256k1",
                surface_override.unwrap_or(PqcSurface::SigningKeys),
                FindingStatus::VulnerableAuth,
                "secp256k1",
                "signature",
                Some(128),
                0,
                Some("1.3.132.0.10"),
                &["keygen", "sign", "verify"],
                rel,
                Some(line_no),
                "secp256k1 elliptic-curve key/signing detected".to_string(),
                format!("`secp256k1` curve referenced at `{rel}:{line_no}`. Long-lived signing or wallet keys with exposed public keys are high-value post-quantum migration targets."),
                "Inventory all secp256k1 key lifetimes, avoid public-key reuse where possible, and plan migration to FIPS 204 ML-DSA / ecosystem PQ account-abstraction standards.",
                2,
            ));
        }

        // 5. ECDH (Key Agreement -> HNDL) vs ECDSA / NIST curves (Signing)
        if !line_has_pq_hybrid
            && (contains_token_ci(trimmed, "ECDH")
                || lower.contains("createecdh(")
                || lower.contains("ecdh.p256")
                || lower.contains("ecdh.p384")
                || lower.contains("ecdh.x25519")
                || lower.contains("keyagreement.getinstance(\"ecdh\""))
        {
            out.push(make_finding(
                "pqc/ecdh-key-agreement",
                surface_override.unwrap_or(PqcSurface::RepoCrypto),
                FindingStatus::VulnerableHndl,
                "ECDH",
                "key-agree",
                Some(128),
                0,
                Some("1.2.840.10045.2.1"),
                &["keyderive"],
                rel,
                Some(line_no),
                "Classical ECDH key agreement detected (HNDL risk)".to_string(),
                format!("Classical ECDH key exchange at `{rel}:{line_no}` is vulnerable to Harvest-Now-Decrypt-Later."),
                "Wrap or replace classical ECDH with hybrid X25519+ML-KEM-768 / SecP256r1MLKEM768 (NIST FIPS 203).",
                1,
            ));
        }

        if contains_token_ci(trimmed, "ECDSA")
            || lower.contains("ecdsa.generatekey")
            || lower.contains("ec.generate_private_key")
            || lower.contains("elliptic.p256")
            || lower.contains("elliptic.p384")
            || lower.contains("p256::ecdsa")
            || lower.contains("prime256v1")
            || lower.contains("secp256r1")
            || lower.contains("secp384r1")
            || lower.contains("generatekeypair('ec'")
            || lower.contains("generatekeypair(\"ec\"")
            || lower.contains("generatekeypairsync('ec'")
            || lower.contains("generatekeypairsync(\"ec\"")
            || lower.contains("keypairgenerator.getinstance(\"ec\"")
            || contains_quoted_or_typed_alg(trimmed, "P-256")
            || contains_quoted_or_typed_alg(trimmed, "P-384")
            || contains_quoted_or_typed_alg(trimmed, "P-521")
        {
            let curve = if lower.contains("384") {
                "ECDSA-P384"
            } else if lower.contains("521") {
                "ECDSA-P521"
            } else {
                "ECDSA-P256"
            };
            out.push(make_finding(
                "pqc/ecdsa-nist",
                surface_override.unwrap_or(PqcSurface::SigningKeys),
                FindingStatus::VulnerableAuth,
                curve,
                "signature",
                Some(if curve.contains("384") { 192 } else if curve.contains("521") { 256 } else { 128 }),
                0,
                Some("1.2.840.10045.3.1.7"),
                &["keygen", "sign", "verify"],
                rel,
                Some(line_no),
                format!("Classical NIST elliptic curve ({curve}) detected"),
                format!("Elliptic curve primitive `{curve}` referenced at `{rel}:{line_no}`."),
                "Ensure crypto-agile signature envelopes and plan migration to NIST FIPS 204 ML-DSA (or FIPS 203 ML-KEM if used for key exchange).",
                2,
            ));
        }

        // 6. X25519 / X448 (HNDL) and Ed25519 / Ed448 (Signing)
        if !line_has_pq_hybrid
            && (contains_token_ci(trimmed, "X25519")
                || contains_token_ci(trimmed, "X448")
                || lower.contains("x25519_dalek"))
        {
            let alg = if contains_token_ci(trimmed, "X448") {
                "X448"
            } else {
                "X25519"
            };
            out.push(make_finding(
                "pqc/x25519-kex",
                surface_override.unwrap_or(PqcSurface::RepoCrypto),
                FindingStatus::VulnerableHndl,
                alg,
                "key-agree",
                Some(128),
                0,
                Some("1.3.101.110"),
                &["keyderive"],
                rel,
                Some(line_no),
                format!("Classical {alg} key agreement detected (HNDL risk)"),
                format!("Standalone classical `{alg}` key exchange at `{rel}:{line_no}` is vulnerable to HNDL decryption."),
                "Upgrade to hybrid `X25519MLKEM768` (NIST FIPS 203 ML-KEM-768 + X25519) for confidentiality-sensitive traffic.",
                1,
            ));
        }

        if contains_token_ci(trimmed, "Ed25519")
            || contains_token_ci(trimmed, "Ed448")
            || lower.contains("ed25519_dalek")
            || lower.contains("ed25519.generatekey")
        {
            let alg = if contains_token_ci(trimmed, "Ed448") {
                "Ed448"
            } else {
                "Ed25519"
            };
            out.push(make_finding(
                "pqc/ed25519-sign",
                surface_override.unwrap_or(PqcSurface::SigningKeys),
                FindingStatus::VulnerableAuth,
                alg,
                "signature",
                Some(128),
                0,
                Some("1.3.101.112"),
                &["keygen", "sign", "verify"],
                rel,
                Some(line_no),
                format!("Classical {alg} digital signature detected"),
                format!("`{alg}` signing primitive referenced at `{rel}:{line_no}`."),
                "No HNDL risk today; maintain key-rotation agility and plan transition to NIST FIPS 204 ML-DSA.",
                3,
            ));
        }

        // 7. Classic Finite-Field DH & DSA
        if lower.contains("creatediffiehellman")
            || lower.contains("diffiehellman")
            || lower.contains("dh.generate_parameters")
            || lower.contains("dhe-rsa")
            || lower.contains("dhe_rsa")
            || contains_token_ci(trimmed, "FFDHE")
        {
            out.push(make_finding(
                "pqc/classic-dh",
                surface_override.unwrap_or(PqcSurface::RepoCrypto),
                FindingStatus::VulnerableHndl,
                "DH",
                "key-agree",
                Some(112),
                0,
                Some("1.2.840.113549.1.3.1"),
                &["keyderive"],
                rel,
                Some(line_no),
                "Classical finite-field Diffie-Hellman (DH) key exchange detected (HNDL risk)".to_string(),
                format!("Classical DH referenced at `{rel}:{line_no}`."),
                "Replace classic DH with hybrid X25519+ML-KEM-768 (NIST FIPS 203).",
                1,
            ));
        }

        if lower.contains("dsa.generate_private_key")
            || lower.contains("keypairgenerator.getinstance(\"dsa\"")
            || lower.contains("evp_pkey_dsa")
            || lower.contains("ssh-dss")
        {
            out.push(make_finding(
                "pqc/legacy-dsa",
                surface_override.unwrap_or(PqcSurface::SigningKeys),
                FindingStatus::VulnerableAuth,
                "DSA",
                "signature",
                Some(80),
                0,
                Some("1.2.840.10040.4.1"),
                &["keygen", "sign", "verify"],
                rel,
                Some(line_no),
                "Legacy DSA signature primitive detected".to_string(),
                format!("Deprecated classical DSA detected at `{rel}:{line_no}`."),
                "Remove DSA immediately; migrate to crypto-agile signing targeting NIST FIPS 204 ML-DSA.",
                1,
            ));
        }

        // 8. MCP SSE / Streamable HTTP URLs embedded in code (skip when already parsed by scan_mcp_config)
        if surface_override != Some(PqcSurface::Mcp)
            && (lower.contains("sseclienttransport")
                || lower.contains("streamablehttpclienttransport")
                || lower.contains("mcpserver")
                || lower.contains("/mcp"))
            && (lower.contains("https://") || lower.contains("http://"))
            && let Some(url_str) = extract_first_http_url(trimmed)
        {
            discovered_mcp_urls.insert(url_str.clone());
            out.push(make_finding(
                "pqc/mcp-code-endpoint",
                PqcSurface::Mcp,
                if url_str.starts_with("http://") {
                    FindingStatus::VulnerableHndl
                } else {
                    FindingStatus::Inventory
                },
                if url_str.starts_with("http://") {
                    "Plaintext-HTTP"
                } else {
                    "TLS/OAuth-MCP"
                },
                "key-agree",
                Some(if url_str.starts_with("http://") { 0 } else { 128 }),
                0,
                None,
                &["encapsulate"],
                rel,
                Some(line_no),
                format!("MCP HTTP/SSE endpoint referenced in code: {url_str}"),
                format!("MCP transport URL detected at `{rel}:{line_no}`."),
                "Probe endpoint with `august pqc --mcp <url>` to verify TLS 1.3 X25519MLKEM768 and OAuth/JWKS signing algorithms.",
                if url_str.starts_with("http://") { 1 } else { 2 },
            ));
        }
    }
}

fn extract_first_http_url(line: &str) -> Option<String> {
    let start = line.find("https://").or_else(|| line.find("http://"))?;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ')' | ']' | '}' | ',' | ';'))
        .unwrap_or(rest.len());
    let candidate = &rest[..end];
    if url::Url::parse(candidate).is_ok() {
        Some(candidate.to_string())
    } else {
        None
    }
}

pub fn scan_repository(root: &Path, max_files: usize) -> Result<RepoScanOutcome> {
    if !root.exists() {
        bail!("Repository path does not exist: {}", root.display());
    }
    let mut files = Vec::new();
    let mut skipped = 0usize;
    if root.is_file() {
        if let Some(kind) = classify_file(root) {
            files.push((root.to_path_buf(), kind));
        }
    } else {
        collect_pqc_files(root, root, max_files, &mut files, &mut skipped)?;
    }

    let mut finding_map: BTreeMap<(String, String), PqcFinding> = BTreeMap::new();
    let mut discovered_mcp_urls = BTreeSet::new();
    let mut builder = FindingBuilder {
        map: &mut finding_map,
    };

    for (path, kind) in &files {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let rel = if rel.is_empty() {
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string()
        } else {
            rel
        };
        match kind {
            FileKind::PemOrKey => scan_pem_headers_only(path, &rel, &mut builder),
            FileKind::Manifest => scan_manifest(path, &rel, &mut builder),
            FileKind::McpConfig => scan_mcp_config(path, &rel, &mut builder, &mut discovered_mcp_urls),
            FileKind::InfraConfig => scan_infra_config(path, &rel, &mut builder, &mut discovered_mcp_urls),
            FileKind::Source => scan_source_file(path, &rel, &mut builder, &mut discovered_mcp_urls),
        }
    }

    let truncated = skipped > 0 || finding_map.len() >= MAX_FINDINGS;
    let findings: Vec<PqcFinding> = finding_map.into_values().collect();
    Ok(RepoScanOutcome {
        findings,
        discovered_mcp_urls: discovered_mcp_urls.into_iter().collect(),
        files_scanned: files.len(),
        files_skipped: skipped,
        truncated,
    })
}

// ---------------------------------------------------------------------------
// Live Network Probes (Strictly Opt-In, Read-Only Handshakes, Strict Timeouts)
// ---------------------------------------------------------------------------

pub fn parse_host_port(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Target cannot be empty");
    }
    if trimmed.contains("://") {
        let parsed = url::Url::parse(trimmed)
            .with_context(|| format!("Invalid target URL '{trimmed}'"))?;
        let host = parsed
            .host_str()
            .with_context(|| format!("Target URL missing host: '{trimmed}'"))?
            .to_string();
        let port = parsed.port().unwrap_or(default_port);
        validate_hostname(&host)?;
        return Ok((host, port));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = if let Some(p) = tail.strip_prefix(':') {
                p.parse::<u16>()
                    .with_context(|| format!("Invalid port in '{trimmed}'"))?
            } else if tail.is_empty() {
                default_port
            } else {
                bail!("Invalid IPv6 host:port '{trimmed}'");
            };
            validate_hostname(host)?;
            return Ok((host.to_string(), port));
        }
        bail!("Unclosed IPv6 bracket in '{trimmed}'");
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        let port = port_str
            .parse::<u16>()
            .with_context(|| format!("Invalid port in '{trimmed}'"))?;
        validate_hostname(host)?;
        return Ok((host.to_string(), port));
    }
    validate_hostname(trimmed)?;
    Ok((trimmed.to_string(), default_port))
}

fn validate_hostname(host: &str) -> Result<()> {
    if host.is_empty() || host.len() > 253 {
        bail!("Invalid host length: '{host}'");
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
    {
        bail!("Host contains invalid characters: '{host}'");
    }
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedTlsDetails {
    pub tls_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub kex_group: Option<String>,
    pub pq_hybrid_kex: bool,
    pub cert_key_type: Option<String>,
    pub cert_key_bits: Option<u32>,
    pub cert_sig_algorithm: Option<String>,
    pub cert_subject: Option<String>,
    pub cert_issuer: Option<String>,
    pub cert_not_after: Option<String>,
}

pub fn is_pq_tls_group(group: &str) -> bool {
    let lower = group.to_ascii_lowercase();
    lower.contains("mlkem")
        || lower.contains("ml-kem")
        || lower.contains("kyber")
        || lower.contains("x25519mlkem768")
        || lower.contains("secp256r1mlkem768")
}

/// Parses output from `openssl s_client` (OpenSSL 3.x and LibreSSL) + optional `openssl x509 -text`.
pub fn parse_openssl_s_client_output(output: &str) -> ParsedTlsDetails {
    let mut details = ParsedTlsDetails::default();

    for line in output.lines() {
        let trimmed = line.trim();

        // Protocol / TLS version
        if let Some(val) = trimmed
            .strip_prefix("Protocol  :")
            .or_else(|| trimmed.strip_prefix("Protocol:"))
            .or_else(|| trimmed.strip_prefix("Protocol :"))
        {
            let v = val.trim();
            if !v.is_empty() && v != "NONE" {
                details.tls_version = Some(v.to_string());
            }
        } else if trimmed.starts_with("New, ") && trimmed.contains("Cipher is ") {
            // e.g. "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"
            let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
            if parts.len() >= 2 && details.tls_version.is_none() {
                details.tls_version = Some(parts[1].to_string());
            }
            if let Some(cipher) = trimmed.split("Cipher is ").nth(1) {
                let c = cipher.trim();
                if !c.is_empty() && c != "(NONE)" {
                    details.cipher_suite = Some(c.to_string());
                }
            }
        }

        // Cipher
        if let Some(val) = trimmed
            .strip_prefix("Cipher    :")
            .or_else(|| trimmed.strip_prefix("Cipher:"))
            .or_else(|| trimmed.strip_prefix("Cipher :"))
        {
            let v = val.trim();
            if !v.is_empty() && v != "0000" && v != "(NONE)" {
                details.cipher_suite = Some(v.to_string());
            }
        }

        // Key Exchange Group (OpenSSL 3.5+: "Negotiated TLS1.3 group: X25519MLKEM768", older: "Server Temp Key: X25519, 253 bits")
        if let Some(val) = trimmed.strip_prefix("Negotiated TLS1.3 group:") {
            let g = val.trim();
            if !g.is_empty() {
                details.kex_group = Some(g.to_string());
            }
        } else if let Some(val) = trimmed
            .strip_prefix("Server Temp Key:")
            .or_else(|| trimmed.strip_prefix("Peer Temp Key:"))
        {
            let g = val.split(',').next().unwrap_or(val).trim();
            if !g.is_empty() && details.kex_group.is_none() {
                details.kex_group = Some(g.to_string());
            }
        }

        // Certificate public key type / bits / signature algorithm
        if let Some(val) = trimmed.strip_prefix("Peer signature type:") {
            let v = val.trim();
            if !v.is_empty() && details.cert_key_type.is_none() {
                details.cert_key_type = Some(v.to_string());
            }
        }
        if let Some(rest) = trimmed.strip_prefix("Server public key is ")
            && let Some(bits_str) = rest.split_whitespace().next()
            && let Ok(bits) = bits_str.parse::<u32>()
        {
            details.cert_key_bits = Some(bits);
        }
        if let Some(val) = trimmed.strip_prefix("Public Key Algorithm:") {
            let v = val.trim();
            if !v.is_empty() {
                details.cert_key_type = Some(match v {
                    "rsaEncryption" => "RSA".to_string(),
                    "id-ecPublicKey" => "ECDSA".to_string(),
                    "ED25519" => "Ed25519".to_string(),
                    other => other.to_string(),
                });
            }
        }
        if let Some(val) = trimmed.strip_prefix("Signature Algorithm:") {
            let v = val.trim();
            if !v.is_empty() && details.cert_sig_algorithm.is_none() {
                details.cert_sig_algorithm = Some(v.to_string());
            }
        }
        if let Some(val) = trimmed.strip_prefix("subject=") {
            if details.cert_subject.is_none() {
                details.cert_subject = Some(val.trim().to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("Subject:")
            && details.cert_subject.is_none()
        {
            details.cert_subject = Some(val.trim().to_string());
        }
        if let Some(val) = trimmed.strip_prefix("issuer=") {
            if details.cert_issuer.is_none() {
                details.cert_issuer = Some(val.trim().to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("Issuer:")
            && details.cert_issuer.is_none()
        {
            details.cert_issuer = Some(val.trim().to_string());
        }
        if let Some(val) = trimmed.strip_prefix("Not After :") {
            details.cert_not_after = Some(val.trim().to_string());
        }
    }

    if let Some(group) = &details.kex_group {
        details.pq_hybrid_kex = is_pq_tls_group(group);
    }

    details
}

/// Detects front-door CDN / edge TLS termination from HTTP response headers.
pub fn detect_cdn_from_headers(headers: &[(String, String)]) -> Option<(&'static str, String)> {
    for (name, value) in headers {
        let k = name.to_ascii_lowercase();
        let v = value.to_ascii_lowercase();
        if k == "cf-ray" || (k == "server" && v.contains("cloudflare")) {
            return Some((
                "Cloudflare",
                "Front-door TLS is terminated at Cloudflare's edge. Edge PQ KEX (X25519MLKEM768) protects client->CDN traffic only — audit CDN->origin TLS, internal mTLS, SSH, and JWT/signing keys separately.".to_string(),
            ));
        }
        if k == "x-amz-cf-id" || (k == "via" && v.contains("cloudfront")) {
            return Some((
                "AWS CloudFront",
                "Front-door TLS is terminated by AWS CloudFront. Edge TLS readiness does not cover origin TLS, internal services, or JWT/application signing keys.".to_string(),
            ));
        }
        if k == "x-fastly-request-id" || (k == "x-served-by" && v.contains("cache-")) {
            return Some((
                "Fastly",
                "Front-door TLS is terminated by Fastly edge. Audit origin TLS, internal mTLS, SSH, and signing keys independently.".to_string(),
            ));
        }
        if k.starts_with("x-akamai-") || (k == "server" && v.contains("akamai")) {
            return Some((
                "Akamai",
                "Front-door TLS is terminated by Akamai edge. Verify origin TLS and application signing/auth surfaces separately.".to_string(),
            ));
        }
        if k == "x-vercel-id" || (k == "server" && v.contains("vercel")) {
            return Some((
                "Vercel Edge",
                "Front-door TLS is terminated by Vercel Edge. Audit backend API/DB connections, JWT signing keys, and third-party integrations separately.".to_string(),
            ));
        }
    }
    None
}

fn find_openssl_binary() -> PathBuf {
    for candidate in [
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
    ] {
        let p = Path::new(candidate);
        if p.is_file() {
            return p.to_path_buf();
        }
    }
    PathBuf::from("openssl")
}

fn run_command_with_timeout(
    bin: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Result<(bool, String)> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed spawning {}", bin.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        if let Some(bytes) = stdin_bytes {
            let _ = stdin.write_all(bytes);
        }
        drop(stdin);
    }

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let out = child.wait_with_output()?;
                let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
                combined.push('\n');
                combined.push_str(&String::from_utf8_lossy(&out.stderr));
                return Ok((out.status.success(), combined));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("Command timed out after {}s", timeout.as_secs());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => return Err(err.into()),
        }
    }
}

fn extract_leaf_pem_cert(s_client_output: &str) -> Option<String> {
    let start = s_client_output.find("-----BEGIN CERTIFICATE-----")?;
    let rest = &s_client_output[start..];
    let end_marker = "-----END CERTIFICATE-----";
    let end = rest.find(end_marker)?;
    Some(rest[..end + end_marker.len()].to_string())
}

pub fn probe_tls(raw_target: &str, timeout: Duration) -> TlsProbeResult {
    let (host, port) = match parse_host_port(raw_target, 443) {
        Ok(pair) => pair,
        Err(err) => {
            return TlsProbeResult {
                target: raw_target.to_string(),
                host: String::new(),
                port: 443,
                reachable: false,
                tls_version: None,
                cipher_suite: None,
                kex_group: None,
                pq_hybrid_kex: false,
                cert_key_type: None,
                cert_key_bits: None,
                cert_sig_algorithm: None,
                cert_subject: None,
                cert_issuer: None,
                cert_not_after: None,
                cdn_provider: None,
                cdn_note: None,
                error: Some(err.to_string()),
            };
        }
    };

    let connect_arg = format!("{host}:{port}");
    let openssl_bin = find_openssl_binary();

    // First try requesting PQ hybrid groups explicitly (OpenSSL 3.5+); fall back to default groups if older OpenSSL rejects group names.
    let attempt = run_command_with_timeout(
        &openssl_bin,
        &[
            "s_client",
            "-connect",
            &connect_arg,
            "-servername",
            &host,
            "-groups",
            "X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1:secp384r1",
        ],
        Some(b"Q\n"),
        timeout,
    );

    let output_text = match attempt {
        Ok((_, text))
            if !text.contains("Error setting groups")
                && !text.contains("unknown option -groups")
                && (text.contains("Cipher") || text.contains("Protocol") || text.contains("BEGIN CERTIFICATE")) =>
        {
            text
        }
        _ => match run_command_with_timeout(
            &openssl_bin,
            &["s_client", "-connect", &connect_arg, "-servername", &host],
            Some(b"Q\n"),
            timeout,
        ) {
            Ok((_, text)) => text,
            Err(err) => {
                return TlsProbeResult {
                    target: connect_arg,
                    host,
                    port,
                    reachable: false,
                    tls_version: None,
                    cipher_suite: None,
                    kex_group: None,
                    pq_hybrid_kex: false,
                    cert_key_type: None,
                    cert_key_bits: None,
                    cert_sig_algorithm: None,
                    cert_subject: None,
                    cert_issuer: None,
                    cert_not_after: None,
                    cdn_provider: None,
                    cdn_note: None,
                    error: Some(err.to_string()),
                };
            }
        },
    };

    let mut details = parse_openssl_s_client_output(&output_text);

    // Enrich certificate metadata (public key alg, signature alg, expiry) from leaf public certificate
    if let Some(pem_cert) = extract_leaf_pem_cert(&output_text)
        && let Ok((true, x509_text)) = run_command_with_timeout(
            &openssl_bin,
            &["x509", "-noout", "-text", "-dates"],
            Some(pem_cert.as_bytes()),
            Duration::from_secs(3),
        )
    {
        let cert_details = parse_openssl_s_client_output(&x509_text);
        if cert_details.cert_key_type.is_some() {
            details.cert_key_type = cert_details.cert_key_type;
        }
        if cert_details.cert_sig_algorithm.is_some() {
            details.cert_sig_algorithm = cert_details.cert_sig_algorithm;
        }
        if cert_details.cert_not_after.is_some() {
            details.cert_not_after = cert_details.cert_not_after;
        }
    }

    let reachable = details.tls_version.is_some() || details.cipher_suite.is_some();

    // Lightweight read-only HEAD request to detect CDN front-door TLS termination
    let (cdn_provider, cdn_note) = if reachable {
        detect_cdn_live(&host, port, timeout)
    } else {
        (None, None)
    };

    TlsProbeResult {
        target: connect_arg,
        host,
        port,
        reachable,
        tls_version: details.tls_version,
        cipher_suite: details.cipher_suite,
        kex_group: details.kex_group,
        pq_hybrid_kex: details.pq_hybrid_kex,
        cert_key_type: details.cert_key_type,
        cert_key_bits: details.cert_key_bits,
        cert_sig_algorithm: details.cert_sig_algorithm,
        cert_subject: details.cert_subject,
        cert_issuer: details.cert_issuer,
        cert_not_after: details.cert_not_after,
        cdn_provider,
        cdn_note,
        error: if reachable {
            None
        } else {
            Some("TLS handshake did not negotiate a protocol/cipher".to_string())
        },
    }
}

fn detect_cdn_live(host: &str, port: u16, timeout: Duration) -> (Option<String>, Option<String>) {
    let url = if port == 443 {
        format!("https://{host}/")
    } else {
        format!("https://{host}:{port}/")
    };
    let Ok(client) = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("August-PQC-Scanner/1.0")
        .build()
    else {
        return (None, None);
    };
    let Ok(resp) = client.head(&url).send() else {
        return (None, None);
    };
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
        .collect();
    match detect_cdn_from_headers(&headers) {
        Some((name, note)) => (Some(name.to_string()), Some(note)),
        None => (None, None),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSshKexInit {
    pub kex_algorithms: Vec<String>,
    pub server_host_key_algorithms: Vec<String>,
    pub encryption_c2s: Vec<String>,
}

/// Parses an RFC 4253 `SSH_MSG_KEXINIT` packet payload (starting at message byte 20).
pub fn parse_ssh_kexinit_payload(payload: &[u8]) -> Result<ParsedSshKexInit> {
    if payload.len() < 17 {
        bail!("SSH_MSG_KEXINIT payload too short ({} bytes)", payload.len());
    }
    if payload[0] != 20 {
        bail!("Expected SSH_MSG_KEXINIT (20), got message type {}", payload[0]);
    }
    let mut cursor = 17usize; // 1 byte msg type + 16 bytes random cookie
    let read_name_list = |buf: &[u8], pos: &mut usize| -> Result<Vec<String>> {
        if *pos + 4 > buf.len() {
            bail!("Truncated SSH name-list length");
        }
        let len = u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]) as usize;
        *pos += 4;
        if *pos + len > buf.len() {
            bail!("Truncated SSH name-list body");
        }
        let raw = std::str::from_utf8(&buf[*pos..*pos + len])
            .context("Non-UTF8 SSH algorithm name-list")?;
        *pos += len;
        Ok(raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect())
    };

    let kex_algorithms = read_name_list(payload, &mut cursor)?;
    let server_host_key_algorithms = read_name_list(payload, &mut cursor)?;
    let encryption_c2s = read_name_list(payload, &mut cursor)?;
    Ok(ParsedSshKexInit {
        kex_algorithms,
        server_host_key_algorithms,
        encryption_c2s,
    })
}

pub fn classify_ssh_kex_algorithms(
    kex_algs: &[String],
    host_key_algs: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut pq_kex = Vec::new();
    let mut legacy = Vec::new();

    for alg in kex_algs {
        let l = alg.to_ascii_lowercase();
        if l.starts_with("mlkem768x25519")
            || l.starts_with("mlkem1024")
            || l.starts_with("sntrup761x25519")
        {
            pq_kex.push(alg.clone());
        } else if l.contains("sha1") || l.contains("diffie-hellman-group1-") {
            legacy.push(alg.clone());
        }
    }
    for alg in host_key_algs {
        if alg == "ssh-dss" || alg == "ssh-rsa" {
            legacy.push(alg.clone());
        }
    }
    (pq_kex, legacy)
}

/// Strictly read-only SSH banner + `SSH_MSG_KEXINIT` handshake probe (no auth attempts).
pub fn probe_ssh(raw_target: &str, timeout: Duration) -> SshProbeResult {
    let (host, port) = match parse_host_port(raw_target, 22) {
        Ok(pair) => pair,
        Err(err) => {
            return SshProbeResult {
                target: raw_target.to_string(),
                host: String::new(),
                port: 22,
                reachable: false,
                server_banner: None,
                kex_algorithms: Vec::new(),
                pq_kex_algorithms: Vec::new(),
                host_key_algorithms: Vec::new(),
                pq_hybrid_kex: false,
                legacy_algorithms: Vec::new(),
                error: Some(err.to_string()),
            };
        }
    };

    let target = format!("{host}:{port}");
    let addr = match target.to_socket_addrs().and_then(|mut it| {
        it.next()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "No DNS records"))
    }) {
        Ok(a) => a,
        Err(err) => {
            return SshProbeResult {
                target,
                host,
                port,
                reachable: false,
                server_banner: None,
                kex_algorithms: Vec::new(),
                pq_kex_algorithms: Vec::new(),
                host_key_algorithms: Vec::new(),
                pq_hybrid_kex: false,
                legacy_algorithms: Vec::new(),
                error: Some(format!("DNS/address resolution failed: {err}")),
            };
        }
    };

    let stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(err) => {
            return SshProbeResult {
                target,
                host,
                port,
                reachable: false,
                server_banner: None,
                kex_algorithms: Vec::new(),
                pq_kex_algorithms: Vec::new(),
                host_key_algorithms: Vec::new(),
                pq_hybrid_kex: false,
                legacy_algorithms: Vec::new(),
                error: Some(format!("TCP connect failed: {err}")),
            };
        }
    };

    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut reader = BufReader::new(stream.try_clone().unwrap_or_else(|_| stream));
    // Read server SSH identification string (may be preceded by banner lines per RFC 4253 §4.2)
    let mut server_banner = None;
    for _ in 0..16 {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let t = line.trim();
                if t.starts_with("SSH-") {
                    server_banner = Some(t.to_string());
                    break;
                }
            }
            Err(err) => {
                return SshProbeResult {
                    target,
                    host,
                    port,
                    reachable: false,
                    server_banner: None,
                    kex_algorithms: Vec::new(),
                    pq_kex_algorithms: Vec::new(),
                    host_key_algorithms: Vec::new(),
                    pq_hybrid_kex: false,
                    legacy_algorithms: Vec::new(),
                    error: Some(format!("Failed reading SSH banner: {err}")),
                };
            }
        }
    }

    let Some(banner) = server_banner else {
        return SshProbeResult {
            target,
            host,
            port,
            reachable: false,
            server_banner: None,
            kex_algorithms: Vec::new(),
            pq_kex_algorithms: Vec::new(),
            host_key_algorithms: Vec::new(),
            pq_hybrid_kex: false,
            legacy_algorithms: Vec::new(),
            error: Some("Server did not send an SSH-2.0 banner".to_string()),
        };
    };

    // Send passive client identification so the server sends its SSH_MSG_KEXINIT
    if let Err(err) = reader.get_mut().write_all(b"SSH-2.0-AugustPQC_1.0\r\n") {
        return SshProbeResult {
            target,
            host,
            port,
            reachable: true,
            server_banner: Some(banner),
            kex_algorithms: Vec::new(),
            pq_kex_algorithms: Vec::new(),
            host_key_algorithms: Vec::new(),
            pq_hybrid_kex: false,
            legacy_algorithms: Vec::new(),
            error: Some(format!("Failed writing client SSH banner: {err}")),
        };
    }

    // Read binary SSH packet: uint32 packet_length | byte padding_length | payload | padding
    let mut len_buf = [0u8; 4];
    if let Err(err) = reader.read_exact(&mut len_buf) {
        return SshProbeResult {
            target,
            host,
            port,
            reachable: true,
            server_banner: Some(banner),
            kex_algorithms: Vec::new(),
            pq_kex_algorithms: Vec::new(),
            host_key_algorithms: Vec::new(),
            pq_hybrid_kex: false,
            legacy_algorithms: Vec::new(),
            error: Some(format!("Failed reading SSH_MSG_KEXINIT header: {err}")),
        };
    }
    let packet_len = u32::from_be_bytes(len_buf) as usize;
    if !(2..=65536).contains(&packet_len) {
        return SshProbeResult {
            target,
            host,
            port,
            reachable: true,
            server_banner: Some(banner),
            kex_algorithms: Vec::new(),
            pq_kex_algorithms: Vec::new(),
            host_key_algorithms: Vec::new(),
            pq_hybrid_kex: false,
            legacy_algorithms: Vec::new(),
            error: Some(format!("Unexpected SSH packet length: {packet_len}")),
        };
    }
    let mut packet = vec![0u8; packet_len];
    if let Err(err) = reader.read_exact(&mut packet) {
        return SshProbeResult {
            target,
            host,
            port,
            reachable: true,
            server_banner: Some(banner),
            kex_algorithms: Vec::new(),
            pq_kex_algorithms: Vec::new(),
            host_key_algorithms: Vec::new(),
            pq_hybrid_kex: false,
            legacy_algorithms: Vec::new(),
            error: Some(format!("Failed reading SSH_MSG_KEXINIT body: {err}")),
        };
    }
    let pad_len = packet[0] as usize;
    if 1 + pad_len > packet.len() {
        return SshProbeResult {
            target,
            host,
            port,
            reachable: true,
            server_banner: Some(banner),
            kex_algorithms: Vec::new(),
            pq_kex_algorithms: Vec::new(),
            host_key_algorithms: Vec::new(),
            pq_hybrid_kex: false,
            legacy_algorithms: Vec::new(),
            error: Some("Invalid SSH packet padding length".to_string()),
        };
    }
    let payload = &packet[1..packet.len() - pad_len];
    match parse_ssh_kexinit_payload(payload) {
        Ok(parsed) => {
            let (pq_kex, legacy) =
                classify_ssh_kex_algorithms(&parsed.kex_algorithms, &parsed.server_host_key_algorithms);
            let pq_hybrid_kex = !pq_kex.is_empty();
            SshProbeResult {
                target,
                host,
                port,
                reachable: true,
                server_banner: Some(banner),
                kex_algorithms: parsed.kex_algorithms,
                pq_kex_algorithms: pq_kex,
                host_key_algorithms: parsed.server_host_key_algorithms,
                pq_hybrid_kex,
                legacy_algorithms: legacy,
                error: None,
            }
        }
        Err(err) => SshProbeResult {
            target,
            host,
            port,
            reachable: true,
            server_banner: Some(banner),
            kex_algorithms: Vec::new(),
            pq_kex_algorithms: Vec::new(),
            host_key_algorithms: Vec::new(),
            pq_hybrid_kex: false,
            legacy_algorithms: Vec::new(),
            error: Some(err.to_string()),
        },
    }
}

pub fn parse_oauth_metadata_algs(meta: &Value) -> (Vec<String>, Option<String>) {
    let mut algs = BTreeSet::new();
    for field in [
        "id_token_signing_alg_values_supported",
        "token_endpoint_auth_signing_alg_values_supported",
        "userinfo_signing_alg_values_supported",
        "request_object_signing_alg_values_supported",
    ] {
        if let Some(arr) = meta.get(field).and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    algs.insert(s.to_string());
                }
            }
        }
    }
    let jwks_uri = meta
        .get("jwks_uri")
        .and_then(Value::as_str)
        .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
        .map(str::to_string);
    (algs.into_iter().collect(), jwks_uri)
}

/// Extracts ONLY public algorithm metadata (`alg`, `kty`, `crv`) from a JWKS document.
pub fn parse_jwks_algs(jwks: &Value) -> Vec<String> {
    let mut algs = BTreeSet::new();
    if let Some(keys) = jwks.get("keys").and_then(Value::as_array) {
        for key in keys {
            if let Some(alg) = key.get("alg").and_then(Value::as_str) {
                algs.insert(alg.to_string());
            } else if let Some(kty) = key.get("kty").and_then(Value::as_str) {
                if let Some(crv) = key.get("crv").and_then(Value::as_str) {
                    algs.insert(format!("{kty}/{crv}"));
                } else {
                    algs.insert(kty.to_string());
                }
            }
        }
    }
    algs.into_iter().collect()
}

fn is_pq_signing_alg(alg: &str) -> bool {
    let l = alg.to_ascii_lowercase();
    l.contains("ml-dsa") || l.contains("mldsa") || l.contains("slh-dsa") || l.contains("slhdsa")
}

fn fetch_json_bounded(client: &reqwest::blocking::Client, url: &str) -> Option<Value> {
    let resp = client.get(url).send().ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let mut buf = Vec::new();
    let _ = resp.take(MAX_HTTP_BODY_BYTES as u64).read_to_end(&mut buf);
    serde_json::from_slice(&buf).ok()
}

/// Read-only MCP endpoint probe: checks TLS + PQ hybrid KEX + OAuth/JWKS metadata.
pub fn probe_mcp(raw_url: &str, timeout: Duration) -> McpProbeResult {
    let parsed = match url::Url::parse(raw_url.trim()) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => u,
        _ => {
            return McpProbeResult {
                url: raw_url.to_string(),
                reachable: false,
                tls: None,
                oauth_protected_resource_url: None,
                oauth_metadata_url: None,
                jwks_uri: None,
                discovered_signing_algs: Vec::new(),
                pq_signing_algs: Vec::new(),
                error: Some(format!("Invalid MCP URL (expected http:// or https://): '{raw_url}'")),
            };
        }
    };

    let origin = parsed.origin().ascii_serialization();
    let tls = if parsed.scheme() == "https" {
        let host = parsed.host_str().unwrap_or_default();
        let port = parsed.port().unwrap_or(443);
        Some(probe_tls(&format!("{host}:{port}"), timeout))
    } else {
        None
    };

    let Ok(client) = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent("August-PQC-Scanner/1.0")
        .build()
    else {
        return McpProbeResult {
            url: raw_url.to_string(),
            reachable: tls.as_ref().is_some_and(|t| t.reachable),
            tls,
            oauth_protected_resource_url: None,
            oauth_metadata_url: None,
            jwks_uri: None,
            discovered_signing_algs: Vec::new(),
            pq_signing_algs: Vec::new(),
            error: Some("Failed initializing HTTP client".to_string()),
        };
    };

    let mut reachable = tls.as_ref().is_some_and(|t| t.reachable);
    let mut oauth_protected_resource_url = None;
    let mut oauth_metadata_url = None;
    let mut auth_server_origin = origin.clone();

    // RFC 9728: /.well-known/oauth-protected-resource
    let pr_url = format!("{origin}/.well-known/oauth-protected-resource");
    if let Some(pr_json) = fetch_json_bounded(&client, &pr_url) {
        reachable = true;
        oauth_protected_resource_url = Some(pr_url);
        if let Some(first_as) = pr_json
            .get("authorization_servers")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            && (first_as.starts_with("https://") || first_as.starts_with("http://"))
        {
            auth_server_origin = first_as.trim_end_matches('/').to_string();
        }
    }

    let mut algs = BTreeSet::new();
    let mut jwks_uri = None;

    for candidate in [
        format!("{auth_server_origin}/.well-known/oauth-authorization-server"),
        format!("{auth_server_origin}/.well-known/openid-configuration"),
    ] {
        if let Some(meta) = fetch_json_bounded(&client, &candidate) {
            reachable = true;
            oauth_metadata_url = Some(candidate);
            let (meta_algs, jwks) = parse_oauth_metadata_algs(&meta);
            for a in meta_algs {
                algs.insert(a);
            }
            if jwks.is_some() {
                jwks_uri = jwks;
            }
            break;
        }
    }

    if let Some(ref uri) = jwks_uri
        && let Some(jwks) = fetch_json_bounded(&client, uri)
    {
        for a in parse_jwks_algs(&jwks) {
            algs.insert(a);
        }
    }

    // If neither TLS nor well-known responded, try a single read-only HEAD on the MCP URL
    if !reachable
        && let Ok(_) = client.head(raw_url.trim()).send()
    {
        reachable = true;
    }

    let discovered_signing_algs: Vec<String> = algs.into_iter().collect();
    let pq_signing_algs: Vec<String> = discovered_signing_algs
        .iter()
        .filter(|a| is_pq_signing_alg(a))
        .cloned()
        .collect();

    McpProbeResult {
        url: raw_url.to_string(),
        reachable,
        tls,
        oauth_protected_resource_url,
        oauth_metadata_url,
        jwks_uri,
        discovered_signing_algs,
        pq_signing_algs,
        error: if reachable {
            None
        } else {
            Some("MCP endpoint did not respond within timeout".to_string())
        },
    }
}

// ---------------------------------------------------------------------------
// Probe -> Findings Conversion & Scoring
// ---------------------------------------------------------------------------

fn findings_from_tls_probe(probe: &TlsProbeResult, surface: PqcSurface) -> Vec<PqcFinding> {
    let mut out = Vec::new();
    let loc = format!("tls://{}", probe.target);
    if !probe.reachable {
        return out;
    }

    if probe.pq_hybrid_kex {
        let group = probe
            .kex_group
            .as_deref()
            .unwrap_or("X25519MLKEM768");
        out.push(make_finding(
            "pqc/live-tls-pq-hybrid",
            surface,
            FindingStatus::PqHybrid,
            group,
            "kem",
            Some(128),
            3,
            Some("2.16.840.1.101.3.4.4.2"),
            &["encapsulate", "decapsulate"],
            &loc,
            None,
            format!("Live TLS negotiated hybrid PQ KEX: {group}"),
            format!(
                "{} negotiated {} ({}) with hybrid PQ group `{}`.",
                probe.target,
                probe.tls_version.as_deref().unwrap_or("TLS"),
                probe.cipher_suite.as_deref().unwrap_or("unknown cipher"),
                group
            ),
            "Front-door TLS KEX mitigates HNDL; still verify origin/backend TLS, SSH, and JWT/signing keys.",
            4,
        ));
    } else {
        let group = probe
            .kex_group
            .as_deref()
            .unwrap_or("classical-kex");
        out.push(make_finding(
            "pqc/live-tls-classical-kex",
            surface,
            FindingStatus::VulnerableHndl,
            group,
            "key-agree",
            Some(128),
            0,
            Some("1.3.101.110"),
            &["keyderive"],
            &loc,
            None,
            format!("Live TLS negotiated classical-only KEX ({group})"),
            format!(
                "{} negotiated {} ({}) without hybrid PQ KEX.",
                probe.target,
                probe.tls_version.as_deref().unwrap_or("TLS"),
                probe.cipher_suite.as_deref().unwrap_or("unknown cipher")
            ),
            "Enable TLS 1.3 hybrid key exchange `X25519MLKEM768` (NIST FIPS 203) on load balancers/edge/TLS terminators.",
            1,
        ));
    }

    if let Some(key_type) = &probe.cert_key_type {
        let sig = probe
            .cert_sig_algorithm
            .as_deref()
            .unwrap_or("unknown");
        let is_pq_cert = is_pq_signing_alg(key_type) || is_pq_signing_alg(sig);
        out.push(make_finding(
            "pqc/live-tls-cert-key",
            PqcSurface::SigningKeys,
            if is_pq_cert {
                FindingStatus::PqNative
            } else {
                FindingStatus::VulnerableAuth
            },
            key_type,
            "signature",
            probe.cert_key_bits.map(|b| if b >= 3072 { 128 } else { 112 }),
            if is_pq_cert { 3 } else { 0 },
            None,
            &["verify"],
            &loc,
            None,
            format!("Live TLS certificate uses {key_type} ({sig})"),
            format!(
                "Leaf certificate on {} uses key type `{}`{} with signature algorithm `{}`.",
                probe.target,
                key_type,
                probe
                    .cert_key_bits
                    .map(|b| format!(" ({b}-bit)"))
                    .unwrap_or_default(),
                sig
            ),
            "Leaf certificates are not HNDL-vulnerable; maintain automated short-lived ACME renewal and plan CA transition to FIPS 204 ML-DSA.",
            3,
        ));
    }

    if let (Some(cdn), Some(note)) = (&probe.cdn_provider, &probe.cdn_note) {
        out.push(make_finding(
            "pqc/live-tls-cdn-frontdoor",
            surface,
            FindingStatus::Inventory,
            &format!("CDN-Edge-{cdn}"),
            "other",
            Some(128),
            if probe.pq_hybrid_kex { 3 } else { 0 },
            None,
            &["other"],
            &loc,
            None,
            format!("CDN front-door TLS detected ({cdn})"),
            note.clone(),
            "Verify CDN-to-origin TLS KEX and internal backend/mTLS/signing keys separately from edge TLS.",
            2,
        ));
    }

    out
}

fn findings_from_ssh_probe(probe: &SshProbeResult) -> Vec<PqcFinding> {
    let mut out = Vec::new();
    let loc = format!("ssh://{}", probe.target);
    if !probe.reachable || (probe.kex_algorithms.is_empty() && probe.host_key_algorithms.is_empty()) {
        return out;
    }

    if probe.pq_hybrid_kex {
        let alg = probe
            .pq_kex_algorithms
            .first()
            .cloned()
            .unwrap_or_else(|| "mlkem768x25519-sha256".to_string());
        out.push(make_finding(
            "pqc/live-ssh-pq-hybrid",
            PqcSurface::Ssh,
            FindingStatus::PqHybrid,
            &alg,
            "kem",
            Some(128),
            3,
            None,
            &["encapsulate", "decapsulate"],
            &loc,
            None,
            format!("Live SSH advertises hybrid PQ KEX: {}", probe.pq_kex_algorithms.join(", ")),
            format!(
                "{} ({}) supports PQ hybrid KEX ({}).",
                probe.target,
                probe.server_banner.as_deref().unwrap_or("SSH-2.0"),
                probe.pq_kex_algorithms.join(", ")
            ),
            "Ensure `mlkem768x25519-sha256` (OpenSSH 9.9+ / FIPS 203) is prioritized first and remove legacy SHA-1 KEX algorithms.",
            4,
        ));
    } else {
        out.push(make_finding(
            "pqc/live-ssh-classical-kex",
            PqcSurface::Ssh,
            FindingStatus::VulnerableHndl,
            probe
                .kex_algorithms
                .first()
                .map(String::as_str)
                .unwrap_or("curve25519-sha256"),
            "key-agree",
            Some(128),
            0,
            None,
            &["keyderive"],
            &loc,
            None,
            "Live SSH advertises classical-only KEX (HNDL risk)".to_string(),
            format!(
                "{} ({}) advertises only classical KEX algorithms ({}).",
                probe.target,
                probe.server_banner.as_deref().unwrap_or("SSH-2.0"),
                probe.kex_algorithms.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
            ),
            "Upgrade SSH server to OpenSSH 9.9+ and enable `mlkem768x25519-sha256` (NIST FIPS 203) / `sntrup761x25519-sha512@openssh.com`.",
            1,
        ));
    }

    if !probe.host_key_algorithms.is_empty() {
        let legacy_present = !probe.legacy_algorithms.is_empty();
        out.push(make_finding(
            "pqc/live-ssh-host-keys",
            PqcSurface::Ssh,
            FindingStatus::VulnerableAuth,
            probe
                .host_key_algorithms
                .first()
                .map(String::as_str)
                .unwrap_or("ssh-ed25519"),
            "signature",
            Some(if legacy_present { 80 } else { 128 }),
            0,
            None,
            &["sign", "verify"],
            &loc,
            None,
            format!(
                "Live SSH host keys: {}{}",
                probe.host_key_algorithms.join(", "),
                if legacy_present { " (includes legacy SHA-1/DSA)" } else { "" }
            ),
            format!(
                "Host key algorithms advertised by {}: {}.",
                probe.target,
                probe.host_key_algorithms.join(", ")
            ),
            if legacy_present {
                "Disable legacy `ssh-dss`/`ssh-rsa` SHA-1 immediately; keep `ssh-ed25519` and track OpenSSH FIPS 204 ML-DSA host key rollout."
            } else {
                "SSH host keys are not HNDL-vulnerable; prioritize KEX now and plan host key rotation as OpenSSH adds FIPS 204 ML-DSA."
            },
            if legacy_present { 1 } else { 3 },
        ));
    }

    out
}

fn findings_from_mcp_probe(probe: &McpProbeResult) -> Vec<PqcFinding> {
    let mut out = Vec::new();
    if let Some(tls) = &probe.tls {
        out.extend(findings_from_tls_probe(tls, PqcSurface::Mcp));
    } else if probe.url.starts_with("http://") {
        out.push(make_finding(
            "pqc/live-mcp-plaintext",
            PqcSurface::Mcp,
            FindingStatus::VulnerableHndl,
            "Plaintext-HTTP",
            "other",
            Some(0),
            0,
            None,
            &["other"],
            &probe.url,
            None,
            "Live MCP endpoint uses plaintext HTTP".to_string(),
            format!("MCP server `{}` does not use HTTPS/TLS.", probe.url),
            "Front MCP server with HTTPS + TLS 1.3 X25519MLKEM768 hybrid key exchange.",
            1,
        ));
    }

    for alg in &probe.discovered_signing_algs {
        let is_pq = is_pq_signing_alg(alg);
        out.push(make_finding(
            &format!("pqc/live-mcp-oauth-{}", alg.to_ascii_lowercase().replace('/', "-")),
            PqcSurface::Mcp,
            if is_pq {
                FindingStatus::PqNative
            } else {
                FindingStatus::VulnerableAuth
            },
            alg,
            "signature",
            Some(128),
            if is_pq { 3 } else { 0 },
            None,
            &["sign", "verify"],
            &probe.url,
            None,
            format!("MCP OAuth/JWKS advertises signing algorithm {alg}"),
            format!(
                "Discovered via {} / {}.",
                probe.oauth_metadata_url.as_deref().unwrap_or("OAuth metadata"),
                probe.jwks_uri.as_deref().unwrap_or("JWKS")
            ),
            "Verify JWKS supports automated multi-key rotation and plan FIPS 204 ML-DSA migration for OAuth/MCP access tokens.",
            3,
        ));
    }

    out
}

fn compute_scores(
    findings: &[PqcFinding],
    files_scanned: usize,
    files_skipped: usize,
    truncated: bool,
    elapsed_ms: u64,
) -> (PqcSummary, Vec<SurfaceSummary>) {
    let mut hndl_rules = BTreeSet::new();
    let mut auth_rules = BTreeSet::new();
    let mut inv_rules = BTreeSet::new();
    let mut pq_surfaces = BTreeSet::new();

    let mut hndl_count = 0usize;
    let mut auth_signing_count = 0usize;
    let mut inventory_count = 0usize;
    let mut pq_adopted_count = 0usize;

    for f in findings {
        match f.status {
            FindingStatus::VulnerableHndl => {
                hndl_count += 1;
                hndl_rules.insert((f.surface, f.rule_id.clone()));
            }
            FindingStatus::VulnerableAuth => {
                auth_signing_count += 1;
                auth_rules.insert((f.surface, f.rule_id.clone()));
            }
            FindingStatus::Inventory => {
                inventory_count += 1;
                inv_rules.insert((f.surface, f.rule_id.clone()));
            }
            FindingStatus::PqHybrid | FindingStatus::PqNative => {
                pq_adopted_count += 1;
                pq_surfaces.insert(f.surface);
            }
        }
    }

    let hndl_penalty = (hndl_rules.len() as i32 * 18).min(52);
    let auth_penalty = (auth_rules.len() as i32 * 7).min(32);
    let inv_penalty = (inv_rules.len() as i32 * 2).min(10);
    let pq_bonus = (pq_surfaces.len() as i32 * 8).min(20);

    let score = (100 - hndl_penalty - auth_penalty - inv_penalty + pq_bonus).clamp(0, 100) as u8;
    let (grade, grade_label) = match score {
        90..=100 => ("A", "PQ-Ready / Minimal Exposure"),
        75..=89 => ("B", "Low HNDL Exposure · Plan Crypto-Agile Signing Migration"),
        55..=74 => ("C", "Moderate Quantum Debt · Prioritize KEX & Crypto-Agility"),
        35..=54 => ("D", "High Quantum Debt · Active HNDL Surface Present"),
        _ => ("F", "Critical Quantum Debt · Immediate KEX & Inventory Action"),
    };

    let mut surfaces = Vec::new();
    for surf in PqcSurface::ALL {
        let mut s_hndl = 0;
        let mut s_auth = 0;
        let mut s_inv = 0;
        let mut s_pq = 0;
        for f in findings.iter().filter(|f| f.surface == surf) {
            match f.status {
                FindingStatus::VulnerableHndl => s_hndl += 1,
                FindingStatus::VulnerableAuth => s_auth += 1,
                FindingStatus::Inventory => s_inv += 1,
                FindingStatus::PqHybrid | FindingStatus::PqNative => s_pq += 1,
            }
        }
        let status = if s_hndl > 0 {
            "hndl_risk"
        } else if s_pq > 0 && s_auth == 0 {
            "pq_adopted"
        } else if s_pq > 0 {
            "hybrid_in_progress"
        } else if s_auth > 0 {
            "action_needed"
        } else if s_inv > 0 {
            "inventoried"
        } else {
            "not_observed"
        };
        surfaces.push(SurfaceSummary {
            surface: surf,
            label: surf.label().to_string(),
            status: status.to_string(),
            hndl_count: s_hndl,
            auth_signing_count: s_auth,
            inventory_count: s_inv,
            pq_adopted_count: s_pq,
        });
    }

    let summary = PqcSummary {
        score,
        grade: grade.to_string(),
        grade_label: grade_label.to_string(),
        total_findings: findings.len(),
        hndl_count,
        auth_signing_count,
        inventory_count,
        pq_adopted_count,
        files_scanned,
        files_skipped,
        truncated,
        elapsed_ms,
    };
    (summary, surfaces)
}

fn default_migration_priorities() -> Vec<MigrationStep> {
    vec![
        MigrationStep {
            priority: 1,
            standard: "NIST FIPS 203 (ML-KEM)".to_string(),
            window: "Now (2026–2027)".to_string(),
            surface: "TLS 1.3 KEX, SSH KEX, RSA-OAEP / ECDH data-at-rest key wrapping".to_string(),
            action: "Enable hybrid `X25519MLKEM768` on TLS edges & origins, OpenSSH 9.9+ `mlkem768x25519-sha256`, and replace RSA/ECDH key wrapping on long-lived confidential data to eliminate Harvest-Now-Decrypt-Later (HNDL) risk.".to_string(),
        },
        MigrationStep {
            priority: 2,
            standard: "Crypto-Agility + CBOM Inventory".to_string(),
            window: "2026–2028".to_string(),
            surface: "Long-lived root CAs, signing keys, secp256k1/wallet keys, KMS keys, MCP OAuth".to_string(),
            action: "Maintain a CycloneDX 1.6 CBOM, remove hardcoded algorithm pins, automate short-lived certificate & JWKS rotation, and verify origin/internal TLS separately from CDN front-door TLS.".to_string(),
        },
        MigrationStep {
            priority: 3,
            standard: "NIST FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA)".to_string(),
            window: "2027–2030+".to_string(),
            surface: "JWT/JWS (RS256/ES256/EdDSA), X.509 certificates, SSH host/user keys, code/artifact signing".to_string(),
            action: "Adopt ML-DSA for general authentication/tokens and SLH-DSA for long-lived roots/firmware as JOSE, PKI/CABF, and OpenSSH profiles finalize. Account for larger PQ signature/key sizes in HTTP headers and token budgets.".to_string(),
        },
    ]
}

fn default_guidance() -> Vec<String> {
    vec![
        "Zero-panic reality check (Dec 2, 2026 NSA/CISA + 8-tech-giant joint migration advisory): Cryptographically relevant quantum computers do not exist today, and symmetric AES-256 / SHA-256 / HMAC remain quantum-resistant.".to_string(),
        "Act first on Harvest-Now-Decrypt-Later (HNDL): Only confidentiality key exchange and asymmetric encryption (TLS KEX, SSH KEX, RSA-OAEP, ECDH) can be recorded today and decrypted later. Upgrade those to hybrid FIPS 203 (X25519MLKEM768 / mlkem768x25519-sha256) first.".to_string(),
        "Signatures & JWTs are NOT HNDL-vulnerable: RS256/ES256/EdDSA login tokens, leaf TLS certs, and SSH host keys cannot be forged retroactively. Build crypto-agility and JWKS rotation now; migrate to FIPS 204/205 as standards ship.".to_string(),
        "Don't confuse CDN edge TLS with full PQC readiness: Cloudflare/Fastly/CloudFront enabling X25519MLKEM768 protects only the client->edge hop, not origin TLS, internal mTLS, SSH, KMS, or application signing keys.".to_string(),
    ]
}

pub fn run_pqc_scan(opts: &PqcScanOptions) -> Result<PqcReport> {
    let started = Instant::now();
    let timeout = Duration::from_secs(opts.timeout_secs.clamp(1, 30));

    let mut findings = Vec::new();
    let mut discovered_mcp_urls = Vec::new();
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut truncated = false;
    let mut repo_path_str = None;

    if let Some(repo) = &opts.repo_path {
        let outcome = scan_repository(repo, opts.max_files)?;
        repo_path_str = Some(repo.display().to_string());
        files_scanned = outcome.files_scanned;
        files_skipped = outcome.files_skipped;
        truncated = outcome.truncated;
        findings.extend(outcome.findings);
        discovered_mcp_urls = outcome.discovered_mcp_urls;
    }

    let mut tls_probes = Vec::new();
    for target in &opts.tls_targets {
        let res = probe_tls(target, timeout);
        findings.extend(findings_from_tls_probe(&res, PqcSurface::Tls));
        tls_probes.push(res);
    }

    let mut ssh_probes = Vec::new();
    for target in &opts.ssh_targets {
        let res = probe_ssh(target, timeout);
        findings.extend(findings_from_ssh_probe(&res));
        ssh_probes.push(res);
    }

    let mut mcp_probes = Vec::new();
    for target in &opts.mcp_targets {
        let res = probe_mcp(target, timeout);
        findings.extend(findings_from_mcp_probe(&res));
        mcp_probes.push(res);
    }

    // Sort findings by migration_priority asc, then status, then location
    findings.sort_by(|a, b| {
        a.migration_priority
            .cmp(&b.migration_priority)
            .then_with(|| a.status.cmp(&b.status))
            .then_with(|| a.location.cmp(&b.location))
            .then_with(|| a.line.cmp(&b.line))
    });

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let (summary, surfaces) =
        compute_scores(&findings, files_scanned, files_skipped, truncated, elapsed_ms);

    Ok(PqcReport {
        schema_version: "1.0.0".to_string(),
        scanned_at: Utc::now().to_rfc3339(),
        scanner_version: env!("CARGO_PKG_VERSION").to_string(),
        advisory_reference: ADVISORY_REFERENCE.to_string(),
        repo_path: repo_path_str,
        summary,
        surfaces,
        findings,
        tls_probes,
        ssh_probes,
        mcp_probes,
        discovered_mcp_urls,
        migration_priorities: default_migration_priorities(),
        guidance: default_guidance(),
    })
}

// ---------------------------------------------------------------------------
// Output Renderers: Terminal, JSON, CycloneDX 1.6 CBOM, Standalone HTML
// ---------------------------------------------------------------------------

pub fn render_terminal(report: &PqcReport, style: Style) -> String {
    let mut out = String::new();
    out.push_str(&style.render_banner(&report.scanner_version));
    out.push_str(&format!(
        "   {}  {}\n",
        style.bright("Post-Quantum Cryptography (PQC) Readiness Scorecard"),
        style.muted(&format!("({} ms)", report.summary.elapsed_ms))
    ));
    if let Some(repo) = &report.repo_path {
        out.push_str(&format!(
            "   Repository    {} ({} files scanned{})\n",
            style.bright(repo),
            report.summary.files_scanned,
            if report.summary.truncated {
                format!(", {} skipped", report.summary.files_skipped)
            } else {
                String::new()
            }
        ));
    }

    let grade_styled = match report.summary.grade.as_str() {
        "A" => style.ok(&format!("{} ({}/100)", report.summary.grade, report.summary.score)),
        "B" => style.ok(&format!("{} ({}/100)", report.summary.grade, report.summary.score)),
        "C" => style.warn(&format!("{} ({}/100)", report.summary.grade, report.summary.score)),
        _ => style.danger(&format!("{} ({}/100)", report.summary.grade, report.summary.score)),
    };
    out.push_str(&format!(
        "   Grade         {}  —  {}\n",
        grade_styled,
        style.muted(&report.summary.grade_label)
    ));
    out.push_str(&format!(
        "   Totals        {} HNDL risk · {} signing/auth · {} inventory · {} PQ/hybrid adopted\n\n",
        report.summary.hndl_count,
        report.summary.auth_signing_count,
        report.summary.inventory_count,
        report.summary.pq_adopted_count,
    ));

    out.push_str(&format!("   {}\n", style.bright("Surface Breakdown")));
    for s in &report.surfaces {
        let badge = match s.status.as_str() {
            "hndl_risk" => style.danger("[HNDL RISK] "),
            "pq_adopted" => style.ok("[PQ READY]  "),
            "hybrid_in_progress" => style.ok("[PQ HYBRID] "),
            "action_needed" => style.warn("[PLAN MIGR] "),
            "inventoried" => style.muted("[INVENTORY] "),
            _ => style.muted("[NOT SEEN]  "),
        };
        out.push_str(&format!(
            "     {} {:<28} hndl={}  auth/sign={}  inv={}  pq={}\n",
            badge, s.label, s.hndl_count, s.auth_signing_count, s.inventory_count, s.pq_adopted_count
        ));
    }

    if !report.tls_probes.is_empty() || !report.ssh_probes.is_empty() || !report.mcp_probes.is_empty() {
        out.push_str(&format!("\n   {}\n", style.bright("Live Network Probes (Read-Only)")));
        for p in &report.tls_probes {
            let badge = if !p.reachable {
                style.warn("[UNREACHABLE]")
            } else if p.pq_hybrid_kex {
                style.ok("[PQ HYBRID]  ")
            } else {
                style.danger("[CLASSICAL]  ")
            };
            out.push_str(&format!(
                "     {} TLS {:<26} ver={} kex={} cert={}\n",
                badge,
                p.target,
                p.tls_version.as_deref().unwrap_or("-"),
                p.kex_group.as_deref().unwrap_or("-"),
                p.cert_key_type.as_deref().unwrap_or("-"),
            ));
            if let Some(note) = &p.cdn_note {
                out.push_str(&format!("       {} {}\n", style.warn("CDN note:"), note));
            }
            if let Some(err) = &p.error {
                out.push_str(&format!("       {} {}\n", style.muted("detail:"), err));
            }
        }
        for p in &report.ssh_probes {
            let badge = if !p.reachable {
                style.warn("[UNREACHABLE]")
            } else if p.pq_hybrid_kex {
                style.ok("[PQ HYBRID]  ")
            } else {
                style.danger("[CLASSICAL]  ")
            };
            out.push_str(&format!(
                "     {} SSH {:<26} pq_kex={} host_keys={}\n",
                badge,
                p.target,
                if p.pq_kex_algorithms.is_empty() {
                    "none".to_string()
                } else {
                    p.pq_kex_algorithms.join(",")
                },
                if p.host_key_algorithms.is_empty() {
                    "-".to_string()
                } else {
                    p.host_key_algorithms.join(",")
                },
            ));
            if let Some(err) = &p.error {
                out.push_str(&format!("       {} {}\n", style.muted("detail:"), err));
            }
        }
        for p in &report.mcp_probes {
            let badge = if !p.reachable {
                style.warn("[UNREACHABLE]")
            } else if p.tls.as_ref().is_some_and(|t| t.pq_hybrid_kex) {
                style.ok("[PQ HYBRID]  ")
            } else {
                style.warn("[CHECK TLS]  ")
            };
            out.push_str(&format!(
                "     {} MCP {:<26} oauth_algs={}\n",
                badge,
                p.url,
                if p.discovered_signing_algs.is_empty() {
                    "none discovered".to_string()
                } else {
                    p.discovered_signing_algs.join(",")
                },
            ));
            if let Some(err) = &p.error {
                out.push_str(&format!("       {} {}\n", style.muted("detail:"), err));
            }
        }
    }

    if !report.findings.is_empty() {
        out.push_str(&format!(
            "\n   {} (showing up to 25 of {})\n",
            style.bright("Prioritized Cryptographic Findings"),
            report.findings.len()
        ));
        for f in report.findings.iter().take(25) {
            let badge = match f.status {
                FindingStatus::VulnerableHndl => style.danger("[P1 HNDL]   "),
                FindingStatus::VulnerableAuth => style.warn(&format!("[P{} SIGN]   ", f.migration_priority)),
                FindingStatus::Inventory => style.muted("[INVENTORY] "),
                FindingStatus::PqHybrid => style.ok("[PQ HYBRID] "),
                FindingStatus::PqNative => style.ok("[PQ NATIVE] "),
            };
            let loc = match f.line {
                Some(l) => format!("{}:{l}", f.location),
                None => f.location.clone(),
            };
            let count_suffix = if f.occurrences > 1 {
                format!(" (x{})", f.occurrences)
            } else {
                String::new()
            };
            out.push_str(&format!(
                "     {} {:<16} {} — {}{}\n",
                badge,
                f.algorithm,
                style.bright(&loc),
                f.title,
                count_suffix
            ));
        }
        if report.findings.len() > 25 {
            out.push_str(&format!(
                "     {} {} additional findings omitted (export full inventory with --format json | cbom | html)\n",
                style.muted("..."),
                report.findings.len() - 25
            ));
        }
    }

    out.push_str(&format!(
        "\n   {}\n",
        style.bright("NIST FIPS 203/204/205 Migration Priority Order")
    ));
    for step in &report.migration_priorities {
        out.push_str(&format!(
            "     {} {} ({}) — {}\n       {}\n",
            style.copper(&format!("P{}", step.priority)),
            style.bright(&step.standard),
            style.muted(&step.window),
            step.surface,
            style.muted(&step.action)
        ));
    }

    out.push_str(&format!(
        "\n   {}\n",
        style.bright("Zero-Panic Advisory Guidance")
    ));
    out.push_str(&format!("     {}\n", style.muted(&report.advisory_reference)));
    for tip in &report.guidance {
        out.push_str(&format!("     · {tip}\n"));
    }
    out.push('\n');
    out
}

pub fn render_json(report: &PqcReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

fn deterministic_uuid_urn(seed: &str) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    let h = hex::encode(digest);
    format!(
        "urn:uuid:{}-{}-4{}-8{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
}

/// Builds a valid CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON document.
pub fn build_cbom_json(report: &PqcReport) -> Value {
    let serial = deterministic_uuid_urn(&format!(
        "{}|{}|{}",
        report.scanned_at,
        report.repo_path.as_deref().unwrap_or("live-probes"),
        report.findings.len()
    ));

    let mut components = Vec::with_capacity(report.findings.len());
    for (idx, f) in report.findings.iter().enumerate() {
        let mut alg_props = serde_json::Map::new();
        alg_props.insert("primitive".to_string(), json!(f.primitive));
        if let Some(classical) = f.classical_security_level {
            alg_props.insert("classicalSecurityLevel".to_string(), json!(classical));
        }
        alg_props.insert(
            "nistQuantumSecurityLevel".to_string(),
            json!(f.nist_quantum_security_level),
        );
        if !f.crypto_functions.is_empty() {
            alg_props.insert("cryptoFunctions".to_string(), json!(f.crypto_functions));
        }

        let mut crypto_props = serde_json::Map::new();
        crypto_props.insert("assetType".to_string(), json!("algorithm"));
        crypto_props.insert("algorithmProperties".to_string(), Value::Object(alg_props));
        if let Some(oid) = &f.oid {
            crypto_props.insert("oid".to_string(), json!(oid));
        }

        let mut occ = serde_json::Map::new();
        occ.insert("location".to_string(), json!(f.location));
        if let Some(line) = f.line {
            occ.insert("line".to_string(), json!(line));
        }

        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("crypto-{}-{}", idx + 1, f.id),
            "name": f.algorithm,
            "description": f.title,
            "cryptoProperties": Value::Object(crypto_props),
            "evidence": {
                "occurrences": [Value::Object(occ)]
            },
            "properties": [
                { "name": "august:pqc:rule_id", "value": f.rule_id },
                { "name": "august:pqc:surface", "value": f.surface.key() },
                { "name": "august:pqc:status", "value": f.status.badge() },
                { "name": "august:pqc:migration_priority", "value": format!("P{}", f.migration_priority) },
                { "name": "august:pqc:recommendation", "value": f.recommendation }
            ]
        }));
    }

    let root_name = report
        .repo_path
        .as_deref()
        .unwrap_or("august-pqc-target");

    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": report.scanned_at,
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "August Cyber CLI (august pqc)",
                    "version": report.scanner_version,
                    "publisher": "August Cyber"
                }]
            },
            "component": {
                "type": "application",
                "bom-ref": "scan-target",
                "name": root_name
            },
            "properties": [
                { "name": "august:pqc:score", "value": report.summary.score.to_string() },
                { "name": "august:pqc:grade", "value": report.summary.grade },
                { "name": "august:pqc:advisory", "value": report.advisory_reference }
            ]
        },
        "components": components
    })
}

pub fn render_cbom(report: &PqcReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(&build_cbom_json(report))?)
}

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a standalone, zero-CDN HTML5 readiness report with strict HTML escaping.
pub fn render_html(report: &PqcReport) -> String {
    let mut surfaces_html = String::new();
    for s in &report.surfaces {
        let pill_class = match s.status.as_str() {
            "hndl_risk" => "pill danger",
            "pq_adopted" | "hybrid_in_progress" => "pill ok",
            "action_needed" => "pill warn",
            _ => "pill muted",
        };
        surfaces_html.push_str(&format!(
            "<tr><td>{}</td><td><span class=\"{}\">{}</span></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            escape_html(&s.label),
            pill_class,
            escape_html(&s.status.replace('_', " ").to_uppercase()),
            s.hndl_count,
            s.auth_signing_count,
            s.inventory_count,
            s.pq_adopted_count,
        ));
    }

    let mut findings_html = String::new();
    for f in &report.findings {
        let pill_class = match f.status {
            FindingStatus::VulnerableHndl => "pill danger",
            FindingStatus::VulnerableAuth => "pill warn",
            FindingStatus::Inventory => "pill muted",
            FindingStatus::PqHybrid | FindingStatus::PqNative => "pill ok",
        };
        let loc = match f.line {
            Some(l) => format!("{}:{l}", f.location),
            None => f.location.clone(),
        };
        findings_html.push_str(&format!(
            "<tr><td>P{}</td><td><span class=\"{}\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td><strong>{}</strong><div class=\"sub\">{}</div><div class=\"rec\">{}</div></td></tr>\n",
            f.migration_priority,
            pill_class,
            escape_html(f.status.badge()),
            escape_html(&f.algorithm),
            escape_html(&loc),
            escape_html(&f.title),
            escape_html(&f.detail),
            escape_html(&f.recommendation),
        ));
    }

    let mut probes_html = String::new();
    for p in &report.tls_probes {
        let cdn_block = p
            .cdn_note
            .as_deref()
            .map(|n| format!("<div class=\"cdn-note\">{}</div>", escape_html(n)))
            .unwrap_or_default();
        probes_html.push_str(&format!(
            "<div class=\"card\"><h4>TLS · {}</h4><p>Version: <code>{}</code> · Cipher: <code>{}</code> · KEX Group: <code>{}</code> · Cert: <code>{}</code></p>{}</div>\n",
            escape_html(&p.target),
            escape_html(p.tls_version.as_deref().unwrap_or("-")),
            escape_html(p.cipher_suite.as_deref().unwrap_or("-")),
            escape_html(p.kex_group.as_deref().unwrap_or("-")),
            escape_html(p.cert_key_type.as_deref().unwrap_or("-")),
            cdn_block,
        ));
    }
    for p in &report.ssh_probes {
        probes_html.push_str(&format!(
            "<div class=\"card\"><h4>SSH · {}</h4><p>Banner: <code>{}</code> · PQ KEX: <code>{}</code> · Host Keys: <code>{}</code></p></div>\n",
            escape_html(&p.target),
            escape_html(p.server_banner.as_deref().unwrap_or("-")),
            escape_html(&if p.pq_kex_algorithms.is_empty() {
                "none".to_string()
            } else {
                p.pq_kex_algorithms.join(", ")
            }),
            escape_html(&p.host_key_algorithms.join(", ")),
        ));
    }
    for p in &report.mcp_probes {
        probes_html.push_str(&format!(
            "<div class=\"card\"><h4>MCP · {}</h4><p>OAuth/JWKS Algorithms: <code>{}</code></p></div>\n",
            escape_html(&p.url),
            escape_html(&if p.discovered_signing_algs.is_empty() {
                "none discovered".to_string()
            } else {
                p.discovered_signing_algs.join(", ")
            }),
        ));
    }

    let mut roadmap_html = String::new();
    for step in &report.migration_priorities {
        roadmap_html.push_str(&format!(
            "<li><strong>P{} · {} ({})</strong> — {}: {}</li>\n",
            step.priority,
            escape_html(&step.standard),
            escape_html(&step.window),
            escape_html(&step.surface),
            escape_html(&step.action),
        ));
    }

    let mut guidance_html = String::new();
    for tip in &report.guidance {
        guidance_html.push_str(&format!("<li>{}</li>\n", escape_html(tip)));
    }

    let target_label = report
        .repo_path
        .as_deref()
        .unwrap_or("Live Network Probes");

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>August Cyber PQC Readiness Report</title>
<style>
  :root {{ --bg:#0d0e11; --panel:#15171c; --border:#262933; --text:#f4f3f0; --muted:#9a9aa3; --accent:#e04b25; --ok:#34d399; --warn:#fbbf24; --danger:#fb7185; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
  .wrap {{ max-width:1100px; margin:0 auto; padding:32px 20px 64px; }}
  header {{ display:flex; justify-content:space-between; align-items:flex-end; border-bottom:1px solid var(--border); padding-bottom:20px; margin-bottom:24px; gap:16px; flex-wrap:wrap; }}
  h1 {{ margin:0; font-size:1.5rem; letter-spacing:-0.01em; }}
  .meta {{ color:var(--muted); font-size:0.9rem; margin-top:4px; }}
  .grade-box {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:14px 20px; text-align:right; }}
  .grade {{ font-size:2rem; font-weight:700; color:var(--accent); line-height:1; }}
  .stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; margin-bottom:28px; }}
  .stat {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }}
  .stat .label {{ color:var(--muted); font-size:0.8rem; text-transform:uppercase; letter-spacing:0.05em; }}
  .stat .val {{ font-size:1.4rem; font-weight:600; margin-top:4px; }}
  h2 {{ font-size:1.1rem; margin:28px 0 12px; color:var(--text); }}
  table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:10px; overflow:hidden; font-size:0.9rem; }}
  th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ color:var(--muted); font-weight:600; font-size:0.78rem; text-transform:uppercase; letter-spacing:0.05em; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; font-size:0.85em; background:#1e212a; padding:2px 5px; border-radius:4px; }}
  .pill {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:600; white-space:nowrap; }}
  .pill.ok {{ background:rgba(52,211,153,0.14); color:var(--ok); }}
  .pill.warn {{ background:rgba(251,191,36,0.14); color:var(--warn); }}
  .pill.danger {{ background:rgba(251,113,133,0.14); color:var(--danger); }}
  .pill.muted {{ background:rgba(154,154,163,0.14); color:var(--muted); }}
  .sub {{ color:var(--muted); font-size:0.84rem; margin-top:3px; }}
  .rec {{ color:#cfd6e6; font-size:0.84rem; margin-top:4px; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:14px 16px; margin-bottom:12px; }}
  .card h4 {{ margin:0 0 6px; }}
  .cdn-note {{ margin-top:8px; padding:8px 10px; border-left:3px solid var(--warn); background:rgba(251,191,36,0.08); font-size:0.86rem; }}
  ul {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px 24px 16px 34px; margin:0; }}
  li {{ margin-bottom:8px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>August Cyber · Post-Quantum Cryptography Readiness Report</h1>
      <div class="meta">Target: <code>{target}</code> · Scanned: {scanned_at} · CLI v{version}</div>
      <div class="meta">{advisory}</div>
    </div>
    <div class="grade-box">
      <div class="grade">{grade} · {score}/100</div>
      <div class="meta">{grade_label}</div>
    </div>
  </header>

  <section class="stats">
    <div class="stat"><div class="label">HNDL Risk (P1)</div><div class="val">{hndl}</div></div>
    <div class="stat"><div class="label">Quantum-Vuln Auth/Sign</div><div class="val">{auth}</div></div>
    <div class="stat"><div class="label">Crypto Inventory</div><div class="val">{inv}</div></div>
    <div class="stat"><div class="label">PQ / Hybrid Adopted</div><div class="val">{pq}</div></div>
    <div class="stat"><div class="label">Files Scanned</div><div class="val">{files}</div></div>
  </section>

  <h2>Surface Breakdown</h2>
  <table>
    <thead><tr><th>Surface</th><th>Status</th><th>HNDL</th><th>Auth/Sign</th><th>Inventory</th><th>PQ Adopted</th></tr></thead>
    <tbody>{surfaces_html}</tbody>
  </table>

  {probes_section}

  <h2>Prioritized Findings ({total})</h2>
  <table>
    <thead><tr><th>Prio</th><th>Status</th><th>Algorithm</th><th>Location</th><th>Detail &amp; Migration Action</th></tr></thead>
    <tbody>{findings_html}</tbody>
  </table>

  <h2>NIST FIPS 203/204/205 Migration Priority Order</h2>
  <ul>{roadmap_html}</ul>

  <h2>Zero-Panic Advisory Guidance</h2>
  <ul>{guidance_html}</ul>
</div>
</body>
</html>
"#,
        target = escape_html(target_label),
        scanned_at = escape_html(&report.scanned_at),
        version = escape_html(&report.scanner_version),
        advisory = escape_html(&report.advisory_reference),
        grade = escape_html(&report.summary.grade),
        score = report.summary.score,
        grade_label = escape_html(&report.summary.grade_label),
        hndl = report.summary.hndl_count,
        auth = report.summary.auth_signing_count,
        inv = report.summary.inventory_count,
        pq = report.summary.pq_adopted_count,
        files = report.summary.files_scanned,
        surfaces_html = surfaces_html,
        probes_section = if probes_html.is_empty() {
            String::new()
        } else {
            format!("<h2>Live Network Probes</h2>\n{probes_html}")
        },
        total = report.findings.len(),
        findings_html = if findings_html.is_empty() {
            "<tr><td colspan=\"5\">No cryptographic findings recorded in scanned scope.</td></tr>".to_string()
        } else {
            findings_html
        },
        roadmap_html = roadmap_html,
        guidance_html = guidance_html,
    )
}

pub fn write_report_file(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("Cannot create parent directory {}", parent.display()))?;
    }
    fs::write(path, content)
        .with_context(|| format!("Cannot write report file {}", path.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("august-pqc-{label}-{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn scans_repo_for_jwt_rsa_ecdsa_secp256k1_pem_headers_mcp_and_hybrid_pq() {
        let dir = make_temp_dir("repo-scan");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("infra")).unwrap();

        // Auth / JWT + RSA-OAEP + secp256k1 + hybrid PQ adoption
        fs::write(
            dir.join("src/auth.ts"),
            r#"
import jwt from 'jsonwebtoken';
export function signToken(payload: object, key: string) {
  return jwt.sign(payload, key, { algorithm: "RS256" });
}
export const backupAlg = 'ES256';
export const edAlg = 'EdDSA';
export const wrapAlg = "RSA-OAEP";
export const walletCurve = "secp256k1";
export const tlsGroup = "X25519MLKEM768";
export const pqKem = "ML-KEM-768";
"#,
        )
        .unwrap();

        // Python RSA keygen + ECDSA
        fs::write(
            dir.join("src/crypto.py"),
            r#"
from cryptography.hazmat.primitives.asymmetric import rsa, ec
k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
k2 = ec.generate_private_key(ec.SECP256R1())
"#,
        )
        .unwrap();

        // Manifest with classical & PQ dependencies
        fs::write(
            dir.join("package.json"),
            r#"{"dependencies": {"jsonwebtoken": "^9.0.0", "@noble/post-quantum": "^0.2.0"}}"#,
        )
        .unwrap();

        // PEM private key with canary secret material — MUST NEVER appear in findings/output!
        let secret_canary = "SUPER_SECRET_PRIVATE_KEY_BODY_CANARY_99887766";
        fs::write(
            dir.join("infra/dev.key"),
            format!(
                "-----BEGIN RSA PRIVATE KEY-----\n{secret_canary}\n-----END RSA PRIVATE KEY-----\n"
            ),
        )
        .unwrap();

        // MCP config
        fs::write(
            dir.join("mcp.json"),
            r#"{
  "mcpServers": {
    "remote-agent": {
      "url": "https://mcp.example.internal/sse"
    },
    "legacy-http": {
      "url": "http://10.0.0.5:8080/mcp"
    }
  }
}"#,
        )
        .unwrap();

        // Nginx config with classical-only curves
        fs::write(
            dir.join("infra/nginx.conf"),
            "ssl_protocols TLSv1.2;\nssl_ecdh_curve prime256v1:X25519;\n",
        )
        .unwrap();

        let report = run_pqc_scan(&PqcScanOptions {
            repo_path: Some(dir.clone()),
            ..Default::default()
        })
        .expect("run pqc scan");

        let rules: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains("pqc/jwt-rs256"), "missing RS256: {rules:?}");
        assert!(rules.contains("pqc/jwt-es256"), "missing ES256: {rules:?}");
        assert!(rules.contains("pqc/jwt-eddsa"), "missing EdDSA: {rules:?}");
        assert!(rules.contains("pqc/rsa-encryption"), "missing RSA-OAEP: {rules:?}");
        assert!(rules.contains("pqc/ecdsa-secp256k1"), "missing secp256k1: {rules:?}");
        assert!(rules.contains("pqc/rsa-keygen-or-sign"), "missing Python RSA keygen: {rules:?}");
        assert!(rules.contains("pqc/ecdsa-nist"), "missing Python ECDSA: {rules:?}");
        assert!(rules.contains("pqc/pem-rsa-private-key"), "missing PEM header: {rules:?}");
        assert!(rules.contains("pqc/mcp-remote-endpoint"), "missing HTTPS MCP: {rules:?}");
        assert!(rules.contains("pqc/mcp-plaintext-endpoint"), "missing HTTP MCP: {rules:?}");
        assert!(rules.contains("pqc/adopted-hybrid-x25519mlkem768"), "missing hybrid PQ: {rules:?}");
        assert!(rules.contains("pqc/adopted-ml-kem"), "missing ML-KEM: {rules:?}");
        assert!(rules.contains("pqc/config-tls-classical-curves"), "missing nginx curves: {rules:?}");
        assert!(rules.contains("pqc/config-tls-no-1-3"), "missing nginx TLS1.2-only: {rules:?}");

        // Hybrid X25519MLKEM768 line must NOT be falsely flagged as classical X25519
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule_id == "pqc/x25519-kex" && f.location == "src/auth.ts"),
            "X25519MLKEM768 must not trigger classical X25519 finding"
        );

        // Private key body bytes MUST NEVER leak into JSON, CBOM, terminal, or HTML outputs!
        let json_out = render_json(&report).unwrap();
        let cbom_out = render_cbom(&report).unwrap();
        let term_out = render_terminal(&report, Style::plain());
        let html_out = render_html(&report);
        for rendered in [&json_out, &cbom_out, &term_out, &html_out] {
            assert!(
                !rendered.contains(secret_canary),
                "Private key secret body leaked into output!"
            );
        }

        assert!(
            report
                .discovered_mcp_urls
                .contains(&"https://mcp.example.internal/sse".to_string())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn builds_valid_cyclonedx_1_6_cbom_json() {
        let dir = make_temp_dir("cbom");
        fs::write(
            dir.join("jwt.go"),
            "token := jwt.New(jwt.SigningMethodRS256)\n// hybrid: X25519MLKEM768\n",
        )
        .unwrap();

        let report = run_pqc_scan(&PqcScanOptions {
            repo_path: Some(dir.clone()),
            ..Default::default()
        })
        .unwrap();
        let cbom = build_cbom_json(&report);

        assert_eq!(cbom["bomFormat"], "CycloneDX");
        assert_eq!(cbom["specVersion"], "1.6");
        assert!(cbom["serialNumber"].as_str().unwrap().starts_with("urn:uuid:"));
        let components = cbom["components"].as_array().expect("components array");
        assert!(components.len() >= 2);

        let rs256 = components
            .iter()
            .find(|c| c["name"] == "RS256")
            .expect("RS256 component");
        assert_eq!(rs256["type"], "cryptographic-asset");
        assert_eq!(rs256["cryptoProperties"]["assetType"], "algorithm");
        assert_eq!(
            rs256["cryptoProperties"]["algorithmProperties"]["primitive"],
            "signature"
        );
        assert_eq!(
            rs256["cryptoProperties"]["algorithmProperties"]["classicalSecurityLevel"],
            128
        );
        assert_eq!(
            rs256["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            0
        );

        let pq = components
            .iter()
            .find(|c| c["name"] == "X25519MLKEM768")
            .expect("X25519MLKEM768 component");
        assert_eq!(
            pq["cryptoProperties"]["algorithmProperties"]["primitive"],
            "kem"
        );
        assert_eq!(
            pq["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            3
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn html_report_strictly_escapes_untrusted_strings_and_uses_zero_external_cdns() {
        let mut report = run_pqc_scan(&PqcScanOptions::default()).unwrap();
        report.repo_path = Some("<script>alert('xss')</script>".to_string());
        report.findings.push(make_finding(
            "pqc/xss-test",
            PqcSurface::JwtAuth,
            FindingStatus::VulnerableAuth,
            "RS256",
            "signature",
            Some(128),
            0,
            None,
            &["sign"],
            "src/<img src=x onerror=alert(1)>.ts",
            Some(7),
            "Title with <b>tags</b> & \"quotes\"".to_string(),
            "Detail with 'single' & <script>".to_string(),
            "Rec with <svg/onload=1>",
            2,
        ));

        let html = render_html(&report);
        assert!(!html.contains("<script>alert('xss')</script>"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(!html.contains("<svg/onload=1>"));
        assert!(html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"));
        assert!(!html.contains("https://cdn."));
        assert!(!html.contains("fonts.googleapis.com"));
        assert!(!html.contains("unpkg.com"));
    }

    #[test]
    fn parses_openssl_3_and_libressl_tls_output_and_cdn_headers() {
        let openssl3_sample = r#"
CONNECTED(00000003)
subject=CN=api.example.com
issuer=C=US, O=Let's Encrypt, CN=E6
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Server public key is 256 bit
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
Protocol  : TLSv1.3
Cipher    : TLS_AES_256_GCM_SHA384
Signature Algorithm: ecdsa-with-SHA384
Public Key Algorithm: id-ecPublicKey
Not After : Dec 31 23:59:59 2026 GMT
"#;
        let parsed = parse_openssl_s_client_output(openssl3_sample);
        assert_eq!(parsed.tls_version.as_deref(), Some("TLSv1.3"));
        assert_eq!(parsed.cipher_suite.as_deref(), Some("TLS_AES_256_GCM_SHA384"));
        assert_eq!(parsed.kex_group.as_deref(), Some("X25519MLKEM768"));
        assert!(parsed.pq_hybrid_kex);
        assert_eq!(parsed.cert_key_type.as_deref(), Some("ECDSA"));
        assert_eq!(parsed.cert_key_bits, Some(256));
        assert_eq!(parsed.cert_sig_algorithm.as_deref(), Some("ecdsa-with-SHA384"));

        let classical_sample = r#"
Protocol  : TLSv1.3
Cipher    : TLS_AES_128_GCM_SHA256
Server Temp Key: X25519, 253 bits
Public Key Algorithm: rsaEncryption
Signature Algorithm: sha256WithRSAEncryption
"#;
        let parsed_classical = parse_openssl_s_client_output(classical_sample);
        assert_eq!(parsed_classical.kex_group.as_deref(), Some("X25519"));
        assert!(!parsed_classical.pq_hybrid_kex);
        assert_eq!(parsed_classical.cert_key_type.as_deref(), Some("RSA"));

        let cdn = detect_cdn_from_headers(&[
            ("server".to_string(), "cloudflare".to_string()),
            ("cf-ray".to_string(), "8abc123-SJC".to_string()),
        ]);
        assert!(cdn.is_some());
        let (provider, note) = cdn.unwrap();
        assert_eq!(provider, "Cloudflare");
        assert!(note.contains("origin TLS"));
    }

    #[test]
    fn parses_rfc4253_ssh_kexinit_and_detects_pq_hybrid_kex() {
        fn push_name_list(buf: &mut Vec<u8>, s: &str) {
            buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
        }

        let mut payload = vec![20u8]; // SSH_MSG_KEXINIT
        payload.extend_from_slice(&[0xAA; 16]); // cookie
        push_name_list(
            &mut payload,
            "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
        );
        push_name_list(&mut payload, "ssh-ed25519,rsa-sha2-512,rsa-sha2-256");
        push_name_list(&mut payload, "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com");

        let parsed = parse_ssh_kexinit_payload(&payload).expect("parse kexinit");
        assert_eq!(parsed.kex_algorithms.len(), 3);
        assert_eq!(parsed.server_host_key_algorithms[0], "ssh-ed25519");

        let (pq_kex, legacy) =
            classify_ssh_kex_algorithms(&parsed.kex_algorithms, &parsed.server_host_key_algorithms);
        assert_eq!(pq_kex.len(), 2);
        assert!(pq_kex.contains(&"mlkem768x25519-sha256".to_string()));
        assert!(legacy.is_empty());

        // Classical-only + legacy ssh-dss
        let (pq_none, legacy_found) = classify_ssh_kex_algorithms(
            &[
                "curve25519-sha256".to_string(),
                "diffie-hellman-group14-sha1".to_string(),
            ],
            &["ssh-rsa".to_string(), "ssh-dss".to_string()],
        );
        assert!(pq_none.is_empty());
        assert!(legacy_found.contains(&"diffie-hellman-group14-sha1".to_string()));
        assert!(legacy_found.contains(&"ssh-dss".to_string()));
    }

    #[test]
    fn parses_mcp_oauth_metadata_and_jwks_algorithms() {
        let meta = json!({
            "issuer": "https://auth.example.com",
            "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
            "id_token_signing_alg_values_supported": ["RS256", "ES256"]
        });
        let (algs, jwks_uri) = parse_oauth_metadata_algs(&meta);
        assert_eq!(algs, vec!["ES256", "RS256"]);
        assert_eq!(
            jwks_uri.as_deref(),
            Some("https://auth.example.com/.well-known/jwks.json")
        );

        let jwks = json!({
            "keys": [
                { "kty": "RSA", "alg": "RS256", "kid": "k1" },
                { "kty": "OKP", "crv": "Ed25519", "kid": "k2" }
            ]
        });
        let jwks_algs = parse_jwks_algs(&jwks);
        assert_eq!(jwks_algs, vec!["OKP/Ed25519", "RS256"]);
    }

    #[test]
    fn scans_iac_manifests_sshd_and_openssh_pub_keys() {
        let dir = make_temp_dir("iac-manifests");
        fs::write(
            dir.join("kms.tf"),
            r#"
resource "aws_kms_key" "wrap" {
  customer_master_key_spec = "RSA_2048"
  key_usage                = "ENCRYPT_DECRYPT"
}
resource "aws_kms_key" "sign" {
  customer_master_key_spec = "ECC_SECG_P256K1"
}
"#,
        )
        .unwrap();
        fs::write(
            dir.join("cert.yaml"),
            "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    algorithm: ECDSA\n",
        )
        .unwrap();
        fs::write(
            dir.join("sshd_config"),
            "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
        )
        .unwrap();
        fs::write(
            dir.join("id_ed25519.pub"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMOCKKEYBLOBNEVERPRINT user@host\n",
        )
        .unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[dependencies]\nx25519-dalek = \"2.0\"\nrustls-post-quantum = \"0.2\"\n",
        )
        .unwrap();
        fs::write(dir.join("requirements.txt"), "PyJWT==2.9.0\ncryptography>=43.0\n").unwrap();

        let report = run_pqc_scan(&PqcScanOptions {
            repo_path: Some(dir.clone()),
            ..Default::default()
        })
        .unwrap();

        let rules: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains("pqc/iac-kms-rsa"), "missing TF RSA KMS: {rules:?}");
        assert!(rules.contains("pqc/iac-kms-ecc"), "missing TF ECC KMS: {rules:?}");
        assert!(rules.contains("pqc/iac-cert-ecdsa"), "missing K8s ECDSA cert: {rules:?}");
        assert!(rules.contains("pqc/config-ssh-pq-hybrid"), "missing sshd PQ hybrid: {rules:?}");
        assert!(rules.contains("pqc/openssh-pub-ed25519"), "missing OpenSSH pub key: {rules:?}");
        assert!(rules.contains("pqc/dep-x25519-dalek"), "missing Cargo x25519-dalek: {rules:?}");
        assert!(rules.contains("pqc/lib-pq-rustls-post-quantum"), "missing Cargo PQ lib: {rules:?}");
        assert!(rules.contains("pqc/dep-pyjwt"), "missing requirements PyJWT: {rules:?}");

        let json_out = render_json(&report).unwrap();
        assert!(!json_out.contains("MOCKKEYBLOBNEVERPRINT"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probes_loopback_mock_ssh_server_kexinit_end_to_end() {
        use std::net::TcpListener;

        fn push_name_list(buf: &mut Vec<u8>, s: &str) {
            buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();

        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            sock.write_all(b"SSH-2.0-OpenSSH_9.9p1\r\n").unwrap();
            let mut client_banner = [0u8; 64];
            let _ = sock.read(&mut client_banner);

            let mut payload = vec![20u8];
            payload.extend_from_slice(&[0x55; 16]);
            push_name_list(&mut payload, "mlkem768x25519-sha256,curve25519-sha256");
            push_name_list(&mut payload, "ssh-ed25519,rsa-sha2-512");
            push_name_list(&mut payload, "aes256-gcm@openssh.com");
            let pad_len: u8 = 8;
            let pkt_len = (1 + payload.len() + pad_len as usize) as u32;
            let mut frame = Vec::new();
            frame.extend_from_slice(&pkt_len.to_be_bytes());
            frame.push(pad_len);
            frame.extend_from_slice(&payload);
            frame.extend_from_slice(&vec![0u8; pad_len as usize]);
            let _ = sock.write_all(&frame);
        });

        let result = probe_ssh(&format!("127.0.0.1:{port}"), Duration::from_secs(3));
        handle.join().unwrap();

        assert!(result.reachable);
        assert!(result.pq_hybrid_kex);
        assert_eq!(
            result.server_banner.as_deref(),
            Some("SSH-2.0-OpenSSH_9.9p1")
        );
        assert_eq!(result.pq_kex_algorithms, vec!["mlkem768x25519-sha256"]);
        assert_eq!(result.host_key_algorithms, vec!["ssh-ed25519", "rsa-sha2-512"]);
    }

    #[test]
    fn probes_loopback_mock_mcp_oauth_and_jwks_end_to_end() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let origin = format!("http://127.0.0.1:{port}");
        let origin_clone = origin.clone();

        let handle = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = sock.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                let body = match path {
                    "/.well-known/oauth-protected-resource" => {
                        format!(r#"{{"authorization_servers":["{origin_clone}"]}}"#)
                    }
                    "/.well-known/oauth-authorization-server" => {
                        format!(
                            r#"{{"issuer":"{origin_clone}","jwks_uri":"{origin_clone}/jwks.json","id_token_signing_alg_values_supported":["RS256"]}}"#
                        )
                    }
                    "/jwks.json" => {
                        r#"{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","kid":"k1"}]}"#
                            .to_string()
                    }
                    _ => "{}".to_string(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });

        let result = probe_mcp(&format!("{origin}/mcp"), Duration::from_secs(3));
        handle.join().unwrap();

        assert!(result.reachable);
        assert_eq!(result.discovered_signing_algs, vec!["ES256", "RS256"]);
        assert!(result.jwks_uri.as_deref().unwrap().ends_with("/jwks.json"));
    }

    #[test]
    fn parses_host_port_and_rejects_malformed_inputs() {
        assert_eq!(
            parse_host_port("api.example.com", 443).unwrap(),
            ("api.example.com".to_string(), 443)
        );
        assert_eq!(
            parse_host_port("api.example.com:8443", 443).unwrap(),
            ("api.example.com".to_string(), 8443)
        );
        assert_eq!(
            parse_host_port("https://mcp.example.com:9443/sse", 443).unwrap(),
            ("mcp.example.com".to_string(), 9443)
        );
        assert_eq!(
            parse_host_port("[::1]:2222", 22).unwrap(),
            ("::1".to_string(), 2222)
        );
        assert!(parse_host_port("bad host;rm -rf", 443).is_err());
        assert!(parse_host_port("", 443).is_err());
    }
}
