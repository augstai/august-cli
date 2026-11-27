use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::auth::Credentials;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChallengeInfo {
    pub domain: String,
    pub token: String,
    pub dns_txt_name: String,
    pub dns_txt_value: String,
    pub well_known_url: String,
    pub well_known_body: String,
    pub expires_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SandboxInfo {
    pub id: String,
    pub status: String,
    pub size: String,
    pub driver: String,
    pub label: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecOutput {
    pub sandbox_id: String,
    pub seq: u64,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub entry_sha256: String,
}

fn build_client() -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(90))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Cannot build HTTPS client")
}

fn extract_api_error(status: reqwest::StatusCode, body: &Value) -> String {
    let msg = body
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or("sandbox API error");
    let code = body
        .pointer("/error/code")
        .and_then(Value::as_str)
        .unwrap_or("error");
    format!("HTTP {} ({code}): {msg}", status.as_u16())
}

pub fn create_challenge(creds: &Credentials, domain: &str) -> Result<ChallengeInfo> {
    let endpoint = format!("{}/targets/challenges", creds.api_base.trim_end_matches('/'));
    let response = build_client()?
        .post(&endpoint)
        .bearer_auth(&creds.api_key)
        .json(&json!({ "domain": domain.trim() }))
        .send()
        .with_context(|| format!("Cannot reach {endpoint}"))?;
    let status = response.status();
    let body: Value = response.json().context("Invalid JSON from /targets/challenges")?;
    if !status.is_success() {
        bail!("{}", extract_api_error(status, &body));
    }
    serde_json::from_value(body).context("Malformed challenge response")
}

pub fn verify_target(creds: &Credentials, domain: &str) -> Result<Value> {
    let endpoint = format!("{}/targets/verify", creds.api_base.trim_end_matches('/'));
    let response = build_client()?
        .post(&endpoint)
        .bearer_auth(&creds.api_key)
        .json(&json!({ "domain": domain.trim() }))
        .send()
        .with_context(|| format!("Cannot reach {endpoint}"))?;
    let status = response.status();
    let body: Value = response.json().context("Invalid JSON from /targets/verify")?;
    if !status.is_success() {
        bail!("{}", extract_api_error(status, &body));
    }
    Ok(body)
}

pub fn list_sandboxes_and_targets(creds: &Credentials) -> Result<(Value, Value)> {
    let base = creds.api_base.trim_end_matches('/');
    let client = build_client()?;

    let targets_res = client
        .get(format!("{base}/targets"))
        .bearer_auth(&creds.api_key)
        .send()
        .context("Cannot reach /v1/targets")?;
    let targets_status = targets_res.status();
    let targets_json: Value = targets_res.json().context("Invalid JSON from /v1/targets")?;
    if !targets_status.is_success() {
        bail!("{}", extract_api_error(targets_status, &targets_json));
    }

    let sbx_res = client
        .get(format!("{base}/sandboxes"))
        .bearer_auth(&creds.api_key)
        .send()
        .context("Cannot reach /v1/sandboxes")?;
    let sbx_status = sbx_res.status();
    let sbx_json: Value = sbx_res.json().context("Invalid JSON from /v1/sandboxes")?;
    if !sbx_status.is_success() {
        bail!("{}", extract_api_error(sbx_status, &sbx_json));
    }

    Ok((targets_json, sbx_json))
}

pub fn create_sandbox(
    creds: &Credentials,
    target_domain: &str,
    size: &str,
    ttl_seconds: u32,
    label: Option<&str>,
) -> Result<SandboxInfo> {
    let endpoint = format!("{}/sandboxes", creds.api_base.trim_end_matches('/'));
    let mut payload = json!({
        "targets": [target_domain.trim()],
        "size": size,
        "ttl_seconds": ttl_seconds
    });
    if let Some(name) = label
        && !name.trim().is_empty()
    {
        payload["label"] = json!(name.trim());
    }
    let response = build_client()?
        .post(&endpoint)
        .bearer_auth(&creds.api_key)
        .json(&payload)
        .send()
        .with_context(|| format!("Cannot reach {endpoint}"))?;
    let status = response.status();
    let body: Value = response.json().context("Invalid JSON from POST /v1/sandboxes")?;
    if !status.is_success() {
        bail!("{}", extract_api_error(status, &body));
    }
    serde_json::from_value(body).context("Malformed sandbox response")
}

pub fn exec_in_sandbox(
    creds: &Credentials,
    sandbox_id: &str,
    command: &str,
    timeout_seconds: u32,
) -> Result<ExecOutput> {
    ensure!(
        sandbox_id.starts_with("sbx_"),
        "Sandbox ID must start with 'sbx_'"
    );
    let endpoint = format!(
        "{}/sandboxes/{sandbox_id}/exec",
        creds.api_base.trim_end_matches('/')
    );
    let response = build_client()?
        .post(&endpoint)
        .bearer_auth(&creds.api_key)
        .json(&json!({
            "command": command,
            "timeout_seconds": timeout_seconds
        }))
        .send()
        .with_context(|| format!("Cannot reach {endpoint}"))?;
    let status = response.status();
    let body: Value = response.json().context("Invalid JSON from sandbox exec")?;
    if !status.is_success() {
        bail!("{}", extract_api_error(status, &body));
    }
    serde_json::from_value(body).context("Malformed sandbox exec response")
}

pub fn stop_sandbox(creds: &Credentials, sandbox_id: &str) -> Result<Value> {
    ensure!(
        sandbox_id.starts_with("sbx_"),
        "Sandbox ID must start with 'sbx_'"
    );
    let endpoint = format!(
        "{}/sandboxes/{sandbox_id}/stop",
        creds.api_base.trim_end_matches('/')
    );
    let response = build_client()?
        .post(&endpoint)
        .bearer_auth(&creds.api_key)
        .json(&json!({}))
        .send()
        .with_context(|| format!("Cannot reach {endpoint}"))?;
    let status = response.status();
    let body: Value = response.json().context("Invalid JSON from sandbox stop")?;
    if !status.is_success() {
        bail!("{}", extract_api_error(status, &body));
    }
    Ok(body)
}

pub fn fetch_evidence(creds: &Credentials, sandbox_id: &str) -> Result<Value> {
    ensure!(
        sandbox_id.starts_with("sbx_"),
        "Sandbox ID must start with 'sbx_'"
    );
    let endpoint = format!(
        "{}/sandboxes/{sandbox_id}/evidence",
        creds.api_base.trim_end_matches('/')
    );
    let response = build_client()?
        .get(&endpoint)
        .bearer_auth(&creds.api_key)
        .send()
        .with_context(|| format!("Cannot reach {endpoint}"))?;
    let status = response.status();
    let body: Value = response.json().context("Invalid JSON from sandbox evidence")?;
    if !status.is_success() {
        bail!("{}", extract_api_error(status, &body));
    }
    Ok(body)
}

fn shell_quote_single(raw: &str) -> Result<String> {
    ensure!(
        !raw.chars().any(char::is_control),
        "Refusing control characters in remote probe parameter"
    );
    Ok(format!("'{}'", raw.replace('\'', "'\"'\"'")))
}

pub fn probe_https_via_sandbox(
    creds: &Credentials,
    sandbox_id: &str,
    origin: &str,
    route_path: &str,
    actor_header: Option<&str>,
) -> Result<(Option<u16>, String)> {
    let full_url = format!("{}{}", origin.trim_end_matches('/'), route_path);
    let quoted_url = shell_quote_single(&full_url)?;
    let cmd = if let Some(hdr) = actor_header {
        let quoted_hdr = shell_quote_single(hdr)?;
        format!("curl -sS -i --max-time 10 -H {quoted_hdr} {quoted_url}")
    } else {
        format!("curl -sS -i --max-time 10 {quoted_url}")
    };
    let out = exec_in_sandbox(creds, sandbox_id, &cmd, 20)?;
    let status_code = out
        .stdout
        .lines()
        .find(|line| line.starts_with("HTTP/"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok());
    Ok((status_code, out.stdout))
}
