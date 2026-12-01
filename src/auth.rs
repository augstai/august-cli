use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub const DEFAULT_API_BASE: &str = "https://api.august.so/v1";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LlmProvider {
    #[default]
    Cybercart,
    Openai,
    Anthropic,
    Openrouter,
    Gemini,
    Ollama,
}

impl LlmProvider {
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cybercart" | "august" => Some(Self::Cybercart),
            "openai" => Some(Self::Openai),
            "anthropic" | "claude" => Some(Self::Anthropic),
            "openrouter" => Some(Self::Openrouter),
            "gemini" | "google" => Some(Self::Gemini),
            "ollama" | "local" => Some(Self::Ollama),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Cybercart => "CyberCART",
            Self::Openai => "OpenAI",
            Self::Anthropic => "Anthropic",
            Self::Openrouter => "OpenRouter",
            Self::Gemini => "Gemini",
            Self::Ollama => "Ollama",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cybercart => "cybercart",
            Self::Openai => "openai",
            Self::Anthropic => "anthropic",
            Self::Openrouter => "openrouter",
            Self::Gemini => "gemini",
            Self::Ollama => "ollama",
        }
    }

    pub fn default_api_base(self) -> &'static str {
        match self {
            Self::Cybercart => DEFAULT_API_BASE,
            Self::Openai => "https://api.openai.com/v1",
            Self::Anthropic => "https://api.anthropic.com/v1",
            Self::Openrouter => "https://openrouter.ai/api/v1",
            Self::Gemini => "https://generativelanguage.googleapis.com/v1beta/openai",
            Self::Ollama => "http://127.0.0.1:11434/v1",
        }
    }

    pub fn default_model(self) -> &'static str {
        match self {
            Self::Cybercart => "august-cybercart-pro",
            Self::Openai => "gpt-4o",
            Self::Anthropic => "claude-sonnet-4-20250514",
            Self::Openrouter => "anthropic/claude-sonnet-4",
            Self::Gemini => "gemini-2.5-pro",
            Self::Ollama => "qwen2.5-coder:14b",
        }
    }

    pub fn default_fast_model(self) -> &'static str {
        match self {
            Self::Cybercart => "august-cybercart-flash",
            Self::Openai => "gpt-4o-mini",
            Self::Anthropic => "claude-haiku-4-5-20251001",
            Self::Openrouter => "anthropic/claude-3.5-haiku",
            Self::Gemini => "gemini-2.5-flash",
            Self::Ollama => "qwen2.5-coder:7b",
        }
    }

    pub fn env_var_name(self) -> &'static str {
        match self {
            Self::Cybercart => "AUGUST_API_KEY",
            Self::Openai => "OPENAI_API_KEY",
            Self::Anthropic => "ANTHROPIC_API_KEY",
            Self::Openrouter => "OPENROUTER_API_KEY",
            Self::Gemini => "GEMINI_API_KEY",
            Self::Ollama => "OLLAMA_HOST",
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredProviderProfile {
    pub provider: LlmProvider,
    pub api_key: String,
    pub api_base: String,
    #[serde(default)]
    pub default_model: Option<String>,
    #[serde(default = "default_true")]
    pub verified: bool,
    pub updated_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Credentials {
    #[serde(default)]
    pub provider: LlmProvider,
    pub api_key: String,
    pub api_base: String,
    #[serde(default)]
    pub default_model: Option<String>,
    #[serde(default = "default_true")]
    pub verified: bool,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, StoredProviderProfile>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingAgentAuth {
    pub claim_token: String,
    pub api_base: String,
    pub email: String,
    pub terms_version: String,
    pub accept_terms: bool,
    pub key_type: String,
    pub updated_at: String,
}

pub fn redact_key(raw_key: &str) -> String {
    let trimmed = raw_key.trim();
    let char_count = trimmed.chars().count();
    if char_count <= 12 {
        let prefix: String = trimmed.chars().take(4).collect();
        return format!("{prefix}...");
    }
    let prefix: String = trimmed.chars().take(8).collect();
    let suffix: String = trimmed
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}...{suffix}")
}

pub fn default_config_dir() -> Result<PathBuf> {
    if let Some(override_dir) = std::env::var_os("AUGUST_CONFIG_DIR") {
        let path = PathBuf::from(override_dir);
        ensure!(!path.as_os_str().is_empty(), "AUGUST_CONFIG_DIR is empty");
        return Ok(path);
    }
    let home = std::env::var_os("HOME").context("HOME environment variable is not set")?;
    Ok(PathBuf::from(home).join(".config").join("august"))
}

pub fn validate_api_base(raw_base: &str) -> Result<String> {
    let parsed = url::Url::parse(raw_base.trim()).context("Invalid API base URL")?;
    let host = parsed.host_str().context("API base URL requires a host")?;
    let is_loopback = matches!(host, "localhost" | "127.0.0.1" | "::1");
    ensure!(
        parsed.scheme() == "https" || (parsed.scheme() == "http" && is_loopback),
        "API base URL must use https:// (http:// is allowed only for localhost)"
    );
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "API base URL must not embed credentials"
    );
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

pub fn validate_api_key_shape(raw_key: &str) -> Result<String> {
    let trimmed = raw_key.trim();
    ensure!(
        trimmed.len() >= 16 && trimmed.len() <= 256,
        "API key must be between 16 and 256 characters"
    );
    ensure!(
        !trimmed.chars().any(char::is_whitespace) && !trimmed.chars().any(char::is_control),
        "API key must not contain whitespace or control characters"
    );
    Ok(trimmed.to_string())
}

pub fn save_credentials(config_dir: &Path, api_key: &str, api_base: &str) -> Result<PathBuf> {
    save_credentials_ex(config_dir, LlmProvider::Cybercart, api_key, api_base, None, true)
}

pub fn save_credentials_ex(
    config_dir: &Path,
    provider: LlmProvider,
    api_key: &str,
    api_base: &str,
    default_model: Option<String>,
    verified: bool,
) -> Result<PathBuf> {
    let validated_key = if provider == LlmProvider::Ollama {
        if api_key.trim().is_empty() {
            "ollama-local-no-key".to_string()
        } else {
            validate_api_key_shape(api_key)?
        }
    } else {
        validate_api_key_shape(api_key)?
    };
    let validated_base = validate_api_base(api_base)?;

    fs::create_dir_all(config_dir).context("Cannot create August config directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(config_dir, fs::Permissions::from_mode(0o700))
            .context("Cannot set 0700 permissions on config directory")?;
    }

    let target_path = config_dir.join("credentials.json");
    let mut existing_profiles: BTreeMap<String, StoredProviderProfile> = if target_path.is_file() {
        fs::read(&target_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Credentials>(&bytes).ok())
            .map(|mut prev| {
                let prev_name = prev.provider.as_str().to_string();
                prev.profiles
                    .entry(prev_name)
                    .or_insert(StoredProviderProfile {
                        provider: prev.provider,
                        api_key: prev.api_key,
                        api_base: prev.api_base,
                        default_model: prev.default_model,
                        verified: prev.verified,
                        updated_at: prev.updated_at,
                    });
                prev.profiles
            })
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };

    let now_ts = chrono::Utc::now().to_rfc3339();
    existing_profiles.insert(
        provider.as_str().to_string(),
        StoredProviderProfile {
            provider,
            api_key: validated_key.clone(),
            api_base: validated_base.clone(),
            default_model: default_model.clone(),
            verified,
            updated_at: now_ts.clone(),
        },
    );

    let payload = Credentials {
        provider,
        api_key: validated_key,
        api_base: validated_base,
        default_model,
        verified,
        updated_at: now_ts,
        profiles: existing_profiles,
    };
    let serialized = serde_json::to_vec_pretty(&payload)?;
    let temp_path = config_dir.join(format!("credentials.{}.tmp", std::process::id()));

    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut temp_file = options
            .open(&temp_path)
            .context("Cannot create temporary credentials file")?;
        temp_file
            .write_all(&serialized)
            .context("Cannot write credentials")?;
        temp_file.sync_all().context("Cannot sync credentials")?;
    }

    fs::rename(&temp_path, &target_path).context("Cannot finalize credentials.json")?;
    Ok(target_path)
}

fn ollama_base_from_env() -> Result<String> {
    let raw = std::env::var("OLLAMA_HOST").unwrap_or_else(|_| "http://127.0.0.1:11434".to_string());
    let trimmed = raw.trim().trim_end_matches('/');
    let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let with_v1 = if with_scheme.ends_with("/v1") {
        with_scheme
    } else {
        format!("{with_scheme}/v1")
    };
    validate_api_base(&with_v1)
}

fn load_env_provider_creds(provider: LlmProvider) -> Result<Option<Credentials>> {
    match provider {
        LlmProvider::Cybercart => {
            if let Ok(key) = std::env::var("AUGUST_API_KEY")
                && !key.trim().is_empty()
            {
                let base = std::env::var("AUGUST_API_BASE")
                    .unwrap_or_else(|_| LlmProvider::Cybercart.default_api_base().to_string());
                return Ok(Some(Credentials {
                    provider,
                    api_key: validate_api_key_shape(&key)?,
                    api_base: validate_api_base(&base)?,
                    default_model: None,
                    verified: true,
                    updated_at: "env:AUGUST_API_KEY".to_string(),
                    profiles: BTreeMap::new(),
                }));
            }
        }
        LlmProvider::Openai => {
            if let Ok(key) = std::env::var("OPENAI_API_KEY")
                && !key.trim().is_empty()
            {
                let base = std::env::var("OPENAI_BASE_URL")
                    .unwrap_or_else(|_| LlmProvider::Openai.default_api_base().to_string());
                return Ok(Some(Credentials {
                    provider,
                    api_key: validate_api_key_shape(&key)?,
                    api_base: validate_api_base(&base)?,
                    default_model: None,
                    verified: true,
                    updated_at: "env:OPENAI_API_KEY".to_string(),
                    profiles: BTreeMap::new(),
                }));
            }
        }
        LlmProvider::Anthropic => {
            if let Ok(key) = std::env::var("ANTHROPIC_API_KEY")
                && !key.trim().is_empty()
            {
                let base = std::env::var("ANTHROPIC_BASE_URL")
                    .unwrap_or_else(|_| LlmProvider::Anthropic.default_api_base().to_string());
                return Ok(Some(Credentials {
                    provider,
                    api_key: validate_api_key_shape(&key)?,
                    api_base: validate_api_base(&base)?,
                    default_model: None,
                    verified: true,
                    updated_at: "env:ANTHROPIC_API_KEY".to_string(),
                    profiles: BTreeMap::new(),
                }));
            }
        }
        LlmProvider::Openrouter => {
            if let Ok(key) = std::env::var("OPENROUTER_API_KEY")
                && !key.trim().is_empty()
            {
                return Ok(Some(Credentials {
                    provider,
                    api_key: validate_api_key_shape(&key)?,
                    api_base: LlmProvider::Openrouter.default_api_base().to_string(),
                    default_model: None,
                    verified: true,
                    updated_at: "env:OPENROUTER_API_KEY".to_string(),
                    profiles: BTreeMap::new(),
                }));
            }
        }
        LlmProvider::Gemini => {
            if let Ok(key) = std::env::var("GEMINI_API_KEY")
                && !key.trim().is_empty()
            {
                return Ok(Some(Credentials {
                    provider,
                    api_key: validate_api_key_shape(&key)?,
                    api_base: LlmProvider::Gemini.default_api_base().to_string(),
                    default_model: None,
                    verified: true,
                    updated_at: "env:GEMINI_API_KEY".to_string(),
                    profiles: BTreeMap::new(),
                }));
            }
        }
        LlmProvider::Ollama => {
            return Ok(Some(Credentials {
                provider,
                api_key: "ollama-local-no-key".to_string(),
                api_base: ollama_base_from_env()?,
                default_model: None,
                verified: true,
                updated_at: "env:OLLAMA_HOST".to_string(),
                profiles: BTreeMap::new(),
            }));
        }
    }
    Ok(None)
}

pub fn credential_source_label(creds: &Credentials) -> String {
    if let Some(env_var) = creds.updated_at.strip_prefix("env:") {
        format!("env {env_var}")
    } else if creds.updated_at == "environment" {
        format!("env {}", creds.provider.env_var_name())
    } else {
        "august login (credentials.json)".to_string()
    }
}

fn load_stored_credentials(config_dir: &Path) -> Result<Option<Credentials>> {
    let path = config_dir.join("credentials.json");
    if !path.try_exists().context("Cannot inspect credentials path")? {
        return Ok(None);
    }
    let bytes = fs::read(&path).context("Cannot read credentials.json")?;
    ensure!(bytes.len() <= 16_384, "credentials.json exceeds 16 KiB");
    let loaded: Credentials =
        serde_json::from_slice(&bytes).context("Invalid credentials.json format")?;
    if loaded.provider != LlmProvider::Ollama {
        validate_api_key_shape(&loaded.api_key)?;
    }
    validate_api_base(&loaded.api_base)?;
    Ok(Some(loaded))
}

pub fn load_credentials(config_dir: &Path) -> Result<Option<Credentials>> {
    if let Some(env_creds) = load_env_provider_creds(LlmProvider::Cybercart)? {
        return Ok(Some(env_creds));
    }
    load_stored_credentials(config_dir)
}

/// Resolves LLM credentials across explicit `--provider`, `AUGUST_API_KEY`, stored
/// `~/.config/august/credentials.json` from `august login`, and fallback BYOK env vars
/// (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`, `OLLAMA_HOST`).
pub fn resolve_llm_credentials(
    config_dir: &Path,
    provider_override: Option<LlmProvider>,
) -> Result<Option<Credentials>> {
    if let Some(prov) = provider_override {
        if prov != LlmProvider::Ollama
            && let Some(env_c) = load_env_provider_creds(prov)?
        {
            return Ok(Some(env_c));
        }
        if prov == LlmProvider::Ollama
            && std::env::var("OLLAMA_HOST").is_ok_and(|v| !v.trim().is_empty())
        {
            return load_env_provider_creds(LlmProvider::Ollama);
        }
        if let Some(stored) = load_stored_credentials(config_dir)? {
            if stored.provider == prov {
                return Ok(Some(stored));
            }
            if let Some(prof) = stored.profiles.get(prov.as_str()) {
                return Ok(Some(Credentials {
                    provider: prof.provider,
                    api_key: prof.api_key.clone(),
                    api_base: prof.api_base.clone(),
                    default_model: prof.default_model.clone(),
                    verified: prof.verified,
                    updated_at: prof.updated_at.clone(),
                    profiles: stored.profiles.clone(),
                }));
            }
        }
        if prov == LlmProvider::Ollama {
            return load_env_provider_creds(LlmProvider::Ollama);
        }
        bail!(
            "No credentials found for provider '{}'. Set {} or run 'august login --provider {}'.",
            prov.as_str(),
            prov.env_var_name(),
            prov.as_str()
        );
    }

    if let Some(env_c) = load_env_provider_creds(LlmProvider::Cybercart)? {
        return Ok(Some(env_c));
    }
    if let Some(stored) = load_stored_credentials(config_dir)? {
        return Ok(Some(stored));
    }

    for prov in [
        LlmProvider::Openai,
        LlmProvider::Anthropic,
        LlmProvider::Openrouter,
        LlmProvider::Gemini,
    ] {
        if let Some(env_c) = load_env_provider_creds(prov)? {
            return Ok(Some(env_c));
        }
    }
    if std::env::var("OLLAMA_HOST").is_ok_and(|v| !v.trim().is_empty()) {
        return load_env_provider_creds(LlmProvider::Ollama);
    }
    Ok(None)
}

pub fn remove_credentials(config_dir: &Path) -> Result<bool> {
    let path = config_dir.join("credentials.json");
    if !path.try_exists().context("Cannot inspect credentials path")? {
        return Ok(false);
    }
    fs::remove_file(&path).context("Cannot remove credentials.json")?;
    Ok(true)
}

pub fn verify_remote_models(api_base: &str, api_key: &str) -> Result<Vec<String>> {
    verify_provider_models(LlmProvider::Cybercart, api_base, api_key)
}

pub fn verify_provider_models(
    provider: LlmProvider,
    api_base: &str,
    api_key: &str,
) -> Result<Vec<String>> {
    let clean_base = validate_api_base(api_base)?;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Cannot initialize HTTPS client")?;

    // For Ollama, check native `/api/tags` first (stripping `/v1` suffix), falling back to `/v1/models`
    if provider == LlmProvider::Ollama {
        let root_base = clean_base.strip_suffix("/v1").unwrap_or(&clean_base);
        let tags_endpoint = format!("{root_base}/api/tags");
        if let Ok(resp) = client.get(&tags_endpoint).send()
            && resp.status().is_success()
            && let Ok(body) = resp.json::<serde_json::Value>()
        {
            let mut tags = Vec::new();
            if let Some(arr) = body.get("models").and_then(serde_json::Value::as_array) {
                for item in arr {
                    if let Some(name) = item
                        .get("name")
                        .or_else(|| item.get("model"))
                        .and_then(serde_json::Value::as_str)
                    {
                        tags.push(name.to_string());
                    }
                }
            }
            return Ok(tags);
        }
    }

    let endpoint = format!("{clean_base}/models");
    let mut req = client.get(&endpoint);
    if provider == LlmProvider::Anthropic {
        req = req
            .header("x-api-key", api_key.trim())
            .header("anthropic-version", "2023-06-01");
    } else if provider != LlmProvider::Ollama && !api_key.trim().is_empty() {
        req = req.bearer_auth(api_key.trim());
    }

    let response = req
        .send()
        .with_context(|| format!("Cannot reach {} gateway at {endpoint}", provider.label()))?;

    let status = response.status();
    if !status.is_success() {
        bail!(
            "{} gateway rejected credentials with HTTP {}",
            provider.label(),
            status.as_u16()
        );
    }
    let body: serde_json::Value = response
        .json()
        .context("Gateway returned non-JSON models response")?;
    let mut model_ids = Vec::new();
    if let Some(items) = body.get("data").and_then(serde_json::Value::as_array) {
        for item in items {
            if let Some(id) = item.get("id").and_then(serde_json::Value::as_str) {
                model_ids.push(id.to_string());
            }
        }
    }
    Ok(model_ids)
}

fn build_http_client(timeout_secs: u64) -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Cannot initialize HTTPS client")
}

fn extract_api_error(status: reqwest::StatusCode, body: &serde_json::Value) -> String {
    if let Some(msg) = body
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(serde_json::Value::as_str)
    {
        let code = body
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("api_error");
        return format!("HTTP {} ({code}): {msg}", status.as_u16());
    }
    format!("Gateway rejected request with HTTP {}", status.as_u16())
}

pub fn save_pending_auth(config_dir: &Path, pending: &PendingAgentAuth) -> Result<PathBuf> {
    fs::create_dir_all(config_dir).context("Cannot create August config directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(config_dir, fs::Permissions::from_mode(0o700))
            .context("Cannot set 0700 permissions on config directory")?;
    }
    let serialized = serde_json::to_vec_pretty(pending)?;
    let target_path = config_dir.join("pending-auth.json");
    let temp_path = config_dir.join(format!("pending-auth.{}.tmp", std::process::id()));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut temp_file = options
            .open(&temp_path)
            .context("Cannot create temporary pending-auth file")?;
        temp_file.write_all(&serialized)?;
        temp_file.sync_all()?;
    }
    fs::rename(&temp_path, &target_path).context("Cannot finalize pending-auth.json")?;
    Ok(target_path)
}

pub fn load_pending_auth(config_dir: &Path) -> Result<Option<PendingAgentAuth>> {
    let path = config_dir.join("pending-auth.json");
    if !path.try_exists()? {
        return Ok(None);
    }
    let bytes = fs::read(&path)?;
    ensure!(bytes.len() <= 16_384, "pending-auth.json exceeds 16 KiB");
    let loaded: PendingAgentAuth = serde_json::from_slice(&bytes)?;
    Ok(Some(loaded))
}

pub fn remove_pending_auth(config_dir: &Path) -> Result<()> {
    let path = config_dir.join("pending-auth.json");
    if path.try_exists()? {
        let _ = fs::remove_file(&path);
    }
    Ok(())
}

pub fn agent_auth_register(
    api_base: &str,
    email: &str,
    workspace_name: Option<&str>,
    key_label: Option<&str>,
    admin: bool,
    scopes: Option<Vec<String>>,
) -> Result<serde_json::Value> {
    let clean_base = validate_api_base(api_base)?;
    let endpoint = format!("{clean_base}/agent/auth/register");
    let mut payload = serde_json::Map::new();
    payload.insert("email".to_string(), serde_json::Value::String(email.trim().to_string()));
    if let Some(name) = workspace_name {
        payload.insert("workspace_name".to_string(), serde_json::Value::String(name.to_string()));
    }
    if let Some(label) = key_label {
        payload.insert("key_label".to_string(), serde_json::Value::String(label.to_string()));
    }
    if admin {
        payload.insert("key_type".to_string(), serde_json::Value::String("admin".to_string()));
    } else if let Some(list) = scopes {
        payload.insert(
            "scopes".to_string(),
            serde_json::Value::Array(list.into_iter().map(serde_json::Value::String).collect()),
        );
    }

    let client = build_http_client(20)?;
    let response = client
        .post(&endpoint)
        .json(&serde_json::Value::Object(payload))
        .send()
        .with_context(|| format!("Cannot reach {endpoint}"))?;
    let status = response.status();
    let body: serde_json::Value = response
        .json()
        .context("Gateway returned non-JSON response")?;
    if !status.is_success() {
        bail!("{}", extract_api_error(status, &body));
    }
    Ok(body)
}

pub fn agent_auth_verify(
    api_base: &str,
    claim_token: &str,
    code: &str,
    accept_terms: bool,
    terms_version: Option<&str>,
) -> Result<serde_json::Value> {
    let clean_base = validate_api_base(api_base)?;
    let endpoint = format!("{clean_base}/agent/auth/verify");
    let mut payload = serde_json::Map::new();
    payload.insert("claim_token".to_string(), serde_json::Value::String(claim_token.trim().to_string()));
    payload.insert("code".to_string(), serde_json::Value::String(code.trim().to_string()));
    payload.insert("accept_terms".to_string(), serde_json::Value::Bool(accept_terms));
    if let Some(version) = terms_version {
        payload.insert("terms_version".to_string(), serde_json::Value::String(version.to_string()));
    }

    let client = build_http_client(20)?;
    let response = client
        .post(&endpoint)
        .json(&serde_json::Value::Object(payload))
        .send()
        .with_context(|| format!("Cannot reach {endpoint}"))?;
    let status = response.status();
    let body: serde_json::Value = response
        .json()
        .context("Gateway returned non-JSON response")?;
    if !status.is_success() {
        bail!("{}", extract_api_error(status, &body));
    }
    Ok(body)
}

pub fn account_api_request(
    creds: &Credentials,
    method: &str,
    subpath: &str,
    body: Option<serde_json::Value>,
) -> Result<(u16, serde_json::Value, Option<String>)> {
    let clean_base = validate_api_base(&creds.api_base)?;
    let endpoint = if subpath.is_empty() {
        format!("{clean_base}/account")
    } else {
        format!("{clean_base}/account/{subpath}")
    };
    let client = build_http_client(30)?;
    let req = match method {
        "GET" => client.get(&endpoint),
        "POST" => {
            let mut builder = client.post(&endpoint);
            if let Some(json_body) = body {
                builder = builder.json(&json_body);
            }
            builder
        }
        "DELETE" => client.delete(&endpoint),
        other => bail!("Unsupported HTTP method: {other}"),
    };
    let response = req
        .bearer_auth(creds.api_key.trim())
        .send()
        .with_context(|| format!("Cannot reach {endpoint}"))?;
    let status = response.status();
    let www_auth = response
        .headers()
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let parsed: serde_json::Value = response
        .json()
        .context("Gateway returned non-JSON response")?;
    if !status.is_success() && status.as_u16() != 402 {
        bail!("{}", extract_api_error(status, &parsed));
    }
    Ok((status.as_u16(), parsed, www_auth))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_admin_and_standard_keys_and_persists_pending_auth() {
        let admin_key = format!("acrt_admin_{}", "A".repeat(43));
        assert!(validate_api_key_shape(&admin_key).is_ok());
        assert!(redact_key(&admin_key).starts_with("acrt_adm"));

        let dir = std::env::temp_dir().join(format!("august-cli-auth-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let pending = PendingAgentAuth {
            claim_token: "clm_test_token_12345678901234567890".to_string(),
            api_base: DEFAULT_API_BASE.to_string(),
            email: "agent@acme.dev".to_string(),
            terms_version: "cybercart-terms-2026-11-10".to_string(),
            accept_terms: true,
            key_type: "admin".to_string(),
            updated_at: "2026-11-20T00:00:00Z".to_string(),
        };
        save_pending_auth(&dir, &pending).expect("save pending auth");
        let loaded = load_pending_auth(&dir)
            .expect("load pending auth")
            .expect("pending auth exists");
        assert_eq!(loaded.claim_token, pending.claim_token);
        assert_eq!(loaded.key_type, "admin");
        remove_pending_auth(&dir).expect("remove pending auth");
        assert!(load_pending_auth(&dir).expect("load after remove").is_none());

        // Multi-provider credential map preserves earlier logins instead of overwriting them
        save_credentials_ex(
            &dir,
            LlmProvider::Anthropic,
            "sk-ant-test-key-0123456789abcdef",
            "https://api.anthropic.com/v1",
            Some("claude-sonnet-4-20250514".to_string()),
            false,
        )
        .expect("save anthropic");
        save_credentials_ex(
            &dir,
            LlmProvider::Openai,
            "sk-proj-test-key-0123456789abcdef",
            "https://api.openai.com/v1",
            Some("gpt-4o".to_string()),
            false,
        )
        .expect("save openai");

        let stored = load_credentials(&dir).expect("load creds").expect("creds exist");
        assert_eq!(stored.provider, LlmProvider::Openai);
        assert!(stored.profiles.contains_key("anthropic"));
        assert!(stored.profiles.contains_key("openai"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stored_august_login_beats_ambient_gemini_env_key() {
        use std::env;
        use std::time::{SystemTime, UNIX_EPOCH};
        let dir = env::temp_dir().join(format!(
            "august-auth-prec-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        save_credentials_ex(
            &dir,
            LlmProvider::Cybercart,
            "aug_live_test_key_0123456789abcdef",
            "https://api.august.so/v1",
            None,
            true,
        )
        .expect("save august login");

        let prev_gemini = env::var("GEMINI_API_KEY").ok();
        let prev_august = env::var("AUGUST_API_KEY").ok();
        // SAFETY: unit test restores process env immediately after assertions.
        unsafe {
            env::remove_var("AUGUST_API_KEY");
            env::set_var("GEMINI_API_KEY", "AIzaSyTestAmbientGeminiKey0123456789");
        }

        let resolved = resolve_llm_credentials(&dir, None)
            .expect("resolve default")
            .expect("should resolve stored credentials");
        assert_eq!(
            resolved.provider,
            LlmProvider::Cybercart,
            "stored august login must not be silently hijacked by ambient GEMINI_API_KEY"
        );
        assert_eq!(
            credential_source_label(&resolved),
            "august login (credentials.json)"
        );

        let explicit = resolve_llm_credentials(&dir, Some(LlmProvider::Gemini))
            .expect("resolve explicit gemini")
            .expect("should resolve gemini on explicit --provider");
        assert_eq!(explicit.provider, LlmProvider::Gemini);
        assert_eq!(credential_source_label(&explicit), "env GEMINI_API_KEY");

        // SAFETY: restoring previous environment variables.
        unsafe {
            match prev_gemini {
                Some(v) => env::set_var("GEMINI_API_KEY", v),
                None => env::remove_var("GEMINI_API_KEY"),
            }
            if let Some(v) = prev_august {
                env::set_var("AUGUST_API_KEY", v);
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
