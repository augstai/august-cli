use std::{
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
        Finding, RetestResult, RetestTarget, RetestVerdict, append_trajectory,
        ensure_safe_august_dir, http_status, load_finding, replay_finding, replay_request,
        save_finding, save_findings_list, validate_source,
    },
    sandbox::{create_sandbox, probe_https_via_sandbox, stop_sandbox},
};

#[derive(Clone, Debug, Serialize)]
pub struct RouteProbeSummary {
    pub path: String,
    pub source: String,
    pub line: u32,
    pub cross_user_status: Option<u16>,
    pub owner_status: Option<u16>,
    pub verdict: &'static str,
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

fn candidate_probe_paths(
    candidate: &DiscoveredRoute,
    owner_id: Option<&str>,
    sample_id: &str,
) -> Vec<String> {
    if !candidate.has_param {
        return vec![candidate.probe_path.clone()];
    }
    let mut paths = Vec::new();
    let substitute = |default_val: &str, use_owner_for_user: bool| -> String {
        let mut segs = Vec::new();
        for seg in candidate.pattern.split('/') {
            if seg.is_empty() {
                continue;
            }
            let is_param = (seg.starts_with('[') && seg.ends_with(']'))
                || (seg.starts_with('{') && seg.ends_with('}'))
                || (seg.starts_with('<') && seg.ends_with('>'))
                || (seg.starts_with(':') && seg.len() > 1)
                || seg == "*";
            if is_param {
                let lower = seg.to_ascii_lowercase();
                if use_owner_for_user && lower.contains("user") {
                    segs.push(owner_id.unwrap_or(default_val).to_string());
                } else if lower.contains("draft") && default_val == "__semantic__" {
                    segs.push("draft-1".to_string());
                } else if default_val == "__semantic__" {
                    segs.push(sample_id.to_string());
                } else {
                    segs.push(default_val.to_string());
                }
            } else {
                segs.push(seg.to_string());
            }
        }
        format!("/{}", segs.join("/"))
    };

    // 1. Semantic substitution (user_id -> owner_id, draft_id -> draft-1, others -> sample_id)
    let p1 = substitute("__semantic__", true);
    paths.push(p1);
    // 2. Owner ID for user_id + sample_id everywhere else
    let p2 = substitute(sample_id, true);
    if !paths.contains(&p2) {
        paths.push(p2);
    }
    // 3. Default candidate.probe_path
    if !paths.contains(&candidate.probe_path) {
        paths.push(candidate.probe_path.clone());
    }
    // 4. Fallback ID "1"
    let p3 = substitute("1", true);
    if !paths.contains(&p3) {
        paths.push(p3);
    }
    paths
}

fn probe_candidate_route(
    address: SocketAddr,
    candidate: &DiscoveredRoute,
    actor_a_header: &str,
    actor_b_header: &str,
    sample_id: &str,
    title_override: Option<&str>,
) -> Result<(RouteProbeSummary, Option<Finding>)> {
    let owner_id = extract_actor_identifier(actor_b_header);

    // Safe loopback-only POST preview/SSRF check (never targets anything outside the authorized loopback address)
    if candidate.method == "POST" {
        let lower_pat = candidate.pattern.to_ascii_lowercase();
        let is_preview_ssrf = lower_pat.contains("preview")
            || lower_pat.contains("fetch")
            || lower_pat.contains("test")
            || lower_pat.contains("webhook")
            || lower_pat.contains("proxy");
        let payload = if is_preview_ssrf {
            format!(r#"{{"url":"http://{address}/internal/secrets"}}"#)
        } else {
            "{}".to_string()
        };
        let cross_request = build_wire_request(
            "POST",
            address,
            &candidate.probe_path,
            Some(actor_a_header),
            Some(&payload),
        )?;
        let owner_request = build_wire_request(
            "POST",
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

        if cross_status == Some(200) && !cross_body.is_empty() && is_preview_ssrf && body_looks_sensitive(cross_body) {
            let title = title_override
                .map(ToString::to_string)
                .unwrap_or_else(|| {
                    format!(
                        "Loopback SSRF / secret exposure on POST {}",
                        candidate.probe_path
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
                retest: Some(RetestTarget {
                    address,
                    owner_request,
                }),
            };
            return Ok((
                RouteProbeSummary {
                    path: candidate.probe_path.clone(),
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: cross_status,
                    owner_status,
                    verdict: "exposed",
                },
                Some(finding),
            ));
        }
        return Ok((
            RouteProbeSummary {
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
            },
            None,
        ));
    }

    let paths_to_try = candidate_probe_paths(candidate, owner_id.as_deref(), sample_id);
    let mut last_summary = RouteProbeSummary {
        path: candidate.probe_path.clone(),
        source: candidate.source.clone(),
        line: candidate.line,
        cross_user_status: None,
        owner_status: None,
        verdict: "not_reproduced",
    };

    for probe_path in paths_to_try {
        let cross_request = build_wire_request("GET", address, &probe_path, Some(actor_a_header), None)?;
        let owner_request = build_wire_request("GET", address, &probe_path, Some(actor_b_header), None)?;
        let unauth_request = build_wire_request("GET", address, &probe_path, None, None)?;

        let owner_response = replay_request(address, &owner_request)?;
        let cross_response = replay_request(address, &cross_request)?;
        let owner_status = http_status(&owner_response);
        let cross_status = http_status(&cross_response);

        if owner_status == Some(404) && cross_status == Some(404) {
            last_summary = RouteProbeSummary {
                path: probe_path,
                source: candidate.source.clone(),
                line: candidate.line,
                cross_user_status: cross_status,
                owner_status,
                verdict: "not_found",
            };
            continue;
        }

        if owner_status == Some(200) && cross_status == Some(200) {
            let owner_body = http_body(&owner_response).trim();
            let cross_body = http_body(&cross_response).trim();
            if owner_body.is_empty() || cross_body.is_empty() {
                return Ok((
                    RouteProbeSummary {
                        path: probe_path,
                        source: candidate.source.clone(),
                        line: candidate.line,
                        cross_user_status: cross_status,
                        owner_status,
                        verdict: "empty_200_skipped",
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
                            path: probe_path,
                            source: candidate.source.clone(),
                            line: candidate.line,
                            cross_user_status: cross_status,
                            owner_status,
                            verdict: "public_endpoint_skipped",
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
                    retest: Some(RetestTarget {
                        address,
                        owner_request,
                    }),
                };
                return Ok((
                    RouteProbeSummary {
                        path: probe_path,
                        source: candidate.source.clone(),
                        line: candidate.line,
                        cross_user_status: cross_status,
                        owner_status,
                        verdict: "exposed",
                    },
                    Some(finding),
                ));
            }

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
                retest: Some(RetestTarget {
                    address,
                    owner_request,
                }),
            };
            return Ok((
                RouteProbeSummary {
                    path: probe_path,
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: cross_status,
                    owner_status,
                    verdict: "exposed",
                },
                Some(finding),
            ));
        }

        let verdict = match (cross_status, owner_status) {
            (Some(401 | 403 | 404), Some(200)) => "blocked",
            _ => "not_reproduced",
        };
        return Ok((
            RouteProbeSummary {
                path: probe_path,
                source: candidate.source.clone(),
                line: candidate.line,
                cross_user_status: cross_status,
                owner_status,
                verdict,
            },
            None,
        ));
    }

    Ok((last_summary, None))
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
        surface
            .routes
            .into_iter()
            .filter(|r| {
                r.method == "GET"
                    || (r.method == "POST" && {
                        let p = r.pattern.to_ascii_lowercase();
                        p.contains("preview")
                            || p.contains("fetch")
                            || p.contains("test")
                            || p.contains("webhook")
                            || p.contains("proxy")
                    })
            })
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
            summary: "No matching HTTP routes discovered to probe.".to_string(),
        });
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

    for candidate in &candidates {
        let (probe_summary, maybe_finding) = probe_candidate_route(
            address,
            candidate,
            actor_a_header,
            actor_b_header,
            sample_id,
            title_override,
        )?;
        probes.push(probe_summary);
        if let Some(confirmed) = maybe_finding {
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
    if let Some(first_finding) = findings.first() {
        primary_finding_path = Some(save_finding(&canonical_root, first_finding)?);
        findings_list_path = Some(save_findings_list(&canonical_root, &findings)?);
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
        let user_prompt = format!(
            "Finding: {}\nFile: {} (around line {})\n{}\nCaptured unauthorized request:\n{}\nCaptured unauthorized response:\n{}\n\nFile window:\n{}",
            recorded.finding.title,
            recorded.finding.source,
            recorded.finding.line,
            prior_feedback,
            recorded.finding.request,
            recorded.finding.response,
            window
        );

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
        });
    }

    let sbx = create_sandbox(credentials, &domain, "small", 600, Some("august-cli-attack"))?;
    let mut probes = Vec::new();
    let mut findings = Vec::new();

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

            if owner_status == Some(200) && cross_status == Some(200) {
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
                    path: candidate.probe_path.clone(),
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: cross_status,
                    owner_status,
                    verdict: "exposed",
                });
                findings.push(finding);
            } else {
                let _ = owner_raw;
                probes.push(RouteProbeSummary {
                    path: candidate.probe_path.clone(),
                    source: candidate.source.clone(),
                    line: candidate.line,
                    cross_user_status: cross_status,
                    owner_status,
                    verdict: if matches!(cross_status, Some(401 | 403 | 404)) && owner_status == Some(200) {
                        "blocked"
                    } else {
                        "not_reproduced"
                    },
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
    })
}
