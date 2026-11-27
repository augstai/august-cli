use std::{
    fs,
    path::{Component, Path},
};

use serde::{Deserialize, Serialize};

const MAX_CUSTOM_SKILL_BYTES: usize = 32 * 1024;
const MAX_CUSTOM_SKILLS: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttackSkill {
    pub id: String,
    pub name: String,
    pub tags: Vec<String>,
    pub description: String,
    pub guidance: String,
    pub custom: bool,
}

pub fn builtin_skills() -> Vec<AttackSkill> {
    vec![
        AttackSkill {
            id: "api-bola-idor".to_string(),
            name: "API BOLA / IDOR & Multi-Role Authorization".to_string(),
            tags: vec![
                "bola".into(),
                "idor".into(),
                "authz".into(),
                "rbac".into(),
                "api".into(),
                "tenant".into(),
            ],
            description: "Systematic cross-account object access, role-matrix parity, and nested tenant ID checks.".to_string(),
            guidance: "Playbook: API BOLA / IDOR & Sibling RBAC Diffing\n\
                1. Start with [sibling-rbac-outlier] routes (endpoints inside an admin/tenant controller that omit a role or workspace guard present on sibling routes, especially preview, test-connection, export, and detail-by-ID routes).\n\
                2. Check credential-bearing preview/test endpoints: can a non-admin replay a masked placeholder credential with a custom URL/OpenAPI schema to exfiltrate cached plaintext secrets?\n\
                3. Capture a baseline request as the rightful owner (Role B) and record its baseline_tx_id.\n\
                4. Replay the exact object ID with a different low-privilege actor (Role A) and unauthenticated (anon) using perm_matrix_probe or http_probe — check both private/CUSTOM and ARCHIVED object states.\n\
                5. Confirm cross-tenant data actually belongs to the victim (non-empty distinct payload) before calling record_finding with both baseline_tx_id and proof_tx_id."
                .to_string(),
            custom: false,
        },
        AttackSkill {
            id: "injection-sqli-ssrf".to_string(),
            name: "SQLi, NoSQLi, SSTI & SSRF Probes".to_string(),
            tags: vec![
                "sqli".into(),
                "nosqli".into(),
                "ssti".into(),
                "ssrf".into(),
                "injection".into(),
                "search".into(),
                "login".into(),
            ],
            description: "Non-destructive SQL/NoSQL injection, template injection, and SSRF proof methodology.".to_string(),
            guidance: "Playbook: Injection, Read-Only Bypass & SSRF (Non-Destructive)\n\
                1. Target search, filter, sort, login, read-only SQL/NL2SQL validators, and ID query/JSON parameters.\n\
                2. On read-only SQL guards, test PostgreSQL dialect differentials such as EXPLAIN (ANALYZE TRUE) / EXPLAIN (ANALYZE ON), writable CTEs, comments, and stacked statements.\n\
                3. Confirm exploitability with minimal read-only boolean/UNION proof without modifying or dropping data.\n\
                4. For URL/webhook/import/preview parameters, test internal metadata/loopback URL rejection (including IPv4-mapped IPv6, redirects, and DNS rebinding) without exfiltrating live secrets.\n\
                5. Record the exact error baseline_tx_id and confirmed exploit proof_tx_id."
                .to_string(),
            custom: false,
        },
        AttackSkill {
            id: "auth-jwt-oauth".to_string(),
            name: "Authentication, JWT & Session Boundaries".to_string(),
            tags: vec![
                "auth".into(),
                "jwt".into(),
                "oauth".into(),
                "session".into(),
                "login".into(),
                "token".into(),
                "password".into(),
            ],
            description: "Authentication bypass, JWT algorithm/signature flaws, OAuth redirect validation, and session controls.".to_string(),
            guidance: "Playbook: Auth, JWT & OAuth\n\
                1. Inspect login, registration, password-reset, and token endpoints (/rest/user/login, /api/auth/*, /oauth/*).\n\
                2. Test JWT handling: unsigned 'alg: none', weak/tampered claims, expired tokens, and role/email claim mutation.\n\
                3. Check registration & profile update endpoints for mass assignment (setting role: 'admin', isVerified: true, plan: 'enterprise').\n\
                4. Verify OAuth/SSO callback endpoints reject untrusted redirect_uri hosts and missing state.\n\
                5. Check password reset / OTP flows for leaked tokens, predictable codes, or missing rate limits."
                .to_string(),
            custom: false,
        },
        AttackSkill {
            id: "ai-mcp-boundaries".to_string(),
            name: "AI Agent & MCP Tool Authorization".to_string(),
            tags: vec![
                "mcp".into(),
                "ai".into(),
                "agent".into(),
                "llm".into(),
                "prompt".into(),
                "tools".into(),
                "rag".into(),
            ],
            description: "MCP server tool authorization, cross-tenant RAG isolation, and indirect prompt-to-tool-call boundary testing.".to_string(),
            guidance: "Playbook: AI Agent & MCP Boundaries\n\
                1. Probe /.well-known/oauth-protected-resource, /.well-known/mcp, /mcp, and /sse for unauthenticated tool access, missing Host/Origin DNS-rebinding checks, and loopback CORS prefix bugs (e.g. origin.startsWith('http://127.0.0.1') bypassed by http://127.0.0.1.evil.example).\n\
                2. Check read-only tool guards for negative/default-allow predicates (e.g. not self.can_edit()) that allow non-code state-changing or command-executing tools.\n\
                3. Test REST/API-to-MCP wrappers for unencoded path segments (123?/admin, ../admin) escaping allowlisted routes while forwarding server-held credentials.\n\
                4. Verify every write/privileged MCP tool enforces caller tenant & role server-side rather than trusting model-supplied tenant_id/org_id arguments."
                .to_string(),
            custom: false,
        },
        AttackSkill {
            id: "business-payment-logic".to_string(),
            name: "Business Logic, Pricing & Payment Workflows".to_string(),
            tags: vec![
                "payment".into(),
                "billing".into(),
                "checkout".into(),
                "coupon".into(),
                "basket".into(),
                "cart".into(),
                "logic".into(),
            ],
            description: "Negative quantity/price tampering, coupon replay, workflow step skipping, and quota bypass checks.".to_string(),
            guidance: "Playbook: Business & Payment Logic\n\
                1. Test cart/basket/checkout endpoints with negative quantities, zero/fractional prices, or client-supplied totals.\n\
                2. Check coupon/credit/referral endpoints for duplicate redemption or missing server-side idempotency.\n\
                3. Verify multi-step workflows (e.g. approve -> pay -> fulfill) cannot skip payment or approval steps via direct POST to the final endpoint.\n\
                4. Confirm findings on staging/synthetic orders only — never trigger real financial side effects."
                .to_string(),
            custom: false,
        },
        AttackSkill {
            id: "spa-recon".to_string(),
            name: "Two-Layer SPA & Sensitive File Recon".to_string(),
            tags: vec![
                "recon".into(),
                "spa".into(),
                "js".into(),
                "ftp".into(),
                "disclosure".into(),
                "swagger".into(),
                "openapi".into(),
            ],
            description: "Static JS bundle endpoint extraction, well-known file discovery, and sensitive exposure checks.".to_string(),
            guidance: "Playbook: Two-Layer SPA & Exposure Recon\n\
                1. Run spa_recon early to harvest same-origin JS bundles, client routes, API endpoints, parameter hints, and well-known paths (/robots.txt, /openapi.json, /swagger.json, /ftp, /metrics).\n\
                2. Inspect exposed directory listings, backup files (.bak, .md, .kdbx, .env), debug endpoints, and verbose stack traces.\n\
                3. Feed every discovered endpoint into targeted authz, injection, and business-logic probes."
                .to_string(),
            custom: false,
        },
    ]
}

pub fn load_skills(project_root: &Path) -> Vec<AttackSkill> {
    let mut all = builtin_skills();
    let Ok(canonical_root) = project_root.canonicalize() else {
        return all;
    };
    let skills_dir = canonical_root.join(".august-cyber").join("skills");
    let Ok(meta) = fs::symlink_metadata(&skills_dir) else {
        return all;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return all;
    }
    let Ok(entries) = fs::read_dir(&skills_dir) else {
        return all;
    };
    let mut paths: Vec<_> = entries.filter_map(|e| e.ok().map(|i| i.path())).collect();
    paths.sort();

    for path in paths.into_iter().take(MAX_CUSTOM_SKILLS) {
        let Ok(file_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if file_meta.file_type().is_symlink() || !file_meta.is_file() {
            continue;
        }
        if path.extension().and_then(|s| s.to_str()) != Some("md") {
            continue;
        }
        let Ok(canonical_file) = path.canonicalize() else {
            continue;
        };
        if !canonical_file.starts_with(&canonical_root) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&canonical_file) else {
            continue;
        };
        if raw.len() > MAX_CUSTOM_SKILL_BYTES || raw.trim().is_empty() {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("custom")
            .trim()
            .to_ascii_lowercase();
        if stem.is_empty()
            || !Path::new(&stem)
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
        {
            continue;
        }
        let title = raw
            .lines()
            .find_map(|l| l.trim().strip_prefix("# ").map(str::trim))
            .filter(|s| !s.is_empty())
            .unwrap_or(&stem)
            .to_string();
        let desc = raw
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("---"))
            .unwrap_or("Custom operator security playbook")
            .chars()
            .take(180)
            .collect::<String>();
        let id = format!("custom-{stem}");
        if let Some(existing) = all.iter_mut().find(|s| s.id == id) {
            existing.name = title;
            existing.description = desc;
            existing.guidance = raw;
        } else {
            all.push(AttackSkill {
                id,
                name: title,
                tags: vec![stem, "custom".into()],
                description: desc,
                guidance: raw,
                custom: true,
            });
        }
    }
    all
}

pub fn get_skill<'a>(skills: &'a [AttackSkill], id: &str) -> Option<&'a AttackSkill> {
    let needle = id.trim().to_ascii_lowercase();
    skills
        .iter()
        .find(|s| s.id.eq_ignore_ascii_case(&needle) || s.name.eq_ignore_ascii_case(&needle))
}

pub fn select_skills_for_context<'a>(
    skills: &'a [AttackSkill],
    query: &str,
    max: usize,
) -> Vec<&'a AttackSkill> {
    let lower = query.to_ascii_lowercase();
    let mut scored: Vec<(usize, &'a AttackSkill)> = skills
        .iter()
        .map(|s| {
            let mut score = 0usize;
            if lower.contains(&s.id.to_ascii_lowercase()) {
                score += 5;
            }
            for tag in &s.tags {
                if lower.contains(&tag.to_ascii_lowercase()) {
                    score += 2;
                }
            }
            if s.custom {
                score += 1;
            }
            (score, s)
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
    scored
        .into_iter()
        .take(max.max(1))
        .map(|(_, s)| s)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_builtin_and_custom_skills_and_matches_context() {
        let root = std::env::temp_dir().join(format!("august-skills-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join(".august-cyber").join("skills");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("graphql.md"),
            "# GraphQL Depth & Authz\nCheck introspection and nested resolver authz.\n",
        )
        .unwrap();

        let skills = load_skills(&root);
        assert!(skills.len() >= 7);
        assert!(get_skill(&skills, "api-bola-idor").is_some());
        let custom = get_skill(&skills, "custom-graphql").expect("custom skill loaded");
        assert!(custom.custom);
        assert_eq!(custom.name, "GraphQL Depth & Authz");

        let matched = select_skills_for_context(&skills, "test sqli and mcp tools", 2);
        assert_eq!(matched.len(), 2);
        let ids: Vec<&str> = matched.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains(&"injection-sqli-ssrf") || ids.contains(&"ai-mcp-boundaries"));

        let _ = fs::remove_dir_all(&root);
    }
}
