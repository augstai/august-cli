use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context as _, Result};
use serde::Serialize;

const DEFAULT_MAX_SCAN_FILES: usize = 25_000;
const MAX_SOURCE_BYTES: u64 = 512 * 1024;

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
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "e2e",
    "e2e-test",
    "e2e-tests",
    "testutils",
    "test-utils",
    "fixtures",
    "__mocks__",
    "mocks",
    "bench",
    "benchmarks",
    "migrations",
];

fn is_test_source_file(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.starts_with("test_")
        || lower.ends_with("_test.py")
        || lower.ends_with("_test.go")
        || lower.ends_with("_test.rs")
        || lower.ends_with(".d.ts")
        || lower.ends_with(".min.js")
        || lower.ends_with(".min.mjs")
        || lower.ends_with(".bundle.js")
        || lower.ends_with(".worker.js")
        || lower.contains("ort-wasm")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.contains(".e2e.")
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct DiscoveredRoute {
    pub method: String,
    pub pattern: String,
    pub probe_path: String,
    pub framework: &'static str,
    pub source: String,
    pub line: u32,
    pub has_param: bool,
    pub has_auth_hint: bool,
    pub sibling_rbac_outlier: bool,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct RepoSurface {
    pub files_scanned: usize,
    pub truncated: bool,
    pub files_skipped_by_cap: usize,
    pub routes: Vec<DiscoveredRoute>,
    pub rls_tables: Vec<String>,
    pub mcp_tools: Vec<String>,
    pub sink_leads: Vec<String>,
}

fn should_skip_dir(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    IGNORED_DIRS.contains(&lower.as_str())
}

fn collect_repo_files(
    root: &Path,
    current: &Path,
    max_files: usize,
    acc: &mut Vec<PathBuf>,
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
                collect_repo_files(root, &path, max_files, acc, skipped)?;
            }
        } else if meta.is_file() && meta.len() <= MAX_SOURCE_BYTES {
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if is_test_source_file(file_name) {
                continue;
            }
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default();
            if matches!(
                ext,
                "rs" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "py" | "go" | "rb" | "java" | "kt" | "sql"
            ) {
                if acc.len() >= max_files {
                    *skipped += 1;
                } else {
                    acc.push(path);
                }
            }
        }
    }
    Ok(())
}

pub fn changed_files_since(root: &Path, base_ref: &str) -> Result<BTreeSet<String>> {
    let diff_range = format!("{base_ref}...HEAD");
    let output = Command::new("git")
        .args(["diff", "--name-only", &diff_range])
        .current_dir(root)
        .output()
        .or_else(|_| {
            Command::new("git")
                .args(["diff", "--name-only", base_ref])
                .current_dir(root)
                .output()
        })
        .context("Failed executing git diff for --changed-since / --base")?;

    let mut set = BTreeSet::new();
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                set.insert(trimmed.to_string());
            }
        }
    }
    Ok(set)
}

fn is_param_segment(seg: &str) -> bool {
    (seg.starts_with('[') && seg.ends_with(']'))
        || (seg.starts_with('{') && seg.ends_with('}'))
        || (seg.starts_with('<') && seg.ends_with('>'))
        || (seg.starts_with("(?P<") && seg.ends_with(')'))
        || (seg.starts_with(':') && seg.len() > 1)
        || seg == "*"
}

pub fn materialize_probe_path(pattern: &str, sample_id: &str) -> (String, bool) {
    if pattern.starts_with("graphql:") {
        return ("/graphql".to_string(), false);
    }
    if pattern.starts_with("trpc:") {
        let proc = pattern.trim_start_matches("trpc:");
        return (format!("/api/trpc/{proc}"), false);
    }
    let clean = pattern.trim_start_matches('^').trim_end_matches('$');
    let mut segments = Vec::new();
    let mut had_param = false;
    for seg in clean.split('/') {
        if seg.is_empty() {
            continue;
        }
        if is_param_segment(seg) {
            had_param = true;
            segments.push(sample_id.to_string());
        } else if seg.contains('<') && seg.contains('>') {
            had_param = true;
            let mut replaced = String::new();
            let mut rest = seg;
            while let Some(s) = rest.find('<') {
                replaced.push_str(&rest[..s]);
                if let Some(e) = rest[s + 1..].find('>') {
                    replaced.push_str(sample_id);
                    rest = &rest[s + 1 + e + 1..];
                } else {
                    replaced.push_str(&rest[s..]);
                    rest = "";
                    break;
                }
            }
            replaced.push_str(rest);
            segments.push(replaced);
        } else {
            segments.push(seg.to_string());
        }
    }
    if segments.is_empty() {
        ("/".to_string(), had_param)
    } else {
        (format!("/{}", segments.join("/")), had_param)
    }
}

fn normalize_route_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('^').trim_end_matches('$');
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let mut collapsed = with_slash;
    while collapsed.contains("//") {
        collapsed = collapsed.replace("//", "/");
    }
    if collapsed.len() > 1 {
        collapsed.trim_end_matches('/').to_string()
    } else {
        collapsed
    }
}

fn join_prefix(prefix: Option<&str>, raw_path: &str) -> String {
    let clean_raw = normalize_route_path(raw_path);
    let Some(raw_pref) = prefix else {
        return clean_raw;
    };
    let clean_pref = normalize_route_path(raw_pref);
    if clean_pref == "/" {
        return clean_raw;
    }
    if clean_raw == clean_pref || clean_raw.starts_with(&format!("{clean_pref}/")) {
        return clean_raw;
    }
    if clean_raw == "/" {
        clean_pref
    } else {
        format!("{clean_pref}{clean_raw}")
    }
}

fn extract_first_quoted(s: &str) -> Option<String> {
    let mut best: Option<(usize, char)> = None;
    for q in ['"', '\'', '`'] {
        if let Some(pos) = s.find(q)
            && best.is_none_or(|(b, _)| pos < b)
        {
            best = Some((pos, q));
        }
    }
    let (start, q) = best?;
    let after = &s[start + 1..];
    let end = after.find(q)?;
    Some(after[..end].to_string())
}

fn extract_quoted_path(line: &str) -> Option<String> {
    for quote in ['"', '\'', '`'] {
        let mut rest = line;
        while let Some(start) = rest.find(quote) {
            let after = &rest[start + 1..];
            let Some(end) = after.find(quote) else {
                break;
            };
            let candidate = &after[..end];
            if candidate.starts_with('/')
                && !candidate.starts_with("//")
                && candidate.len() <= 160
                && !candidate.chars().any(char::is_whitespace)
                && !candidate.ends_with(".js")
                && !candidate.ends_with(".css")
                && !candidate.ends_with(".png")
                && !candidate.ends_with(".svg")
            {
                return Some(candidate.to_string());
            }
            rest = &after[end + 1..];
        }
    }
    None
}

fn extract_router_prefix(content: &str) -> Option<String> {
    for line in content.lines().take(120) {
        let trimmed = line.trim();
        let has_prefix_key = trimmed.contains("prefix=")
            || trimmed.contains("prefix =")
            || trimmed.contains("url_prefix=")
            || trimmed.contains("url_prefix =")
            || trimmed.contains("prefix:");
        if !has_prefix_key {
            continue;
        }
        if let Some(prefix) = extract_quoted_path(trimmed) {
            let clean = prefix.trim_end_matches('/');
            if !clean.is_empty() && clean.starts_with('/') {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn is_public_or_exempt_from_sibling_outlier(pattern: &str) -> bool {
    let lower = pattern.to_ascii_lowercase();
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
            | "/redoc"
            | "/login"
            | "/logout"
            | "/register"
            | "/signup"
    ) || trimmed.ends_with("/health")
        || trimmed.ends_with("/healthz")
        || trimmed.ends_with("/ping")
        || trimmed.ends_with("/login")
        || trimmed.ends_with("/logout")
        || trimmed.ends_with("/register")
        || trimmed.ends_with("/callback")
        || trimmed.starts_with("/public/")
        || trimmed.contains("/public/")
        || trimmed.contains("/jwks")
        || trimmed.contains("/.well-known/")
        || trimmed.contains("/webhooks/")
        || trimmed.contains("/oauth/")
        || trimmed.contains("form_token")
        || trimmed.contains("trial-apps")
        || trimmed.ends_with("/system-features")
        || trimmed.ends_with("/setup")
        || trimmed.ends_with("/init")
}

fn is_route_boundary_line(trimmed: &str) -> bool {
    trimmed.starts_with("@app.")
        || trimmed.starts_with("@router.")
        || trimmed.starts_with("@bp.")
        || trimmed.starts_with("@api.")
        || trimmed.starts_with("@console_ns.")
        || trimmed.starts_with("@service_api_ns.")
        || trimmed.starts_with("@web_ns.")
        || trimmed.starts_with("@inner_api_ns.")
        || trimmed.starts_with("@Get(")
        || trimmed.starts_with("@Post(")
        || trimmed.starts_with("@Put(")
        || trimmed.starts_with("@Patch(")
        || trimmed.starts_with("@Delete(")
        || trimmed.starts_with("@All(")
        || trimmed.starts_with("@Query(")
        || trimmed.starts_with("@Mutation(")
        || trimmed.starts_with("@Subscription(")
        || trimmed.starts_with("app.get(")
        || trimmed.starts_with("app.post(")
        || trimmed.starts_with("app.put(")
        || trimmed.starts_with("app.patch(")
        || trimmed.starts_with("app.delete(")
        || trimmed.starts_with("router.get(")
        || trimmed.starts_with("router.post(")
        || trimmed.starts_with("router.put(")
        || trimmed.starts_with("router.patch(")
        || trimmed.starts_with("router.delete(")
        || trimmed.starts_with("fastify.get(")
        || trimmed.starts_with("fastify.post(")
        || trimmed.starts_with("server.route(")
        || trimmed.starts_with("this.fastify.")
}

fn has_file_level_router_auth(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    let header: String = content
        .lines()
        .take(120)
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();
    (header.contains("apirouter(") && header.contains("dependencies=["))
        || (header.contains("router.use(")
            && (header.contains("auth") || header.contains("protect") || header.contains("guard")))
        || lower.contains("addhook('prehandler'")
        || lower.contains("addhook(\"prehandler\"")
        || lower.contains("addhook('onrequest'")
        || lower.contains("addhook(\"onrequest\"")
        || lower.contains("entitiesmustbeownedbycurrentproject")
        || lower.contains(".before_request")
        || lower.contains("method_decorators")
        || (lower.contains("securityaccess.") && !lower.contains("securityaccess.public("))
}

fn collect_guarded_config_idents(content: &str) -> BTreeSet<String> {
    let mut idents = BTreeSet::new();
    let lines: Vec<&str> = content.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("export const ")
            .or_else(|| trimmed.strip_prefix("const "));
        if let Some(rest) = rest
            && let Some((name_part, _)) = rest.split_once('=')
        {
            let name = name_part.split(':').next().unwrap_or("").trim();
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                let end = (i + 55).min(lines.len());
                let block = lines[i..end].join("\n").to_ascii_lowercase();
                if (block.contains("securityaccess.") && !block.contains("securityaccess.public("))
                    || block.contains("platformadminonly")
                    || block.contains("prehandler")
                    || block.contains("verifyauth")
                    || block.contains("onrequest")
                {
                    idents.insert(name.to_string());
                }
            }
        }
    }
    idents
}

fn extract_handler_window(lines: &[&str], center_idx: usize) -> String {
    let mut start = center_idx;
    let min_start = center_idx.saturating_sub(35);
    while start > min_start {
        let prev = lines[start - 1].trim();
        if prev.is_empty()
            || prev == "}"
            || prev.starts_with("return ")
            || prev.starts_with("def ")
            || prev.starts_with("async def ")
        {
            break;
        }
        start -= 1;
    }

    let mut end = (center_idx + 1).min(lines.len());
    let max_end = (center_idx + 40).min(lines.len());
    let mut saw_def = false;
    while end < max_end {
        let t = lines[end].trim();
        if end > center_idx + 1 && is_route_boundary_line(t) {
            break;
        }
        if t.starts_with("def ") || t.starts_with("async def ") {
            if saw_def {
                break;
            }
            saw_def = true;
        }
        end += 1;
    }
    lines[start..end].join("\n")
}

fn detect_auth_hint_ex(
    lines: &[&str],
    center_idx: usize,
    file_router_auth: bool,
    class_auth: bool,
    guarded_configs: &BTreeSet<String>,
) -> bool {
    let window = extract_handler_window(lines, center_idx);
    let lower = window.to_ascii_lowercase();

    if lower.contains("securityaccess.public(")
        || lower.contains("publicendpointguard")
        || lower.contains("allowany")
        || lower.contains("@public()")
        || lower.contains("publicprocedure")
    {
        return false;
    }

    if file_router_auth || class_auth {
        return true;
    }

    for ident in guarded_configs {
        if window.contains(ident) {
            return true;
        }
    }

    [
        "authorize",
        "owner_id",
        "user_id ==",
        "userid ===",
        "!= user",
        "forbidden",
        "403",
        "check_owner",
        "require_auth",
        "require_admin",
        "require_user",
        "current_user",
        "current_account_with_tenant",
        "auth.protect",
        "depends(get_verified_user",
        "depends(get_admin_user",
        "depends(get_current_",
        "depends(user_api_key_auth",
        "depends(require_",
        "depends(verify_",
        "depends(get_scim_auth",
        "securityaccess.",
        "prehandler",
        "onrequest",
        "verifyauth(",
        "platformadminonly",
        "login_required",
        "admin_required",
        "is_admin_or_owner_required",
        "edit_permission_required",
        "rbac_permission_required",
        "permission_required",
        "setup_required",
        "account_initialization_required",
        "service_api_account_admission",
        "account_admission",
        "@endpoint(",
        "requirements=",
        "get_preview_app",
        "capability_token",
        "@preauthorize(",
        "@secured(",
        "@rolesallowed(",
        "web_app_auth",
        "validate_app_token",
        "validate_dataset_token",
        "validate_and_get_api_token",
        "api_key_required",
        "token_required",
        "jwt_required",
        "auth_required",
        "cloud_edition_billing_resource_check",
        "allow_permission",
        "permission_classes",
        "workspaceuserpermission",
        "projectmemberpermission",
        "isauthenticated",
        "check_access",
        "has_access",
        "useguards(",
        "jwtauthguard",
        "workspaceauthguard",
        "settingspermissionguard",
        "accesspolicyguard",
        "userauthguard",
        "adminpanelguard",
        "protectedprocedure",
        "protectedprojectprocedure",
        "@roles(",
        "requireadmin",
        "is_admin",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn has_admin_guard_hint(lines: &[&str], center_idx: usize, guarded_configs: &BTreeSet<String>) -> bool {
    let window = extract_handler_window(lines, center_idx);
    let lower = window.to_ascii_lowercase();
    if [
        "require_admin",
        "requireadmin",
        "is_admin",
        "admin_required",
        "is_admin_or_owner_required",
        "platformadminonly",
        "depends(get_admin_user",
        "adminpanelguard",
        "settingspermissionguard",
        "role.admin",
        "role == \"admin\"",
        "role != \"admin\"",
        "role == 'admin'",
        "role != 'admin'",
        "hasrole('admin')",
        "hasrole(\"admin\")",
        "hasauthority('admin')",
    ]
    .iter()
    .any(|n| lower.contains(n))
    {
        return true;
    }
    for ident in guarded_configs {
        if window.contains(ident) && ident.to_ascii_lowercase().contains("admin") {
            return true;
        }
    }
    false
}

fn nextjs_route_from_rel(rel_path: &str) -> Option<&'static str> {
    let normalized = rel_path.replace('\\', "/");
    if (normalized.starts_with("app/") || normalized.contains("/app/"))
        && (normalized.ends_with("/route.ts")
            || normalized.ends_with("/route.js")
            || normalized.ends_with("/route.tsx")
            || normalized.ends_with("/route.jsx"))
    {
        return Some("nextjs_app");
    }
    if normalized.starts_with("pages/api/") || normalized.contains("/pages/api/") {
        return Some("nextjs_pages");
    }
    None
}

fn derive_nextjs_pattern(rel_path: &str) -> String {
    let normalized = rel_path.replace('\\', "/");
    let after_app = if let Some(idx) = normalized.find("/app/") {
        &normalized[idx + 5..]
    } else if let Some(stripped) = normalized.strip_prefix("app/") {
        stripped
    } else if let Some(idx) = normalized.find("/pages/") {
        &normalized[idx + 7..]
    } else if let Some(stripped) = normalized.strip_prefix("pages/") {
        stripped
    } else {
        normalized.as_str()
    };

    let mut parts = Vec::new();
    for seg in after_app.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg.starts_with('(') && seg.ends_with(')') {
            continue;
        }
        if seg.starts_with("route.") || seg.starts_with("index.") {
            continue;
        }
        if let Some(stem) = seg
            .strip_suffix(".ts")
            .or_else(|| seg.strip_suffix(".tsx"))
            .or_else(|| seg.strip_suffix(".js"))
            .or_else(|| seg.strip_suffix(".jsx"))
        {
            parts.push(stem);
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Pass 0: Collect TypeScript string enum & const maps (e.g. `enum ApiPath { Foo = 'rest/foo' }`)
/// so NestJS `@Controller(ApiPath.Foo)` and `` `${ApiPath.Foo}/bar` `` resolve to real mounted paths.
fn build_ts_enum_map(file_contents: &[(String, String)]) -> BTreeMap<String, String> {
    let mut enums: BTreeMap<String, String> = BTreeMap::new();
    for (rel, content) in file_contents {
        if !(rel.ends_with(".ts") || rel.ends_with(".js") || rel.ends_with(".mjs")) {
            continue;
        }
        let lines: Vec<&str> = content.lines().collect();
        let mut active_enum: Option<String> = None;
        for line in &lines {
            let t = line.trim();
            if let Some(rest) = t
                .strip_prefix("export enum ")
                .or_else(|| t.strip_prefix("enum "))
            {
                let name = rest.split([' ', '{']).next().unwrap_or("").trim();
                if !name.is_empty() && t.contains('{') {
                    active_enum = Some(name.to_string());
                }
                continue;
            }
            if active_enum.is_some() && t.starts_with('}') {
                active_enum = None;
                continue;
            }
            if let Some(ref ename) = active_enum
                && let Some((k, v)) = t.split_once('=')
                && let Some(val) = extract_first_quoted(v)
            {
                let key = k.trim();
                if !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    enums.insert(format!("{ename}.{key}"), val);
                }
            }
        }
    }
    enums
}

fn resolve_ts_template_expr(raw: &str, ts_enums: &BTreeMap<String, String>) -> String {
    let mut out = raw.to_string();
    let mut guard = 0;
    while let Some(start) = out.find("${")
        && guard < 8
    {
        guard += 1;
        let rest = &out[start + 2..];
        let Some(end) = rest.find('}') else {
            break;
        };
        let expr = rest[..end].trim();
        let replacement = if let Some(val) = ts_enums.get(expr) {
            val.clone()
        } else if let Some((_, member)) = expr.rsplit_once('.') {
            if member.chars().all(|c| !c.is_ascii_lowercase()) {
                member.to_ascii_lowercase().replace('_', "-")
            } else {
                let mut slug = String::new();
                for (i, ch) in member.chars().enumerate() {
                    if ch.is_uppercase() && i > 0 {
                        slug.push('-');
                    }
                    slug.push(ch.to_ascii_lowercase());
                }
                slug
            }
        } else {
            format!(":{expr}")
        };
        out.replace_range(start..start + 2 + end + 1, &replacement);
    }
    out
}

fn parse_ts_imports(base_dir: &Path, content: &str) -> BTreeMap<String, String> {
    let mut imports = BTreeMap::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if t.starts_with("import ") || t.starts_with("export {") {
            let mut stmt = t.to_string();
            let mut j = i + 1;
            while !stmt.contains(" from ") && !stmt.ends_with(';') && j < lines.len() && j < i + 25 {
                stmt.push(' ');
                stmt.push_str(lines[j].trim());
                j += 1;
            }
            if let Some((_, from_part)) = stmt.split_once(" from ")
                && let Some(spec) = extract_first_quoted(from_part)
            {
                let resolved = resolve_ts_import(base_dir, &spec);
                if let Some(br_start) = stmt.find('{')
                    && let Some(br_end) = stmt[br_start + 1..].find('}')
                {
                    for sym in stmt[br_start + 1..br_start + 1 + br_end].split(',') {
                        let name = sym.split(" as ").last().unwrap_or("").trim();
                        if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                            imports.insert(name.to_string(), resolved.clone());
                        }
                    }
                } else if let Some(rest) = stmt.strip_prefix("import ")
                    && let Some((default_sym, _)) = rest.split_once(" from ")
                {
                    let name = default_sym.trim();
                    if !name.is_empty() && !name.contains(' ') {
                        imports.insert(name.to_string(), resolved);
                    }
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
    imports
}

fn collect_inline_register_scopes(lines: &[&str]) -> Vec<(usize, usize, String)> {
    let mut scopes = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if !line.contains(".register(") {
            continue;
        }
        let header = lines[idx..(idx + 4).min(lines.len())].join(" ");
        let is_inline_cb = header.contains("async (")
            || header.contains("async(")
            || header.contains("=> {")
            || header.contains("function(");
        if !is_inline_cb {
            continue;
        }
        let Some(reg_col) = line.find(".register(") else {
            continue;
        };
        let mut paren_depth: i32 = 0;
        let mut started = false;
        let mut end_idx = idx;
        'scan: for (li, l) in lines.iter().enumerate().skip(idx) {
            let slice = if li == idx { &l[reg_col + ".register".len()..] } else { l };
            for ch in slice.chars() {
                if ch == '(' {
                    paren_depth += 1;
                    started = true;
                } else if ch == ')' {
                    paren_depth -= 1;
                    if started && paren_depth == 0 {
                        end_idx = li;
                        break 'scan;
                    }
                }
            }
        }
        if end_idx > idx {
            let tail_start = end_idx.saturating_sub(3);
            let tail = lines[tail_start..=(end_idx + 1).min(lines.len() - 1)].join(" ");
            if let Some(p_pos) = tail.rfind("prefix")
                && let Some(pref) = extract_first_quoted(&tail[p_pos..])
            {
                let norm = normalize_route_path(&pref);
                if norm != "/" {
                    scopes.push((idx, end_idx, norm));
                }
            }
        }
    }
    scopes
}

/// Pass 1: Build cross-file mount prefix maps for:
/// - Fastify/Express (`register(ctrl, { prefix })` including nested inline scopes & multi-hop chains)
/// - Flask (`Blueprint(..., url_prefix=...)` in package `__init__.py` or blueprint module)
/// - Django (recursive `path("prefix/", include("mod.urls"))` DAG + package `urls/*.py` inheritance)
fn build_mount_prefix_map(file_contents: &[(String, String)]) -> BTreeMap<String, String> {
    let mut ts_edges: Vec<(String, String, String)> = Vec::new(); // (from_stem, to_stem, prefix)
    let mut flask_dir_prefix: BTreeMap<String, String> = BTreeMap::new();
    let mut flask_bp_var_prefix: BTreeMap<String, String> = BTreeMap::new();
    let mut django_edges: Vec<(String, String, String)> = Vec::new(); // (from_mod, to_mod, prefix)
    let mut django_url_files: BTreeSet<String> = BTreeSet::new();

    for (rel, content) in file_contents {
        // 1. TS/JS Fastify `register(ident, { prefix: '/v1/...' })` + nested inline scopes
        if rel.ends_with(".ts") || rel.ends_with(".js") || rel.ends_with(".mjs") {
            let base_dir = Path::new(rel).parent().unwrap_or_else(|| Path::new(""));
            let from_stem = rel
                .trim_end_matches(".ts")
                .trim_end_matches(".js")
                .trim_end_matches(".mjs")
                .to_string();
            let imports = parse_ts_imports(base_dir, content);
            let lines: Vec<&str> = content.lines().collect();
            let inline_scopes = collect_inline_register_scopes(&lines);

            // Track barrel/router maps (`export const FOO_ROUTER_MAP = { [k]: registerBar }`)
            for line in &lines {
                let t = line.trim();
                if t.contains("register") && (t.contains("]:") || t.contains("Router")) {
                    for (sym, target_stem) in &imports {
                        if sym.contains("Router") && t.contains(sym.as_str()) && target_stem != &from_stem {
                            ts_edges.push((from_stem.clone(), target_stem.clone(), "/".to_string()));
                        }
                    }
                }
            }

            for (idx, line) in lines.iter().enumerate() {
                if !line.contains(".register(") && !line.contains("withRoutePrefix(") {
                    continue;
                }
                let enclosing_prefix: String = inline_scopes
                    .iter()
                    .filter(|(s, e, _)| idx > *s && idx < *e)
                    .fold(String::new(), |acc, (_, _, p)| {
                        if acc.is_empty() {
                            p.clone()
                        } else {
                            join_prefix(Some(&acc), p)
                        }
                    });

                let window = lines[idx..(idx + 5).min(lines.len())].join(" ");
                if let Some(reg_pos) = window.find(".register(") {
                    let after = &window[reg_pos + ".register(".len()..];
                    let ident = after
                        .split([',', ')', ' ', '\t', '('])
                        .find(|s| !s.is_empty() && *s != "withRoutePrefix")
                        .unwrap_or("");
                    if let Some(target_stem) = imports.get(ident) {
                        let local_pref = after
                            .find("prefix")
                            .and_then(|p_pos| extract_first_quoted(&after[p_pos..]))
                            .map(|p| normalize_route_path(&p))
                            .unwrap_or_else(|| "/".to_string());
                        let combined = if enclosing_prefix.is_empty() {
                            local_pref
                        } else if local_pref == "/" {
                            enclosing_prefix
                        } else {
                            join_prefix(Some(&enclosing_prefix), &local_pref)
                        };
                        ts_edges.push((from_stem.clone(), target_stem.clone(), combined));
                    }
                }
            }
        }

        // 2. Flask `Blueprint(..., url_prefix="/console/api")` in `__init__.py` or blueprint files
        if rel.ends_with(".py") {
            let lines: Vec<&str> = content.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                if line.contains("Blueprint(") {
                    let window = lines[idx..(idx + 5).min(lines.len())].join(" ");
                    if let Some(up_pos) = window.find("url_prefix")
                        && let Some(pref) = extract_first_quoted(&window[up_pos..])
                    {
                        let norm = normalize_route_path(&pref);
                        if norm != "/" {
                            if let Some((lhs, _)) = line.split_once('=') {
                                let var = lhs.trim();
                                if !var.is_empty()
                                    && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                                {
                                    flask_bp_var_prefix.insert(var.to_string(), norm.clone());
                                }
                            }
                            if let Some(dir) = Path::new(rel).parent() {
                                let dir_str = dir.to_string_lossy().replace('\\', "/");
                                if !dir_str.is_empty() {
                                    flask_dir_prefix.entry(dir_str).or_insert(norm);
                                }
                            }
                        }
                    }
                }
            }

            // 3. Django `path("api/", include("plane.app.urls"))`
            if rel.ends_with("urls.py") || rel.contains("/urls/") {
                let py_mod = rel.trim_end_matches(".py").trim_end_matches("/__init__").to_string();
                django_url_files.insert(py_mod.clone());
                for (idx, line) in lines.iter().enumerate() {
                    if (line.contains("path(") || line.contains("re_path("))
                        && line.contains("include(")
                    {
                        let window = lines[idx..(idx + 4).min(lines.len())].join(" ");
                        if let Some(p_pos) = window.find("path(")
                            && let Some(inc_pos) = window.find("include(")
                        {
                            let p_arg = extract_first_quoted(&window[p_pos + 5..inc_pos]);
                            let m_arg = extract_first_quoted(&window[inc_pos + 8..]);
                            if let (Some(pref), Some(mod_path)) = (p_arg, m_arg) {
                                let mod_rel = mod_path.replace('.', "/");
                                let clean_pref = normalize_route_path(&pref);
                                django_edges.push((py_mod.clone(), mod_rel, clean_pref));
                            }
                        }
                    }
                }
            }
        }
    }

    // Compose multi-hop Fastify prefixes (up to 6 hops, including pass-through `/` edges & `@app/` aliases)
    let mut ts_prefix_by_stem: BTreeMap<String, String> = BTreeMap::new();
    for (_, to, pref) in &ts_edges {
        if pref != "/" {
            ts_prefix_by_stem.entry(to.clone()).or_insert_with(|| pref.clone());
        }
    }
    for _ in 0..6 {
        let snapshot = ts_prefix_by_stem.clone();
        for (from, to, pref) in &ts_edges {
            let from_dir = from.trim_end_matches("/index");
            let from_no_src = from.strip_prefix("src/").unwrap_or(from);
            let from_dir_no_src = from_dir.strip_prefix("src/").unwrap_or(from_dir);
            let parent_pref = snapshot
                .get(from)
                .or_else(|| snapshot.get(from_dir))
                .or_else(|| snapshot.get(from_no_src))
                .or_else(|| snapshot.get(from_dir_no_src));
            if let Some(pp) = parent_pref {
                let composed = if pref == "/" {
                    pp.clone()
                } else {
                    join_prefix(Some(pp), pref)
                };
                if composed != "/" {
                    let should_update = ts_prefix_by_stem
                        .get(to)
                        .is_none_or(|cur| composed.len() > cur.len() && composed.contains(cur.as_str()));
                    if should_update {
                        ts_prefix_by_stem.insert(to.clone(), composed);
                    }
                }
            }
        }
    }

    // Compose multi-hop Django include DAG (up to 4 hops)
    let mut django_prefix_by_mod: BTreeMap<String, String> = BTreeMap::new();
    for (_, to, pref) in &django_edges {
        if pref != "/" {
            django_prefix_by_mod.entry(to.clone()).or_insert_with(|| pref.clone());
        }
    }
    for _ in 0..4 {
        let snapshot = django_prefix_by_mod.clone();
        for (from, to, pref) in &django_edges {
            if let Some(parent_pref) = snapshot.get(from) {
                let composed = join_prefix(Some(parent_pref), pref);
                if composed != "/" {
                    django_prefix_by_mod.insert(to.clone(), composed);
                }
            }
        }
    }

    // Map prefixes onto concrete repo relative file paths
    let mut final_map: BTreeMap<String, String> = BTreeMap::new();
    for (rel, _) in file_contents {
        if rel.ends_with(".ts") || rel.ends_with(".js") || rel.ends_with(".mjs") {
            let stem = rel
                .trim_end_matches(".ts")
                .trim_end_matches(".js")
                .trim_end_matches(".mjs");
            if let Some(pref) = ts_prefix_by_stem.get(stem) {
                final_map.insert(rel.clone(), pref.clone());
            } else {
                for (k, pref) in &ts_prefix_by_stem {
                    if !k.is_empty()
                        && (stem == k
                            || stem.ends_with(&format!("/{k}"))
                            || stem.trim_end_matches("/index") == k)
                    {
                        final_map.insert(rel.clone(), pref.clone());
                        break;
                    }
                }
            }
        } else if rel.ends_with(".py") {
            // Check Django include DAG first (exact match or package directory match, e.g. `plane/app/urls/issue.py` inherits `plane/app/urls`)
            let py_stem = rel.trim_end_matches(".py").trim_end_matches("/__init__");
            let mut matched_django: Option<(usize, String)> = None;
            for (mod_rel, pref) in &django_prefix_by_mod {
                if py_stem == mod_rel
                    || py_stem.ends_with(&format!("/{mod_rel}"))
                    || py_stem.starts_with(&format!("{mod_rel}/"))
                    || py_stem.contains(&format!("/{mod_rel}/"))
                {
                    let specificity = mod_rel.len();
                    if matched_django.as_ref().is_none_or(|(best, _)| specificity > *best) {
                        matched_django = Some((specificity, pref.clone()));
                    }
                }
            }
            if let Some((_, pref)) = matched_django {
                final_map.insert(rel.clone(), pref);
                continue;
            }

            // Check Flask package Blueprint directory prefix (longest ancestor directory match)
            let mut best_flask: Option<(usize, String)> = None;
            for (dir_rel, pref) in &flask_dir_prefix {
                if rel.starts_with(&format!("{dir_rel}/")) {
                    let specificity = dir_rel.len();
                    if best_flask.as_ref().is_none_or(|(best, _)| specificity > *best) {
                        best_flask = Some((specificity, pref.clone()));
                    }
                }
            }
            if let Some((_, pref)) = best_flask {
                final_map.insert(rel.clone(), pref);
            }
        }
    }
    let _ = flask_bp_var_prefix;
    final_map
}

fn resolve_ts_import(base_dir: &Path, spec: &str) -> String {
    let clean = spec
        .trim_end_matches(".js")
        .trim_end_matches(".ts")
        .trim_end_matches(".mjs");
    if let Some(aliased) = clean
        .strip_prefix("@app/")
        .or_else(|| clean.strip_prefix("@/"))
        .or_else(|| clean.strip_prefix("~/"))
    {
        return aliased.trim_start_matches('/').to_string();
    }
    if clean.starts_with('.') {
        let mut parts: Vec<String> = base_dir
            .to_string_lossy()
            .replace('\\', "/")
            .split('/')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        for seg in clean.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other.to_string()),
            }
        }
        parts.join("/")
    } else {
        clean.to_string()
    }
}

fn parse_flask_methods_list(snippet: &str) -> Vec<String> {
    let Some(m_pos) = snippet.find("methods") else {
        return Vec::new();
    };
    let after = &snippet[m_pos..];
    let Some(open) = after.find(['[', '(']) else {
        return Vec::new();
    };
    let rest = &after[open + 1..];
    let Some(close) = rest.find([']', ')']) else {
        return Vec::new();
    };
    let inside = &rest[..close];
    let mut methods = Vec::new();
    for m in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] {
        if inside.to_ascii_uppercase().contains(m) {
            methods.push(m.to_string());
        }
    }
    methods
}

fn collect_python_class_http_methods(lines: &[&str]) -> BTreeMap<String, Vec<(String, usize)>> {
    let mut map: BTreeMap<String, Vec<(String, usize)>> = BTreeMap::new();
    let mut current_class: Option<(String, usize)> = None;
    for (idx, line) in lines.iter().enumerate() {
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if indent == 0 && trimmed.starts_with("class ") {
            let name = trimmed["class ".len()..]
                .split(['(', ':'])
                .next()
                .unwrap_or("")
                .trim();
            if !name.is_empty() {
                current_class = Some((name.to_string(), indent));
                map.entry(name.to_string()).or_default();
            }
            continue;
        }
        if indent == 0 && !trimmed.starts_with('@') {
            current_class = None;
            continue;
        }
        if let Some((ref cls_name, cls_indent)) = current_class
            && indent > cls_indent
            && (trimmed.starts_with("def ") || trimmed.starts_with("async def "))
        {
            let rest = trimmed
                .strip_prefix("async def ")
                .or_else(|| trimmed.strip_prefix("def "))
                .unwrap_or("");
            let fn_name = rest.split('(').next().unwrap_or("").trim();
            if matches!(fn_name, "get" | "post" | "put" | "patch" | "delete") {
                map.entry(cls_name.clone())
                    .or_default()
                    .push((fn_name.to_ascii_uppercase(), idx));
            }
        }
    }
    map
}

fn extract_nestjs_decorator_arg(
    line: &str,
    decorator: &str,
    ts_enums: &BTreeMap<String, String>,
) -> Option<String> {
    let pos = line.find(decorator)?;
    let after = &line[pos + decorator.len()..];
    let close = after.find(')').unwrap_or(after.len());
    let arg = after[..close].trim();
    if arg.is_empty() {
        return Some("/".to_string());
    }
    if let Some(q) = extract_first_quoted(arg) {
        return Some(resolve_ts_template_expr(&q, ts_enums));
    }
    if let Some(val) = ts_enums.get(arg) {
        return Some(val.clone());
    }
    if let Some(last_seg) = arg.rsplit('.').next() {
        let clean = last_seg.trim();
        if !clean.is_empty() && clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            let slug = if clean.chars().all(|c| !c.is_ascii_lowercase()) {
                clean.to_ascii_lowercase().replace('_', "-")
            } else {
                let mut s = String::new();
                for (i, ch) in clean.chars().enumerate() {
                    if ch.is_uppercase() && i > 0 {
                        s.push('-');
                    }
                    s.push(ch.to_ascii_lowercase());
                }
                s
            };
            return Some(format!("/{slug}"));
        }
    }
    Some("/".to_string())
}

fn extract_django_as_view_methods(snippet: &str) -> Vec<String> {
    let Some(av) = snippet.find(".as_view(") else {
        return Vec::new();
    };
    let after = &snippet[av + ".as_view(".len()..];
    let Some(brace_start) = after.find('{') else {
        return Vec::new();
    };
    let rest = &after[brace_start + 1..];
    let Some(brace_end) = rest.find('}') else {
        return Vec::new();
    };
    let dict_body = &rest[..brace_end];
    let mut methods = Vec::new();
    for (needle, meth) in [
        ("\"get\"", "GET"),
        ("'get'", "GET"),
        ("\"post\"", "POST"),
        ("'post'", "POST"),
        ("\"put\"", "PUT"),
        ("'put'", "PUT"),
        ("\"patch\"", "PATCH"),
        ("'patch'", "PATCH"),
        ("\"delete\"", "DELETE"),
        ("'delete'", "DELETE"),
    ] {
        if dict_body.to_ascii_lowercase().contains(needle) {
            methods.push(meth.to_string());
        }
    }
    methods
}

fn is_valid_mcp_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "inputSchema"
        && name != "input_schema"
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
}

fn find_mcp_call_start(line: &str) -> Option<&str> {
    for marker in [
        ".registerTool(",
        ".registerAppTool(",
        ".addTool(",
        ".tool(",
    ] {
        if let Some(pos) = line.find(marker) {
            let receiver = line[..pos].trim();
            let lower_recv = receiver.to_ascii_lowercase();
            if lower_recv.ends_with("console")
                || lower_recv.ends_with("logger")
                || lower_recv.ends_with("expect")
                || lower_recv.ends_with("assert")
            {
                continue;
            }
            return Some(&line[pos + marker.len()..]);
        }
    }
    None
}

fn extract_mcp_tools(rel_path: &str, lines: &[&str], out: &mut Vec<String>) {
    let lower_rel = rel_path.to_ascii_lowercase();
    let full_lower = lines.join("\n").to_ascii_lowercase();
    let is_mcp_file = lower_rel.contains("mcp")
        || lower_rel.contains("tool")
        || full_lower.contains("@modelcontextprotocol")
        || full_lower.contains("listtoolsrequestschema")
        || full_lower.contains("calltoolrequestschema")
        || full_lower.contains("mcpserver")
        || full_lower.contains("fastmcp")
        || full_lower.contains("registertool(");

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut push_tool = |line_no: usize, name: &str| {
        if is_valid_mcp_tool_name(name) && seen.insert(name.to_string()) {
            out.push(format!("{rel_path}:{line_no}: {name}"));
        }
    };

    let mut in_block_comment = false;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*') {
            continue;
        }

        if let Some(after_call) = find_mcp_call_start(trimmed) {
            if let Some(name) = extract_first_quoted(after_call) {
                push_tool(idx + 1, &name);
                continue;
            }
            // Multi-line registration: e.g. mcpServer.tool(\n  "my_tool", ...
            for next in lines.iter().skip(idx + 1).take(3) {
                let nt = next.trim();
                if nt.is_empty() || nt.starts_with("//") || nt.starts_with('*') {
                    continue;
                }
                if let Some(name) = extract_first_quoted(nt) {
                    push_tool(idx + 1, &name);
                }
                break;
            }
            continue;
        }

        if trimmed.starts_with("@mcp.tool") || trimmed.starts_with("@server.tool") {
            for next in lines.iter().skip(idx + 1).take(4) {
                let nt = next.trim();
                if let Some(rest) = nt.strip_prefix("async def ").or_else(|| nt.strip_prefix("def ")) {
                    let fn_name = rest.split('(').next().unwrap_or("").trim();
                    push_tool(idx + 1, fn_name);
                    break;
                }
            }
            continue;
        }

        let after_name_opt = if trimmed.starts_with("name:") || trimmed.contains(" name:") {
            trimmed.split("name:").nth(1)
        } else if trimmed.starts_with("\"name\":") || trimmed.contains("\"name\":") {
            trimmed.split("\"name\":").nth(1)
        } else {
            None
        };

        if let Some(after_name) = after_name_opt
            && !trimmed.contains("inputSchema")
            && !trimmed.contains("input_schema")
        {
            let window = lines[idx..(idx + 16).min(lines.len())]
                .iter()
                .filter(|l| {
                    let lt = l.trim();
                    !lt.starts_with("//") && !lt.starts_with('*')
                })
                .copied()
                .collect::<Vec<_>>()
                .join(" ");
            let has_explicit_schema = window.contains("inputSchema") || window.contains("input_schema");
            let has_mcp_tool_shape = is_mcp_file
                && window.contains("description")
                && (window.contains("parameters")
                    || window.contains("schema")
                    || window.contains("z.object(")
                    || window.contains("handler")
                    || window.contains("execute"));
            if has_explicit_schema || has_mcp_tool_shape {
                if let Some(q) = extract_first_quoted(after_name) {
                    push_tool(idx + 1, &q);
                } else {
                    let tok = after_name.trim().trim_end_matches(',').trim();
                    if tok.starts_with("TOOL_NAMES.") {
                        let short = tok.trim_start_matches("TOOL_NAMES.");
                        push_tool(idx + 1, short);
                    }
                }
            }
        }
    }
}

fn inspect_sink_leads(rel_path: &str, content: &str, lines: &[&str], surface: &mut RepoSurface) {
    let file_has_url_encoding = content.contains("encodeURIComponent")
        || content.contains("path_segment(")
        || content.contains("urllib.parse.quote")
        || content.contains("url.PathEscape");
    let lower_rel = rel_path.to_ascii_lowercase();
    let is_noise_file = lower_rel.contains("prompt")
        || lower_rel.contains("template")
        || lower_rel.contains("email-sender")
        || lower_rel.contains("cache")
        || lower_rel.contains("domain-helper")
        || lower_rel.contains("element-marker")
        || lower_rel.contains("is-metadata-rest")
        || lower_rel.contains("locales/")
        || lower_rel.contains("/i18n/")
        || lower_rel.contains("testutils");
    if is_noise_file {
        return;
    }

    for (idx, line) in lines.iter().enumerate() {
        if surface.sink_leads.len() >= 40 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*') {
            continue;
        }
        let lower_trimmed = trimmed.to_ascii_lowercase();

        // 1. CORS prefix bypass: strictly require CORS/Origin header validation context
        if lower_trimmed.contains("origin.startswith(")
            || (lower_trimmed.contains("startswith(")
                && (lower_trimmed.contains("127.0.0.1") || lower_trimmed.contains("localhost"))
                && !lower_trimmed.contains("url.startswith")
                && !lower_trimmed.contains("path.startswith")
                && !lower_trimmed.contains("pathname.startswith")
                && {
                    let s = idx.saturating_sub(6);
                    let e = (idx + 6).min(lines.len());
                    let ctx = lines[s..e].join(" ").to_ascii_lowercase();
                    ctx.contains("cors")
                        || ctx.contains("access-control-allow-origin")
                        || ctx.contains("allowedorigin")
                        || ctx.contains("headers.origin")
                        || ctx.contains("req.headers['origin']")
                })
        {
            surface.sink_leads.push(format!(
                "{rel_path}:{}: [cors-prefix-bypass] Loopback/CORS origin matched with startsWith()",
                idx + 1
            ));
        } else if lower_trimmed.contains("not self.can_edit()")
            || lower_trimmed.contains("!this.canedit()")
        {
            surface.sink_leads.push(format!(
                "{rel_path}:{}: [negative-readonly-guard] Read-only check uses negative can_edit() predicate",
                idx + 1
            ));
        } else if trimmed.contains("(\"ANALYZE\", \"ANALYSE\")")
            || trimmed.contains("('ANALYZE', 'ANALYSE')")
        {
            surface.sink_leads.push(format!(
                "{rel_path}:{}: [explain-analyze-parser] Exact ANALYZE token match may miss EXPLAIN (ANALYZE TRUE)",
                idx + 1
            ));
        } else if !file_has_url_encoding
            && (trimmed.contains("/api/") || trimmed.contains("/v2/"))
            && ((trimmed.contains("f\"") && trimmed.contains("/{"))
                || (trimmed.contains("f'") && trimmed.contains("/{"))
                || (trimmed.contains('`') && trimmed.contains("/${")))
            && !lower_trimmed.contains("path.join")
            && !lower_trimmed.contains("readfile")
            && !lower_trimmed.contains("cache")
            && !lower_trimmed.contains("tenant_id")
            && !lower_trimmed.contains("workspace_id")
            && !lower_trimmed.contains("app_id")
            && !lower_trimmed.contains("dataset_id")
            && !lower_trimmed.contains("provider")
            && !lower_trimmed.contains("base_url")
            && {
                let s = idx.saturating_sub(2);
                let e = (idx + 3).min(lines.len());
                let ctx = lines[s..e].join(" ").to_ascii_lowercase();
                ctx.contains("requests.")
                    || ctx.contains("httpx.")
                    || ctx.contains("axios.")
                    || ctx.contains("fetch(")
            }
        {
            surface.sink_leads.push(format!(
                "{rel_path}:{}: [unencoded-url-path] Outbound HTTP API path segment without URL encoding",
                idx + 1
            ));
        } else if lower_trimmed.contains("callback")
            && (lower_trimmed.contains("@get(")
                || lower_trimmed.contains("route(")
                || lower_trimmed.contains("url:"))
        {
            let e = (idx + 40).min(lines.len());
            let ctx = lines[idx..e].join("\n").to_ascii_lowercase();
            let is_public_oauth = ctx.contains("state")
                && ctx.contains("code")
                && (ctx.contains("publicendpointguard")
                    || ctx.contains("securityaccess.public")
                    || ctx.contains("claim")
                    || ctx.contains("oauth_callback"));
            let binds_browser_session = ctx.contains("sessioncookie")
                || ctx.contains("session_token")
                || ctx.contains("resolvesession")
                || ctx.contains("req.session")
                || ctx.contains("req.cookies")
                || ctx.contains("request.cookies")
                || ctx.contains("state_cookie")
                || ctx.contains("state_key")
                || ctx.contains("verifystate")
                || ctx.contains("verify_state")
                || ctx.contains("jwt.verify")
                || ctx.contains("jwtservice")
                || ctx.contains("jws")
                || ctx.contains("hmac")
                || ctx.contains("timingsafeequal")
                || ctx.contains("signstate")
                || content.to_ascii_lowercase().contains("jwtwrapper")
                || content.to_ascii_lowercase().contains("verifyoauthstate");
            if is_public_oauth && !binds_browser_session {
                surface.sink_leads.push(format!(
                    "{rel_path}:{}: [oauth-callback-csrf] Public OAuth callback consumes state without browser-session binding",
                    idx + 1
                ));
            }
        }
    }
}

fn parse_fastify_object_route(
    lines: &[&str],
    idx: usize,
) -> Option<(Vec<String>, String, usize)> {
    let end = (idx + 24).min(lines.len());
    let block = lines[idx..end].join("\n");
    let mut url: Option<String> = None;
    let mut methods: Vec<String> = Vec::new();
    for line in &lines[idx..end] {
        let t = line.trim();
        if url.is_none()
            && (t.starts_with("url:") || t.starts_with("path:"))
            && let Some(q) = extract_first_quoted(t)
        {
            url = Some(q);
        }
        if methods.is_empty() && t.starts_with("method:") {
            let after = &t["method:".len()..];
            let upper = after.to_ascii_uppercase();
            for m in ["GET", "POST", "PUT", "PATCH", "DELETE", "ALL", "HEAD"] {
                if upper.contains(&format!("\"{m}\"")) || upper.contains(&format!("'{m}'")) {
                    methods.push(m.to_string());
                }
            }
        }
        if t.starts_with("handler:") {
            break;
        }
    }
    let _ = block;
    let u = url?;
    if methods.is_empty() {
        methods.push("GET".to_string());
    }
    Some((methods, u, idx + 1))
}

fn inspect_go_file(
    rel_path: &str,
    lines: &[&str],
    sample_id: &str,
    file_router_auth: bool,
    guarded_configs: &BTreeSet<String>,
    surface: &mut RepoSurface,
) {
    // Track Gin `api := r.Group("/api/v1")` and Chi `c.Route("/chi/v1", func(cr chi.Router) { ... })`
    let mut group_prefixes: BTreeMap<String, String> = BTreeMap::new();
    let mut active_chi_var: Option<(String, String)> = None;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if trimmed.contains(".Group(")
            && let Some((lhs, rhs)) = trimmed.split_once(":=")
            && let Some(pref) = extract_first_quoted(rhs)
        {
            let var = lhs.trim().to_string();
            let base_var = rhs.split('.').next().unwrap_or("").trim();
            let full = join_prefix(group_prefixes.get(base_var).map(String::as_str), &pref);
            group_prefixes.insert(var, full);
            continue;
        }
        if trimmed.contains(".Route(")
            && trimmed.contains("func(")
            && let Some(pref) = extract_first_quoted(trimmed)
        {
            if let Some(fpos) = trimmed.find("func(") {
                let after = &trimmed[fpos + 5..];
                let param_var = after
                    .split([' ', ','])
                    .find(|s| !s.is_empty())
                    .unwrap_or("")
                    .trim();
                if !param_var.is_empty() {
                    active_chi_var = Some((param_var.to_string(), normalize_route_path(&pref)));
                }
            }
            continue;
        }
        if trimmed == "})" {
            active_chi_var = None;
            continue;
        }

        for (needle, method, fw) in [
            (".GET(", "GET", "go_gin"),
            (".POST(", "POST", "go_gin"),
            (".PUT(", "PUT", "go_gin"),
            (".PATCH(", "PATCH", "go_gin"),
            (".DELETE(", "DELETE", "go_gin"),
            (".Get(", "GET", "go_chi"),
            (".Post(", "POST", "go_chi"),
            (".Put(", "PUT", "go_chi"),
            (".Patch(", "PATCH", "go_chi"),
            (".Delete(", "DELETE", "go_chi"),
            ("HandleFunc(", "GET", "go_http"),
        ] {
            if let Some(pos) = trimmed.find(needle)
                && let Some(raw_path) = extract_quoted_path(&trimmed[pos..])
            {
                let recv = trimmed[..pos].trim();
                let prefix = group_prefixes.get(recv).map(String::as_str).or_else(|| {
                    active_chi_var
                        .as_ref()
                        .and_then(|(v, p)| (v == recv).then_some(p.as_str()))
                });
                let full_pattern = join_prefix(prefix, &raw_path);
                let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);
                surface.routes.push(DiscoveredRoute {
                    method: method.to_string(),
                    pattern: full_pattern,
                    probe_path,
                    framework: fw,
                    source: rel_path.to_string(),
                    line: (idx + 1) as u32,
                    has_param,
                    has_auth_hint: detect_auth_hint_ex(lines, idx, file_router_auth, false, guarded_configs),
                    sibling_rbac_outlier: false,
                });
                break;
            }
        }
    }
}

fn inspect_rust_file(
    rel_path: &str,
    content: &str,
    lines: &[&str],
    sample_id: &str,
    file_router_auth: bool,
    guarded_configs: &BTreeSet<String>,
    surface: &mut RepoSurface,
) {
    // Pass 1: collect `.nest("/api/v1", users_router())` function prefixes inside the file
    let mut fn_nest_prefix: BTreeMap<String, String> = BTreeMap::new();
    let mut rest = content;
    while let Some(npos) = rest.find(".nest(") {
        let after = &rest[npos + ".nest(".len()..];
        let close = after.find(')').unwrap_or(after.len());
        let args = &after[..close];
        if let Some((first, second)) = args.split_once(',')
            && let Some(pref) = extract_first_quoted(first)
        {
            let target_fn = second
                .trim()
                .split('(')
                .next()
                .unwrap_or("")
                .trim();
            if !target_fn.is_empty()
                && target_fn.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                fn_nest_prefix.insert(target_fn.to_string(), normalize_route_path(&pref));
            }
        }
        rest = &after[close.min(after.len())..];
    }

    let mut current_fn: Option<String> = None;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some(fpos) = trimmed.find("fn ")
            && (fpos == 0 || trimmed.starts_with("pub ") || trimmed.starts_with("async "))
        {
            let after_fn = &trimmed[fpos + 3..];
            let fname = after_fn.split(['(', '<', ' ']).next().unwrap_or("").trim();
            if !fname.is_empty() {
                current_fn = Some(fname.to_string());
            }
        }
        let fn_prefix = current_fn
            .as_deref()
            .and_then(|f| fn_nest_prefix.get(f))
            .map(String::as_str);

        // Axum `.route("/path", get(h).post(h2))` — scope strictly to this `.route(...)` call
        if let Some(rpos) = trimmed.find(".route(")
            && let Some(raw_path) = extract_quoted_path(&trimmed[rpos..])
        {
            let tail = &trimmed[rpos + ".route(".len()..];
            let open_cnt = tail.bytes().filter(|&b| b == b'(').count() + 1;
            let close_cnt = tail.bytes().filter(|&b| b == b')').count();
            let window = if close_cnt >= open_cnt {
                tail.to_string()
            } else {
                lines[idx..(idx + 3).min(lines.len())].join(" ")
            };
            let mut methods = Vec::new();
            for (pat, m) in [
                ("get(", "GET"),
                ("post(", "POST"),
                ("put(", "PUT"),
                ("patch(", "PATCH"),
                ("delete(", "DELETE"),
            ] {
                if window.contains(pat) {
                    methods.push(m.to_string());
                }
            }
            if methods.is_empty() {
                methods.push("GET".to_string());
            }
            let full_pattern = join_prefix(fn_prefix, &raw_path);
            let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);
            let auth = detect_auth_hint_ex(lines, idx, file_router_auth, false, guarded_configs);
            for method in methods {
                surface.routes.push(DiscoveredRoute {
                    method,
                    pattern: full_pattern.clone(),
                    probe_path: probe_path.clone(),
                    framework: "rust_axum",
                    source: rel_path.to_string(),
                    line: (idx + 1) as u32,
                    has_param,
                    has_auth_hint: auth,
                    sibling_rbac_outlier: false,
                });
            }
            continue;
        }

        // Actix / Rocket attributes
        for (needle, method) in [
            ("#[get(", "GET"),
            ("#[post(", "POST"),
            ("#[put(", "PUT"),
            ("#[patch(", "PATCH"),
            ("#[delete(", "DELETE"),
        ] {
            if trimmed.contains(needle)
                && let Some(raw_path) = extract_quoted_path(trimmed)
            {
                let full_pattern = join_prefix(fn_prefix, &raw_path);
                let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);
                surface.routes.push(DiscoveredRoute {
                    method: method.to_string(),
                    pattern: full_pattern,
                    probe_path,
                    framework: "rust_attr",
                    source: rel_path.to_string(),
                    line: (idx + 1) as u32,
                    has_param,
                    has_auth_hint: detect_auth_hint_ex(lines, idx, file_router_auth, false, guarded_configs),
                    sibling_rbac_outlier: false,
                });
                break;
            }
        }

        // Raw Rust loopback HTTP path matchers
        if (trimmed.contains("strip_prefix(\"/")
            || trimmed.contains("starts_with(\"/")
            || trimmed.contains("path == \"/"))
            && let Some(raw_path) = extract_quoted_path(trimmed)
        {
            let normalized_pattern = if raw_path.ends_with('/') && raw_path.len() > 1 {
                format!("{raw_path}:id")
            } else {
                raw_path
            };
            let (probe_path, has_param) = materialize_probe_path(&normalized_pattern, sample_id);
            surface.routes.push(DiscoveredRoute {
                method: "GET".to_string(),
                pattern: normalized_pattern,
                probe_path,
                framework: "rust_http",
                source: rel_path.to_string(),
                line: (idx + 1) as u32,
                has_param,
                has_auth_hint: detect_auth_hint_ex(lines, idx, file_router_auth, false, guarded_configs),
                sibling_rbac_outlier: false,
            });
        }
    }
}

fn inspect_trpc_file(
    rel_path: &str,
    content: &str,
    lines: &[&str],
    surface: &mut RepoSurface,
) {
    if !(content.contains("createTRPCRouter(")
        || content.contains("protectedProcedure")
        || content.contains("publicProcedure")
        || content.contains("protectedProjectProcedure"))
    {
        return;
    }
    let router_name = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("router");

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || !trimmed.contains(':') {
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let proc_name = lhs.trim();
        if proc_name.is_empty()
            || !proc_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        // Walk lines for this procedure only until the next procedure declaration or closing `})`
        let mut proc_lines = vec![rhs];
        for next in lines.iter().skip(idx + 1).take(12) {
            let nt = next.trim();
            if nt.starts_with("})") || nt == "}" {
                break;
            }
            if let Some((nlhs, nrhs)) = nt.split_once(':') {
                let nkey = nlhs.trim();
                if !nkey.is_empty()
                    && nkey.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && nrhs.contains("Procedure")
                {
                    break;
                }
            }
            proc_lines.push(nt);
        }
        let window = proc_lines.join(" ");
        let has_proc = rhs.contains("Procedure") || window.contains("Procedure");
        if !has_proc {
            continue;
        }
        let method = if window.contains(".mutation(") {
            "MUTATION"
        } else if window.contains(".query(") {
            "QUERY"
        } else {
            continue;
        };
        let lower_rhs = window.to_ascii_lowercase();
        let has_auth = !lower_rhs.contains("publicprocedure")
            && (lower_rhs.contains("protected")
                || lower_rhs.contains("authed")
                || lower_rhs.contains("admin"));
        let pattern = format!("trpc:{router_name}.{proc_name}");
        let (probe_path, has_param) = materialize_probe_path(&pattern, "2002");
        surface.routes.push(DiscoveredRoute {
            method: method.to_string(),
            pattern,
            probe_path,
            framework: "trpc",
            source: rel_path.to_string(),
            line: (idx + 1) as u32,
            has_param,
            has_auth_hint: has_auth,
            sibling_rbac_outlier: false,
        });
    }
}

fn singularize_rails_resource(name: &str) -> String {
    if let Some(stem) = name.strip_suffix("ies") {
        format!("{stem}y")
    } else if let Some(stem) = name.strip_suffix('s')
        && !name.ends_with("ss")
    {
        stem.to_string()
    } else {
        name.to_string()
    }
}

fn inspect_rails_routes(rel_path: &str, lines: &[&str], sample_id: &str, surface: &mut RepoSurface) {
    // Track nested `namespace :api do`, `scope '/v1' do`, `resources :users do` blocks
    let mut scope_stack: Vec<Option<String>> = Vec::new();
    let current_prefix = |stack: &[Option<String>]| -> String {
        let mut p = String::new();
        for seg in stack.iter().flatten() {
            if p.is_empty() {
                p = normalize_route_path(seg);
            } else {
                p = join_prefix(Some(&p), seg);
            }
        }
        p
    };

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t == "end" {
            scope_stack.pop();
            continue;
        }
        if t.contains(".routes.draw do") {
            scope_stack.push(None);
            continue;
        }

        if let Some(rest) = t.strip_prefix("namespace ") {
            let seg = rest
                .split([' ', ',', '\t'])
                .next()
                .unwrap_or("")
                .trim_start_matches(':')
                .trim_matches(['\'', '"']);
            if t.ends_with(" do") && !seg.is_empty() {
                scope_stack.push(Some(format!("/{seg}")));
            }
            continue;
        }

        if let Some(rest) = t.strip_prefix("scope ") {
            let seg = extract_first_quoted(rest)
                .or_else(|| {
                    rest.split([' ', ',', '\t'])
                        .next()
                        .map(|s| s.trim_start_matches(':').to_string())
                })
                .unwrap_or_default();
            if t.ends_with(" do") {
                scope_stack.push((!seg.is_empty()).then(|| normalize_route_path(&seg)));
            }
            continue;
        }

        if let Some(rest) = t.strip_prefix("resources ").or_else(|| t.strip_prefix("resource ")) {
            let is_singular = t.starts_with("resource ");
            let res_name = rest
                .split([',', ' ', '\t'])
                .next()
                .unwrap_or("")
                .trim_start_matches(':')
                .trim_matches(['\'', '"']);
            if !res_name.is_empty() {
                let mut actions: Vec<&str> = Vec::new();
                if let Some(only_pos) = rest.find("only:") {
                    let after = &rest[only_pos + 5..];
                    for act in ["index", "show", "create", "update", "destroy"] {
                        if after.contains(&format!(":{act}")) || after.contains(&format!("\"{act}\"")) || after.contains(&format!("'{act}'")) {
                            actions.push(act);
                        }
                    }
                } else {
                    actions.extend(["index", "show", "create", "update", "destroy"]);
                }
                let base_pref = current_prefix(&scope_stack);
                let coll_path = if base_pref.is_empty() {
                    format!("/{res_name}")
                } else {
                    join_prefix(Some(&base_pref), &format!("/{res_name}"))
                };
                for act in actions {
                    let (meth, pat) = match act {
                        "index" => ("GET", coll_path.clone()),
                        "create" => ("POST", coll_path.clone()),
                        "show" => (
                            "GET",
                            if is_singular {
                                coll_path.clone()
                            } else {
                                format!("{coll_path}/:id")
                            },
                        ),
                        "update" => (
                            "PATCH",
                            if is_singular {
                                coll_path.clone()
                            } else {
                                format!("{coll_path}/:id")
                            },
                        ),
                        "destroy" => (
                            "DELETE",
                            if is_singular {
                                coll_path.clone()
                            } else {
                                format!("{coll_path}/:id")
                            },
                        ),
                        _ => continue,
                    };
                    let (probe_path, has_param) = materialize_probe_path(&pat, sample_id);
                    surface.routes.push(DiscoveredRoute {
                        method: meth.to_string(),
                        pattern: pat,
                        probe_path,
                        framework: "rails",
                        source: rel_path.to_string(),
                        line: (idx + 1) as u32,
                        has_param,
                        has_auth_hint: false,
                        sibling_rbac_outlier: false,
                    });
                }
                if t.ends_with(" do") {
                    let nested = if is_singular {
                        format!("/{res_name}")
                    } else {
                        let sing = singularize_rails_resource(res_name);
                        format!("/{res_name}/:{sing}_id")
                    };
                    scope_stack.push(Some(nested));
                }
            }
            continue;
        }

        if t == "collection do" {
            // Inside `resources :users do`, a `collection do` block targets `/users/<action>`
            // rather than `/users/:user_id/<action>`, so mark a collection override frame.
            scope_stack.push(Some("__COLLECTION__".to_string()));
            continue;
        }
        if t == "member do" {
            scope_stack.push(None);
            continue;
        }
        if t.ends_with(" do") {
            scope_stack.push(None);
            continue;
        }

        for (verb, meth) in [
            ("get ", "GET"),
            ("post ", "POST"),
            ("put ", "PUT"),
            ("patch ", "PATCH"),
            ("delete ", "DELETE"),
            ("match ", "ALL"),
        ] {
            if let Some(rest) = t.strip_prefix(verb) {
                let raw_path = extract_first_quoted(rest).or_else(|| {
                    let sym = rest
                        .trim_start()
                        .strip_prefix(':')?
                        .split([',', ' ', '\t'])
                        .next()?;
                    (!sym.is_empty() && sym.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                        .then(|| format!("/{sym}"))
                });
                if let Some(raw_path) = raw_path {
                    let in_collection = scope_stack
                        .last()
                        .and_then(|s| s.as_deref())
                        == Some("__COLLECTION__");
                    let mut effective_stack: Vec<Option<String>> = scope_stack
                        .iter()
                        .filter(|s| s.as_deref() != Some("__COLLECTION__"))
                        .cloned()
                        .collect();
                    if in_collection
                        && let Some(Some(last_res)) = effective_stack.last_mut()
                        && let Some((coll, param)) = last_res.rsplit_once('/')
                        && param.starts_with(':')
                    {
                        *last_res = coll.to_string();
                    }
                    let base_pref = current_prefix(&effective_stack);
                    let full_pattern = if base_pref.is_empty() {
                        normalize_route_path(&raw_path)
                    } else {
                        join_prefix(Some(&base_pref), &raw_path)
                    };
                    let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);
                    surface.routes.push(DiscoveredRoute {
                        method: meth.to_string(),
                        pattern: full_pattern,
                        probe_path,
                        framework: "rails",
                        source: rel_path.to_string(),
                        line: (idx + 1) as u32,
                        has_param,
                        has_auth_hint: false,
                        sibling_rbac_outlier: false,
                    });
                    break;
                }
            }
        }
    }
}

fn inspect_spring_file(
    rel_path: &str,
    lines: &[&str],
    sample_id: &str,
    file_router_auth: bool,
    guarded_configs: &BTreeSet<String>,
    surface: &mut RepoSurface,
    admin_guarded_routes: &mut BTreeSet<(String, u32)>,
) {
    let mut class_prefix: Option<String> = None;
    let mut class_auth = false;
    let mut seen_class_decl = false;

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with('*') {
            continue;
        }
        if !seen_class_decl {
            if t.starts_with("@RequestMapping")
                && let Some(p) = extract_first_quoted(t)
            {
                class_prefix = Some(normalize_route_path(&p));
                continue;
            }
            if t.starts_with("@PreAuthorize") || t.starts_with("@Secured") || t.starts_with("@RolesAllowed") {
                class_auth = true;
                continue;
            }
            if t.contains("class ") || t.contains("interface ") {
                seen_class_decl = true;
                continue;
            }
        }

        for (ann, meth) in [
            ("@GetMapping", "GET"),
            ("@PostMapping", "POST"),
            ("@PutMapping", "PUT"),
            ("@PatchMapping", "PATCH"),
            ("@DeleteMapping", "DELETE"),
            ("@RequestMapping", "GET"),
        ] {
            if t.starts_with(ann) {
                let raw_sub = extract_first_quoted(t).unwrap_or_else(|| "/".to_string());
                let resolved_meth = if ann == "@RequestMapping" {
                    if t.contains("RequestMethod.POST") {
                        "POST"
                    } else if t.contains("RequestMethod.PUT") {
                        "PUT"
                    } else if t.contains("RequestMethod.PATCH") {
                        "PATCH"
                    } else if t.contains("RequestMethod.DELETE") {
                        "DELETE"
                    } else {
                        "GET"
                    }
                } else {
                    meth
                };
                let full_pattern = join_prefix(class_prefix.as_deref(), &raw_sub);
                let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);
                let auth = detect_auth_hint_ex(lines, idx, file_router_auth, class_auth, guarded_configs);
                if has_admin_guard_hint(lines, idx, guarded_configs) {
                    admin_guarded_routes.insert((rel_path.to_string(), (idx + 1) as u32));
                }
                surface.routes.push(DiscoveredRoute {
                    method: resolved_meth.to_string(),
                    pattern: full_pattern,
                    probe_path,
                    framework: "spring_boot",
                    source: rel_path.to_string(),
                    line: (idx + 1) as u32,
                    has_param,
                    has_auth_hint: auth,
                    sibling_rbac_outlier: false,
                });
                break;
            }
        }
    }
}

fn inspect_edge_fetch_routes(
    rel_path: &str,
    content: &str,
    lines: &[&str],
    sample_id: &str,
    file_router_auth: bool,
    guarded_configs: &BTreeSet<String>,
    surface: &mut RepoSurface,
) {
    if !content.contains("fetch(") || !content.contains("pathname") {
        return;
    }
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with('*') {
            continue;
        }
        if (t.contains(".pathname ===") || t.contains(".pathname==") || t.contains(".pathname.startsWith("))
            && let Some(pos) = t.find("pathname")
            && let Some(raw_path) = extract_quoted_path(&t[pos..])
        {
            let ctx = if t.contains("method") {
                t.to_string()
            } else {
                lines[idx..(idx + 2).min(lines.len())].join(" ")
            };
            let method = ["POST", "PUT", "PATCH", "DELETE", "GET"]
                .into_iter()
                .find(|m| ctx.contains(&format!("'{m}'")) || ctx.contains(&format!("\"{m}\"")))
                .unwrap_or("GET");
            let full_pattern = normalize_route_path(&raw_path);
            let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);
            surface.routes.push(DiscoveredRoute {
                method: method.to_string(),
                pattern: full_pattern,
                probe_path,
                framework: "edge_worker_fetch",
                source: rel_path.to_string(),
                line: (idx + 1) as u32,
                has_param,
                has_auth_hint: detect_auth_hint_ex(lines, idx, file_router_auth, false, guarded_configs),
                sibling_rbac_outlier: false,
            });
        }
    }
}

fn inspect_file(
    rel_path: &str,
    content: &str,
    sample_id: &str,
    composed_prefix: Option<&str>,
    ts_enums: &BTreeMap<String, String>,
    surface: &mut RepoSurface,
    admin_guarded_routes: &mut BTreeSet<(String, u32)>,
) {
    let lines: Vec<&str> = content.lines().collect();

    if rel_path.ends_with(".sql") {
        for line in &lines {
            let upper = line.to_ascii_uppercase();
            if upper.contains("ENABLE ROW LEVEL SECURITY") || upper.contains("CREATE POLICY") {
                let trimmed = line.trim();
                if trimmed.len() <= 140 {
                    surface.rls_tables.push(format!("{rel_path}: {trimmed}"));
                }
            }
        }
        return;
    }

    let file_router_auth = has_file_level_router_auth(content);
    let local_router_prefix = extract_router_prefix(content);
    let effective_prefix = match (composed_prefix, local_router_prefix.as_deref()) {
        (Some(c), Some(l)) => Some(join_prefix(Some(c), l)),
        (Some(c), None) => Some(c.to_string()),
        (None, Some(l)) => Some(l.to_string()),
        (None, None) => None,
    };
    let guarded_configs = collect_guarded_config_idents(content);

    inspect_sink_leads(rel_path, content, &lines, surface);
    extract_mcp_tools(rel_path, &lines, &mut surface.mcp_tools);

    if rel_path.ends_with(".go") {
        inspect_go_file(rel_path, &lines, sample_id, file_router_auth, &guarded_configs, surface);
        return;
    }
    if rel_path.ends_with(".rb") {
        if rel_path.ends_with("routes.rb") || content.contains(".routes.draw") {
            inspect_rails_routes(rel_path, &lines, sample_id, surface);
        }
        return;
    }
    if rel_path.ends_with(".java") || rel_path.ends_with(".kt") {
        inspect_spring_file(
            rel_path,
            &lines,
            sample_id,
            file_router_auth,
            &guarded_configs,
            surface,
            admin_guarded_routes,
        );
        return;
    }
    if rel_path.ends_with(".rs") {
        inspect_rust_file(
            rel_path,
            content,
            &lines,
            sample_id,
            file_router_auth,
            &guarded_configs,
            surface,
        );
        return;
    }

    // 1. Next.js App & Pages Router
    if let Some(kind) = nextjs_route_from_rel(rel_path) {
        let pattern = derive_nextjs_pattern(rel_path);
        let (probe_path, has_param) = materialize_probe_path(&pattern, sample_id);
        let mut matched_export = false;
        for (idx, line) in lines.iter().enumerate() {
            for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                let fn_sig = format!("function {method}");
                let const_sig = format!("const {method}");
                if line.contains("export") && (line.contains(&fn_sig) || line.contains(&const_sig)) {
                    matched_export = true;
                    let auth = detect_auth_hint_ex(&lines, idx, file_router_auth, false, &guarded_configs);
                    if has_admin_guard_hint(&lines, idx, &guarded_configs) {
                        admin_guarded_routes.insert((rel_path.to_string(), (idx + 1) as u32));
                    }
                    surface.routes.push(DiscoveredRoute {
                        method: method.to_string(),
                        pattern: pattern.clone(),
                        probe_path: probe_path.clone(),
                        framework: kind,
                        source: rel_path.to_string(),
                        line: (idx + 1) as u32,
                        has_param,
                        has_auth_hint: auth,
                        sibling_rbac_outlier: false,
                    });
                }
            }
        }
        if !matched_export && kind == "nextjs_pages" {
            surface.routes.push(DiscoveredRoute {
                method: "GET".to_string(),
                pattern,
                probe_path,
                framework: kind,
                source: rel_path.to_string(),
                line: 1,
                has_param,
                has_auth_hint: detect_auth_hint_ex(&lines, 0, file_router_auth, false, &guarded_configs),
                sibling_rbac_outlier: false,
            });
        }
        return;
    }

    // 2. TypeScript: tRPC + NestJS Controllers & GraphQL Resolvers
    if rel_path.ends_with(".ts") || rel_path.ends_with(".tsx") {
        inspect_trpc_file(rel_path, content, &lines, surface);

        let is_nest_ctrl = content.contains("@Controller(") || rel_path.ends_with(".controller.ts");
        let is_nest_gql = content.contains("@Query(")
            || content.contains("@Mutation(")
            || content.contains("@Subscription(");

        if is_nest_ctrl || is_nest_gql {
            let mut ctrl_prefix: Option<String> = None;
            let mut class_auth = false;
            for (idx, line) in lines.iter().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with("@Controller(") {
                    ctrl_prefix = extract_nestjs_decorator_arg(trimmed, "@Controller(", ts_enums);
                    let s = idx.saturating_sub(4);
                    let e = (idx + 6).min(lines.len());
                    let cls_hdr = lines[s..e].join(" ").to_ascii_lowercase();
                    class_auth = (cls_hdr.contains("@useguards(")
                        || cls_hdr.contains("@adminresolver")
                        || cls_hdr.contains("@metadataresolver"))
                        && !cls_hdr.contains("publicendpointguard");
                }
                if trimmed.starts_with("@Resolver(")
                    || trimmed.starts_with("@MetadataResolver(")
                    || trimmed.starts_with("@AdminResolver(")
                {
                    let s = idx.saturating_sub(3);
                    let e = (idx + 6).min(lines.len());
                    let cls_hdr = lines[s..e].join(" ").to_ascii_lowercase();
                    class_auth = (cls_hdr.contains("@useguards(")
                        || cls_hdr.contains("@adminresolver")
                        || cls_hdr.contains("@metadataresolver"))
                        && !cls_hdr.contains("publicendpointguard");
                }

                if is_nest_ctrl {
                    for (dec, meth) in [
                        ("@Get(", "GET"),
                        ("@Post(", "POST"),
                        ("@Put(", "PUT"),
                        ("@Patch(", "PATCH"),
                        ("@Delete(", "DELETE"),
                        ("@All(", "ALL"),
                    ] {
                        if trimmed.starts_with(dec)
                            && let Some(raw_path) = extract_nestjs_decorator_arg(trimmed, dec, ts_enums)
                        {
                            let base_pref = ctrl_prefix
                                .as_deref()
                                .or(effective_prefix.as_deref());
                            let full_pattern = join_prefix(base_pref, &raw_path);
                            let (probe_path, has_param) =
                                materialize_probe_path(&full_pattern, sample_id);
                            let auth = detect_auth_hint_ex(
                                &lines,
                                idx,
                                file_router_auth,
                                class_auth,
                                &guarded_configs,
                            );
                            if has_admin_guard_hint(&lines, idx, &guarded_configs) {
                                admin_guarded_routes
                                    .insert((rel_path.to_string(), (idx + 1) as u32));
                            }
                            surface.routes.push(DiscoveredRoute {
                                method: meth.to_string(),
                                pattern: full_pattern,
                                probe_path,
                                framework: "nestjs_http",
                                source: rel_path.to_string(),
                                line: (idx + 1) as u32,
                                has_param,
                                has_auth_hint: auth,
                                sibling_rbac_outlier: false,
                            });
                            break;
                        }
                    }
                }

                if is_nest_gql {
                    for (dec, kind) in [
                        ("@Query(", "QUERY"),
                        ("@Mutation(", "MUTATION"),
                        ("@Subscription(", "SUBSCRIPTION"),
                    ] {
                        if trimmed.starts_with(dec) {
                            let mut op_name = format!("line_{}", idx + 1);
                            for next in lines.iter().skip(idx + 1).take(12) {
                                let nt = next.trim();
                                if nt.is_empty() || nt.starts_with('@') || nt.starts_with("//") {
                                    continue;
                                }
                                let cleaned = nt
                                    .trim_start_matches("public ")
                                    .trim_start_matches("private ")
                                    .trim_start_matches("protected ")
                                    .trim_start_matches("async ");
                                if let Some(candidate) = cleaned.split(['(', '<', ':']).next() {
                                    let cname = candidate.trim();
                                    if !cname.is_empty()
                                        && cname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                                    {
                                        op_name = cname.to_string();
                                        break;
                                    }
                                }
                            }
                            let pattern = format!("graphql:{op_name}");
                            let auth = detect_auth_hint_ex(
                                &lines,
                                idx,
                                file_router_auth,
                                class_auth,
                                &guarded_configs,
                            );
                            if has_admin_guard_hint(&lines, idx, &guarded_configs) {
                                admin_guarded_routes
                                    .insert((rel_path.to_string(), (idx + 1) as u32));
                            }
                            surface.routes.push(DiscoveredRoute {
                                method: kind.to_string(),
                                pattern,
                                probe_path: "/graphql".to_string(),
                                framework: "nestjs_graphql",
                                source: rel_path.to_string(),
                                line: (idx + 1) as u32,
                                has_param: false,
                                has_auth_hint: auth,
                                sibling_rbac_outlier: false,
                            });
                            break;
                        }
                    }
                }
            }
        }
    }

    // 3. Django / DRF URLConf (`urls.py` or `/urls/*.py`)
    if rel_path.ends_with(".py")
        && (rel_path.ends_with("urls.py") || rel_path.contains("/urls/") || content.contains("urlpatterns"))
    {
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            let call_pos = trimmed
                .find("re_path(")
                .map(|p| p + "re_path(".len())
                .or_else(|| {
                    trimmed.find("path(").and_then(|p| {
                        let prev = p.checked_sub(1).and_then(|i| trimmed.as_bytes().get(i).copied());
                        if prev.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.') {
                            None
                        } else {
                            Some(p + "path(".len())
                        }
                    })
                });
            let Some(arg_start) = call_pos else {
                continue;
            };
            let window = lines[idx..(idx + 12).min(lines.len())].join(" ");
            if window.contains("include(") {
                continue;
            }
            let Some(raw_django_path) = extract_first_quoted(&trimmed[arg_start..])
                .or_else(|| extract_first_quoted(&window))
            else {
                continue;
            };
            let full_pattern = join_prefix(effective_prefix.as_deref(), &raw_django_path);
            let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);
            let methods = extract_django_as_view_methods(&window);
            let final_methods = if methods.is_empty() {
                vec!["GET".to_string()]
            } else {
                methods
            };
            let auth = detect_auth_hint_ex(&lines, idx, file_router_auth, false, &guarded_configs);
            for method in final_methods {
                surface.routes.push(DiscoveredRoute {
                    method,
                    pattern: full_pattern.clone(),
                    probe_path: probe_path.clone(),
                    framework: "django_drf",
                    source: rel_path.to_string(),
                    line: (idx + 1) as u32,
                    has_param,
                    has_auth_hint: auth,
                    sibling_rbac_outlier: false,
                });
            }
        }
        return;
    }

    // 4. Python Flask / flask-restx / FastAPI
    if rel_path.ends_with(".py") {
        let class_methods = collect_python_class_http_methods(&lines);
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }

            let mut matched_fastapi = false;
            for (needle, method) in [
                ("@app.get(", "GET"),
                ("@app.post(", "POST"),
                ("@app.put(", "PUT"),
                ("@app.patch(", "PATCH"),
                ("@app.delete(", "DELETE"),
                ("@router.get(", "GET"),
                ("@router.post(", "POST"),
                ("@router.put(", "PUT"),
                ("@router.patch(", "PATCH"),
                ("@router.delete(", "DELETE"),
            ] {
                if trimmed.contains(needle)
                    && let Some(raw_path) = extract_quoted_path(trimmed)
                {
                    let full_pattern = join_prefix(effective_prefix.as_deref(), &raw_path);
                    let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);
                    let auth = detect_auth_hint_ex(&lines, idx, file_router_auth, false, &guarded_configs);
                    if has_admin_guard_hint(&lines, idx, &guarded_configs) {
                        admin_guarded_routes.insert((rel_path.to_string(), (idx + 1) as u32));
                    }
                    surface.routes.push(DiscoveredRoute {
                        method: method.to_string(),
                        pattern: full_pattern,
                        probe_path,
                        framework: "fastapi",
                        source: rel_path.to_string(),
                        line: (idx + 1) as u32,
                        has_param,
                        has_auth_hint: auth,
                        sibling_rbac_outlier: false,
                    });
                    matched_fastapi = true;
                    break;
                }
            }
            if matched_fastapi {
                continue;
            }

            if trimmed.starts_with('@') && trimmed.contains(".route(") {
                let dec_window = lines[idx..(idx + 4).min(lines.len())].join(" ");
                let Some(raw_path) = extract_quoted_path(&dec_window) else {
                    continue;
                };
                let full_pattern = join_prefix(effective_prefix.as_deref(), &raw_path);
                let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);

                let mut target_class: Option<String> = None;
                let mut base_class_guarded = false;
                for next in lines.iter().skip(idx + 1).take(12) {
                    let nt = next.trim();
                    if nt.starts_with("class ") {
                        let cname = nt["class ".len()..]
                            .split(['(', ':'])
                            .next()
                            .unwrap_or("")
                            .trim();
                        if let Some((_, after_paren)) = nt.split_once('(') {
                            let bases = after_paren.to_ascii_lowercase();
                            if bases.contains("webapiresource")
                                || bases.contains("installedappresource")
                                || bases.contains("datasetapiresource")
                                || bases.contains("serviceapiresource")
                                || bases.contains("consoleresource")
                                || bases.contains("protectedresource")
                            {
                                base_class_guarded = true;
                            }
                        }
                        if !cname.is_empty() {
                            target_class = Some(cname.to_string());
                        }
                        break;
                    }
                    if nt.starts_with("def ") || nt.starts_with("async def ") {
                        break;
                    }
                }

                if let Some(cname) = target_class
                    && let Some(meth_list) = class_methods.get(&cname)
                    && !meth_list.is_empty()
                {
                    // Check class-level decorators & guarded base classes above `class` for auth/admission
                    let class_auth = base_class_guarded
                        || detect_auth_hint_ex(&lines, idx, file_router_auth, false, &guarded_configs);
                    for (meth, meth_line) in meth_list {
                        let auth = detect_auth_hint_ex(
                            &lines,
                            *meth_line,
                            file_router_auth,
                            class_auth,
                            &guarded_configs,
                        );
                        if has_admin_guard_hint(&lines, *meth_line, &guarded_configs) {
                            admin_guarded_routes
                                .insert((rel_path.to_string(), (*meth_line + 1) as u32));
                        }
                        surface.routes.push(DiscoveredRoute {
                            method: meth.clone(),
                            pattern: full_pattern.clone(),
                            probe_path: probe_path.clone(),
                            framework: "flask_restx",
                            source: rel_path.to_string(),
                            line: (*meth_line + 1) as u32,
                            has_param,
                            has_auth_hint: auth,
                            sibling_rbac_outlier: false,
                        });
                    }
                } else {
                    let parsed_methods = parse_flask_methods_list(&dec_window);
                    let methods = if parsed_methods.is_empty() {
                        vec!["GET".to_string()]
                    } else {
                        parsed_methods
                    };
                    let auth = detect_auth_hint_ex(&lines, idx, file_router_auth, false, &guarded_configs);
                    if has_admin_guard_hint(&lines, idx, &guarded_configs) {
                        admin_guarded_routes.insert((rel_path.to_string(), (idx + 1) as u32));
                    }
                    for meth in methods {
                        surface.routes.push(DiscoveredRoute {
                            method: meth,
                            pattern: full_pattern.clone(),
                            probe_path: probe_path.clone(),
                            framework: "flask",
                            source: rel_path.to_string(),
                            line: (idx + 1) as u32,
                            has_param,
                            has_auth_hint: auth,
                            sibling_rbac_outlier: false,
                        });
                    }
                }
                continue;
            }

            if trimmed.contains(".add_resource(")
                && let Some(pos) = trimmed.find(".add_resource(")
            {
                let window = lines[idx..(idx + 3).min(lines.len())].join(" ");
                let after = &window[pos + ".add_resource(".len()..];
                let cname = after.split(',').next().unwrap_or("").trim();
                if let Some(raw_path) = extract_quoted_path(after) {
                    let full_pattern = join_prefix(effective_prefix.as_deref(), &raw_path);
                    let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);
                    if let Some(meth_list) = class_methods.get(cname)
                        && !meth_list.is_empty()
                    {
                        for (meth, meth_line) in meth_list {
                            let auth = detect_auth_hint_ex(
                                &lines,
                                *meth_line,
                                file_router_auth,
                                false,
                                &guarded_configs,
                            );
                            surface.routes.push(DiscoveredRoute {
                                method: meth.clone(),
                                pattern: full_pattern.clone(),
                                probe_path: probe_path.clone(),
                                framework: "flask_restx",
                                source: rel_path.to_string(),
                                line: (*meth_line + 1) as u32,
                                has_param,
                                has_auth_hint: auth,
                                sibling_rbac_outlier: false,
                            });
                        }
                    } else {
                        surface.routes.push(DiscoveredRoute {
                            method: "GET".to_string(),
                            pattern: full_pattern,
                            probe_path,
                            framework: "flask_restx",
                            source: rel_path.to_string(),
                            line: (idx + 1) as u32,
                            has_param,
                            has_auth_hint: detect_auth_hint_ex(
                                &lines,
                                idx,
                                file_router_auth,
                                false,
                                &guarded_configs,
                            ),
                            sibling_rbac_outlier: false,
                        });
                    }
                }
            }
        }
        return;
    }

    // 5. Generic Express / Hono / Fastify + Cloudflare Durable Object `fetch(request)` routing
    inspect_edge_fetch_routes(
        rel_path,
        content,
        &lines,
        sample_id,
        file_router_auth,
        &guarded_configs,
        surface,
    );
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('*') {
            continue;
        }

        // Fastify object-form `server.route({ method, url, onRequest, handler })`
        if (trimmed.contains("server.route({")
            || trimmed.contains("fastify.route({")
            || trimmed.contains("app.route({")
            || trimmed.contains("instance.route({"))
            && let Some((methods, raw_url, route_line)) = parse_fastify_object_route(&lines, idx)
        {
            let resolved_url = resolve_ts_template_expr(&raw_url, ts_enums);
            let full_pattern = join_prefix(effective_prefix.as_deref(), &resolved_url);
            let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);
            let auth = detect_auth_hint_ex(&lines, idx, file_router_auth, false, &guarded_configs);
            if has_admin_guard_hint(&lines, idx, &guarded_configs) {
                admin_guarded_routes.insert((rel_path.to_string(), route_line as u32));
            }
            for method in methods {
                surface.routes.push(DiscoveredRoute {
                    method,
                    pattern: full_pattern.clone(),
                    probe_path: probe_path.clone(),
                    framework: "fastify",
                    source: rel_path.to_string(),
                    line: route_line as u32,
                    has_param,
                    has_auth_hint: auth,
                    sibling_rbac_outlier: false,
                });
            }
            continue;
        }

        for (needle, method, framework) in [
            (".get(", "GET", "http_router"),
            (".post(", "POST", "http_router"),
            (".put(", "PUT", "http_router"),
            (".patch(", "PATCH", "http_router"),
            (".delete(", "DELETE", "http_router"),
            (".all(", "ALL", "http_router"),
        ] {
            if let Some(pos) = trimmed.find(needle) {
                let recv = trimmed[..pos].trim_end();
                let lower_recv = recv.to_ascii_lowercase();
                let looks_like_router = lower_recv.ends_with("app")
                    || lower_recv.ends_with("router")
                    || lower_recv.ends_with("fastify")
                    || lower_recv.ends_with("server")
                    || lower_recv.ends_with("instance")
                    || lower_recv.ends_with("hono");
                if !looks_like_router {
                    continue;
                }

                let call_window = if trimmed[pos + needle.len()..].trim().is_empty() {
                    lines[idx..(idx + 3).min(lines.len())].join(" ")
                } else {
                    trimmed[pos..].to_string()
                };
                if let Some(raw_path) = extract_quoted_path(&call_window) {
                    let resolved = resolve_ts_template_expr(&raw_path, ts_enums);
                    let full_pattern = join_prefix(effective_prefix.as_deref(), &resolved);
                    let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);
                    let auth = detect_auth_hint_ex(&lines, idx, file_router_auth, false, &guarded_configs);
                    if has_admin_guard_hint(&lines, idx, &guarded_configs) {
                        admin_guarded_routes.insert((rel_path.to_string(), (idx + 1) as u32));
                    }
                    surface.routes.push(DiscoveredRoute {
                        method: method.to_string(),
                        pattern: full_pattern,
                        probe_path,
                        framework,
                        source: rel_path.to_string(),
                        line: (idx + 1) as u32,
                        has_param,
                        has_auth_hint: auth,
                        sibling_rbac_outlier: false,
                    });
                    break;
                }
            }
        }
    }
}

pub fn discover_surface(
    root: &Path,
    sample_id: &str,
    changed_only: Option<&BTreeSet<String>>,
) -> Result<RepoSurface> {
    discover_surface_with_limit(root, sample_id, changed_only, DEFAULT_MAX_SCAN_FILES)
}

pub fn discover_surface_with_limit(
    root: &Path,
    sample_id: &str,
    changed_only: Option<&BTreeSet<String>>,
    max_files: usize,
) -> Result<RepoSurface> {
    let canonical_root = root.canonicalize().context("Cannot resolve repository root")?;
    let mut files = Vec::new();
    let mut skipped_by_cap = 0usize;
    collect_repo_files(
        &canonical_root,
        &canonical_root,
        max_files,
        &mut files,
        &mut skipped_by_cap,
    )?;

    let mut file_contents: Vec<(String, String)> = Vec::with_capacity(files.len());
    for path in &files {
        let Ok(rel) = path.strip_prefix(&canonical_root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if let Ok(content) = fs::read_to_string(path) {
            file_contents.push((rel_str, content));
        }
    }

    // Pass 0 & 1: TS enum resolver + cross-file mount-prefix compiler (Fastify, Flask blueprints, Django include DAG)
    let ts_enums = build_ts_enum_map(&file_contents);
    let mount_prefixes = build_mount_prefix_map(&file_contents);

    let mut surface = RepoSurface {
        files_scanned: files.len(),
        truncated: skipped_by_cap > 0,
        files_skipped_by_cap: skipped_by_cap,
        ..RepoSurface::default()
    };

    let mut admin_guarded_routes: BTreeSet<(String, u32)> = BTreeSet::new();

    for (rel_str, content) in &file_contents {
        if let Some(filter) = changed_only
            && !filter.contains(rel_str)
        {
            continue;
        }
        let composed_prefix = mount_prefixes.get(rel_str).map(String::as_str);
        inspect_file(
            rel_str,
            content,
            sample_id,
            composed_prefix,
            &ts_enums,
            &mut surface,
            &mut admin_guarded_routes,
        );
    }

    let mut seen = BTreeSet::new();
    surface.routes.retain(|route| {
        seen.insert((
            route.method.clone(),
            route.pattern.clone(),
            route.source.clone(),
        ))
    });

    // High-precision guard-semantics sibling RBAC outlier detection
    let mut explicit_public_configs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut file_map: BTreeMap<&str, &str> = BTreeMap::new();
    for (rel_str, content) in &file_contents {
        file_map.insert(rel_str.as_str(), content.as_str());
        let mut pub_idents = BTreeSet::new();
        let f_lines: Vec<&str> = content.lines().collect();
        for (i, l) in f_lines.iter().enumerate() {
            let t = l.trim();
            let after_const = t
                .strip_prefix("export const ")
                .or_else(|| t.strip_prefix("const "));
            if let Some(rest) = after_const
                && let Some((lhs, _)) = rest.split_once('=')
            {
                let name = lhs.split(':').next().unwrap_or("").trim();
                if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    let block = f_lines[i..(i + 12).min(f_lines.len())]
                        .join(" ")
                        .to_ascii_lowercase();
                    if block.contains("securityaccess.public(")
                        || block.contains("securityaccess.publicplatform(")
                    {
                        pub_idents.insert(name.to_string());
                    }
                }
            }
        }
        if !pub_idents.is_empty() {
            explicit_public_configs.insert(rel_str.clone(), pub_idents);
        }
    }

    let is_explicitly_public_annotated = |route: &DiscoveredRoute| -> bool {
        let Some(&content) = file_map.get(route.source.as_str()) else {
            return false;
        };
        let f_lines: Vec<&str> = content.lines().collect();
        let idx = (route.line as usize).saturating_sub(1);
        if idx >= f_lines.len() {
            return false;
        }
        let win = extract_handler_window(&f_lines, idx);
        let lower = win.to_ascii_lowercase();
        if lower.contains("securityaccess.public(")
            || lower.contains("securityaccess.publicplatform(")
            || lower.contains("publicendpointguard")
            || lower.contains("allowany")
            || lower.contains("@public()")
            || (route.framework != "trpc" && lower.contains("publicprocedure"))
        {
            return true;
        }
        if let Some(pub_idents) = explicit_public_configs.get(&route.source) {
            for ident in pub_idents {
                if win.contains(ident) {
                    return true;
                }
            }
        }
        false
    };

    let mut file_auth_stats: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut prefix_admin_stats: BTreeMap<String, usize> = BTreeMap::new();
    for route in &surface.routes {
        if is_public_or_exempt_from_sibling_outlier(&route.pattern) {
            continue;
        }
        let entry = file_auth_stats.entry(route.source.clone()).or_insert((0, 0));
        entry.0 += 1;
        if route.has_auth_hint {
            entry.1 += 1;
        }
        let is_admin_scope = route
            .pattern
            .split('/')
            .any(|s| s.eq_ignore_ascii_case("admin"));
        if is_admin_scope && admin_guarded_routes.contains(&(route.source.clone(), route.line)) {
            *prefix_admin_stats.entry(route.source.clone()).or_insert(0) += 1;
        }
    }

    for route in &mut surface.routes {
        if is_public_or_exempt_from_sibling_outlier(&route.pattern)
            || is_explicitly_public_annotated(route)
        {
            continue;
        }
        if let Some(&(total, guarded)) = file_auth_stats.get(&route.source)
            && total >= 2
            && guarded >= 1
            && !route.has_auth_hint
        {
            route.sibling_rbac_outlier = true;
        }
        let is_admin_scope = route
            .pattern
            .split('/')
            .any(|s| s.eq_ignore_ascii_case("admin"));
        if is_admin_scope
            && prefix_admin_stats.get(&route.source).copied().unwrap_or(0) >= 1
            && !admin_guarded_routes.contains(&(route.source.clone(), route.line))
        {
            route.sibling_rbac_outlier = true;
        }
    }

    surface.routes.sort_by_key(|route| {
        (
            !route.sibling_rbac_outlier,
            !route.has_param,
            route.has_auth_hint,
            route.pattern.clone(),
        )
    });

    Ok(surface)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_nextjs_fastapi_and_rust_routes() -> Result<()> {
        let temp_root = std::env::temp_dir().join(format!("august-disc-{}", std::process::id()));
        if temp_root.exists() {
            fs::remove_dir_all(&temp_root)?;
        }
        fs::create_dir_all(temp_root.join("app/(site)/api/orders/[id]"))?;
        fs::create_dir_all(temp_root.join("src"))?;

        fs::write(
            temp_root.join("app/(site)/api/orders/[id]/route.ts"),
            "export async function GET(req: Request) {\n  return Response.json({ ok: true });\n}\n",
        )?;
        fs::write(
            temp_root.join("app.py"),
            "@app.get(\"/v1/documents/{doc_id}\")\ndef read_doc(doc_id: str):\n    return {}\n",
        )?;
        fs::write(
            temp_root.join("src/main.rs"),
            "fn handle(path: &str) {\n    if let Some(id) = path.strip_prefix(\"/invoices/\") {\n        println!(\"{id}\");\n    }\n}\n",
        )?;

        let surface = discover_surface(&temp_root, "2002", None)?;
        let probe_paths: Vec<&str> = surface.routes.iter().map(|r| r.probe_path.as_str()).collect();
        assert!(probe_paths.contains(&"/api/orders/2002"));
        assert!(probe_paths.contains(&"/v1/documents/2002"));
        assert!(probe_paths.contains(&"/invoices/2002"));

        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }

    #[test]
    fn skips_tests_preserves_router_prefix_and_detects_fastapi_fastify_guards() -> Result<()> {
        let temp_root = std::env::temp_dir().join(format!("august-disc-guards-{}", std::process::id()));
        if temp_root.exists() {
            fs::remove_dir_all(&temp_root)?;
        }
        fs::create_dir_all(temp_root.join("routers"))?;
        fs::create_dir_all(temp_root.join("tests"))?;
        fs::create_dir_all(temp_root.join("api"))?;

        fs::write(
            temp_root.join("routers/files.py"),
            "router = APIRouter(prefix=\"/api/v1/files\")\n\n@router.delete(\"/{file_id}\")\ndef del_file(file_id: str, user=Depends(get_admin_user)):\n    return {\"ok\": True}\n",
        )?;
        fs::write(
            temp_root.join("api/template.controller.ts"),
            "const GetTpl = { config: { security: securityAccess.project() } };\napp.get('/:id', GetTpl, async (req) => ({}));\n",
        )?;
        fs::write(
            temp_root.join("api/module.ts"),
            "import { templateController } from './template.controller';\nawait app.register(templateController, { prefix: '/v1/templates' });\n",
        )?;
        fs::write(
            temp_root.join("tests/fake.test.ts"),
            "app.get('/should-not-appear', () => {});\n",
        )?;

        let surface = discover_surface(&temp_root, "2002", None)?;
        let patterns: Vec<(&str, &str, bool)> = surface
            .routes
            .iter()
            .map(|r| (r.method.as_str(), r.pattern.as_str(), r.has_auth_hint))
            .collect();

        assert!(patterns.contains(&("DELETE", "/api/v1/files/{file_id}", true)));
        assert!(patterns.contains(&("GET", "/v1/templates/:id", true)));
        assert!(!patterns.iter().any(|(_, p, _)| p.contains("should-not-appear")));

        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }

    #[test]
    fn discovers_go_axum_trpc_fastify_object_and_flask_blueprint_prefixes() -> Result<()> {
        let temp_root = std::env::temp_dir().join(format!("august-disc-v05-{}", std::process::id()));
        if temp_root.exists() {
            fs::remove_dir_all(&temp_root)?;
        }
        fs::create_dir_all(temp_root.join("go_app"))?;
        fs::create_dir_all(temp_root.join("rust_app"))?;
        fs::create_dir_all(temp_root.join("trpc_app"))?;
        fs::create_dir_all(temp_root.join("fastify_obj"))?;
        fs::create_dir_all(temp_root.join("flask_pkg/console"))?;

        fs::write(
            temp_root.join("go_app/main.go"),
            "func main() {\n  api := r.Group(\"/api/v1\")\n  api.GET(\"/users/:id\", getUser)\n  api.PATCH(\"/admin/settings\", patchSettings)\n  c.Route(\"/chi/v1\", func(cr chi.Router) {\n    cr.Post(\"/projects/{projectID}/issues\", createIssue)\n  })\n}\n",
        )?;
        fs::write(
            temp_root.join("rust_app/main.rs"),
            "fn users_router() -> Router {\n  Router::new().route(\"/users/:id\", get(get_user).post(post_user))\n}\nfn app() -> Router {\n  Router::new().nest(\"/api/v1\", users_router())\n}\n",
        )?;
        fs::write(
            temp_root.join("trpc_app/project.ts"),
            "export const projectRouter = createTRPCRouter({\n  byId: protectedProcedure.query(() => ({})),\n  update: protectedProcedure.mutation(() => ({})),\n  publicCatalog: publicProcedure.query(() => []),\n})\n",
        )?;
        fs::write(
            temp_root.join("fastify_obj/secrets.ts"),
            "server.route({\n  method: \"POST\",\n  url: \"/secrets/raw\",\n  onRequest: verifyAuth([AuthMode.JWT]),\n  handler: async () => {}\n});\n",
        )?;
        fs::write(
            temp_root.join("flask_pkg/console/__init__.py"),
            "bp = Blueprint('console', __name__, url_prefix='/console/api')\n",
        )?;
        fs::write(
            temp_root.join("flask_pkg/console/apps.py"),
            "@console_ns.route('/apps')\nclass AppListApi(Resource):\n    @service_api_account_admission\n    def get(self):\n        return {}\n",
        )?;

        let surface = discover_surface(&temp_root, "2002", None)?;
        assert!(surface.routes.iter().any(|r| r.framework == "go_gin" && r.method == "GET" && r.pattern == "/api/v1/users/:id"));
        assert!(surface.routes.iter().any(|r| r.framework == "go_chi" && r.method == "POST" && r.pattern == "/chi/v1/projects/{projectID}/issues"));
        assert!(surface.routes.iter().any(|r| r.framework == "rust_axum" && r.method == "POST" && r.pattern == "/api/v1/users/:id"));
        assert!(surface.routes.iter().any(|r| r.framework == "trpc" && r.method == "MUTATION" && r.pattern == "trpc:project.update" && r.has_auth_hint));
        assert!(surface.routes.iter().any(|r| r.framework == "trpc" && r.method == "QUERY" && r.pattern == "trpc:project.publicCatalog" && !r.has_auth_hint));
        assert!(surface.routes.iter().any(|r| r.framework == "fastify" && r.method == "POST" && r.pattern == "/secrets/raw" && r.has_auth_hint));
        assert!(surface.routes.iter().any(|r| r.framework == "flask_restx" && r.method == "GET" && r.pattern == "/console/api/apps" && r.has_auth_hint));

        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }

    #[test]
    fn flags_sibling_rbac_outlier_and_precise_sink_leads() -> Result<()> {
        let temp_root = std::env::temp_dir().join(format!("august-disc-outlier-{}", std::process::id()));
        if temp_root.exists() {
            fs::remove_dir_all(&temp_root)?;
        }
        fs::create_dir_all(temp_root.join("api"))?;

        let padding = "\n".repeat(42);
        let controller = format!(
            "@router.post(\"/providers/add\")\ndef add_provider(user=Depends(get_admin_user)):\n    return {{}}\n{padding}@router.post(\"/providers/test/pre\")\ndef preview_provider(payload: dict):\n    return {{}}\n"
        );
        fs::write(temp_root.join("api/providers.py"), controller)?;
        fs::write(
            temp_root.join("api/cors.ts"),
            "if (origin.startsWith('http://127.0.0.1')) { allow = true; }\n",
        )?;
        fs::write(
            temp_root.join("api/ssrf.py"),
            "if not url.startswith('http://127.0.0.1'):\n    return 400\n",
        )?;

        let surface = discover_surface(&temp_root, "2002", None)?;
        let outlier = surface
            .routes
            .iter()
            .find(|r| r.pattern == "/providers/test/pre")
            .expect("preview route should be discovered");
        assert!(outlier.sibling_rbac_outlier);
        assert_eq!(surface.routes[0].pattern, "/providers/test/pre");
        assert!(surface.sink_leads.iter().any(|s| s.contains("api/cors.ts") && s.contains("[cors-prefix-bypass]")));
        assert!(!surface.sink_leads.iter().any(|s| s.contains("api/ssrf.py")));

        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }

    #[test]
    fn reports_truncation_when_file_cap_hit() -> Result<()> {
        let temp_root = std::env::temp_dir().join(format!("august-disc-cap-{}", std::process::id()));
        if temp_root.exists() {
            fs::remove_dir_all(&temp_root)?;
        }
        fs::create_dir_all(&temp_root)?;
        for i in 0..5 {
            fs::write(temp_root.join(format!("f{i}.py")), "@app.get('/x')\ndef f(): pass\n")?;
        }
        let surface = discover_surface_with_limit(&temp_root, "2002", None, 3)?;
        assert_eq!(surface.files_scanned, 3);
        assert!(surface.truncated);
        assert_eq!(surface.files_skipped_by_cap, 2);
        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }

    #[test]
    fn discovers_rails_member_collection_spring_request_mapping_and_edge_worker_routes() -> Result<()> {
        let temp_root = std::env::temp_dir().join(format!("august-disc-v06-{}", std::process::id()));
        if temp_root.exists() {
            fs::remove_dir_all(&temp_root)?;
        }
        fs::create_dir_all(temp_root.join("config"))?;
        fs::create_dir_all(temp_root.join("java"))?;
        fs::create_dir_all(temp_root.join("worker"))?;

        fs::write(
            temp_root.join("config/routes.rb"),
            "Rails.application.routes.draw do\n  namespace :api do\n    resources :users, only: [:show] do\n      member do\n        post :archive\n      end\n      collection do\n        get :search\n      end\n    end\n  end\nend\n",
        )?;
        fs::write(
            temp_root.join("java/OrderController.java"),
            "@RestController\n@RequestMapping(\"/api/v2/orders\")\npublic class OrderController {\n  @PreAuthorize(\"hasRole('ADMIN')\")\n  @RequestMapping(value = \"/{id}/refund\", method = RequestMethod.POST)\n  public String refund() { return \"ok\"; }\n}\n",
        )?;
        fs::write(
            temp_root.join("worker/do.ts"),
            "export class TenantDO {\n  async fetch(request: Request) {\n    const url = new URL(request.url);\n    if (url.pathname === '/do/tenant/reset' && request.method === 'POST') return new Response('ok');\n    return new Response('404', { status: 404 });\n  }\n}\n",
        )?;

        let surface = discover_surface(&temp_root, "2002", None)?;
        assert!(surface.routes.iter().any(|r| r.framework == "rails" && r.method == "GET" && r.pattern == "/api/users/:id"));
        assert!(surface.routes.iter().any(|r| r.framework == "rails" && r.method == "POST" && r.pattern == "/api/users/:user_id/archive"));
        assert!(surface.routes.iter().any(|r| r.framework == "rails" && r.method == "GET" && r.pattern == "/api/users/search"));
        assert!(surface.routes.iter().any(|r| r.framework == "spring_boot" && r.method == "POST" && r.pattern == "/api/v2/orders/{id}/refund" && r.has_auth_hint));
        assert!(surface.routes.iter().any(|r| r.framework == "edge_worker_fetch" && r.method == "POST" && r.pattern == "/do/tenant/reset"));

        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }

    #[test]
    fn discovers_node_express_mcp_tools_across_receivers_multiline_and_zod_registries() -> Result<()> {
        let temp_root = std::env::temp_dir().join(format!(
            "august-mcp-disc-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(temp_root.join("src/mcp"))?;
        fs::write(
            temp_root.join("src/mcp/tools.ts"),
            r#"
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

export function attachTools(mcpServer: McpServer) {
  mcpServer.tool("list_goals", "List user goals", { limit: z.number() }, async () => ({}));
  this.server.registerTool(
    "create_goal",
    { description: "Create a goal", inputSchema: { title: z.string() } },
    async () => ({})
  );
  appMcp.registerAppTool("delete_goal", async () => ({}));
}

export const TOOL_LIST = [
  {
    name: "archive_milestone",
    description: "Archive a milestone",
    schema: z.object({ id: z.string() }),
  },
  {
    "name": "export_report",
    description: "Export report",
    inputSchema: { type: "object" },
  },
];
"#,
        )?;

        let surface = discover_surface(&temp_root, "2002", None)?;
        for expected in [
            "list_goals",
            "create_goal",
            "delete_goal",
            "archive_milestone",
            "export_report",
        ] {
            assert!(
                surface.mcp_tools.iter().any(|t| t.ends_with(&format!(": {expected}"))),
                "expected MCP tool '{expected}' in {:?}",
                surface.mcp_tools
            );
        }

        fs::remove_dir_all(&temp_root)?;
        Ok(())
    }
}
