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
    IGNORED_DIRS.contains(&name)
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
                "rs" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "py" | "go" | "sql"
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
    let collapsed = with_slash.replace("//", "/");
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

fn is_public_control_path(pattern: &str) -> bool {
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
    ) || trimmed.ends_with("/health")
        || trimmed.ends_with("/healthz")
        || trimmed.starts_with("/public/")
        || trimmed.starts_with("/.well-known/")
}

fn is_route_boundary_line(trimmed: &str) -> bool {
    trimmed.starts_with("@app.")
        || trimmed.starts_with("@router.")
        || trimmed.starts_with("@bp.")
        || trimmed.starts_with("@api.")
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
        || trimmed.starts_with("this.fastify.")
}

fn has_file_level_router_auth(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    let header: String = content
        .lines()
        .take(100)
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();
    (header.contains("apirouter(") && header.contains("dependencies=["))
        || (header.contains("router.use(")
            && (header.contains("auth") || header.contains("protect") || header.contains("guard")))
        || lower.contains("addhook('prehandler'")
        || lower.contains("addhook(\"prehandler\"")
        || lower.contains("entitiesmustbeownedbycurrentproject")
}

fn collect_guarded_config_idents(content: &str) -> BTreeSet<String> {
    let mut idents = BTreeSet::new();
    let lines: Vec<&str> = content.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("const ")
            && let Some((name_part, _)) = rest.split_once('=')
        {
            let name = name_part.split(':').next().unwrap_or("").trim();
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                let end = (i + 25).min(lines.len());
                let block = lines[i..end].join("\n").to_ascii_lowercase();
                if (block.contains("securityaccess.") && !block.contains("securityaccess.public("))
                    || block.contains("platformadminonly")
                    || block.contains("prehandler")
                {
                    idents.insert(name.to_string());
                }
            }
        }
    }
    idents
}

fn extract_handler_window(lines: &[&str], center_idx: usize) -> String {
    // Walk up to 6 lines above, stopping if we hit an earlier route handler or empty separator after a def/closing brace
    let mut start = center_idx;
    let min_start = center_idx.saturating_sub(6);
    while start > min_start {
        let prev = lines[start - 1].trim();
        if prev.is_empty() || prev == "}" || prev.starts_with("return ") {
            break;
        }
        start -= 1;
    }

    // Walk down up to 35 lines, stopping at the next route decorator / registration or next top-level def/function
    let mut end = (center_idx + 1).min(lines.len());
    let max_end = (center_idx + 36).min(lines.len());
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

    // Explicit public overrides class/file auth
    if lower.contains("securityaccess.public(")
        || lower.contains("publicendpointguard")
        || lower.contains("allowany")
        || lower.contains("@public()")
    {
        return false;
    }

    if file_router_auth || class_auth {
        return true;
    }

    // Check Fastify/Express referenced route config constants (e.g. app.get('/', GetPlatformWebhookRequest, ...))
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
        "platformadminonly",
        "login_required",
        "admin_required",
        "is_admin_or_owner_required",
        "rbac_permission_required",
        "permission_required",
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
        "\"admin\"",
        "'admin'",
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

/// Pass 1: Build cross-file mount prefix maps for Fastify/Express (`register(ctrl, { prefix })`),
/// Flask (`register_blueprint(bp, url_prefix=...)`), and Django (`path("prefix/", include("mod.urls"))`).
fn build_mount_prefix_map(file_contents: &[(String, String)]) -> BTreeMap<String, String> {
    let mut prefix_by_rel: BTreeMap<String, String> = BTreeMap::new();
    let mut django_include_prefix: BTreeMap<String, String> = BTreeMap::new();

    for (rel, content) in file_contents {
        // TS/JS Fastify `register(ident, { prefix: '/v1/...' })` & Express `use('/v1/...', ident)`
        if rel.ends_with(".ts") || rel.ends_with(".js") || rel.ends_with(".mjs") {
            let mut imports: BTreeMap<String, String> = BTreeMap::new();
            let base_dir = Path::new(rel).parent().unwrap_or_else(|| Path::new(""));
            for line in content.lines() {
                let t = line.trim();
                if t.starts_with("import ") && t.contains(" from ")
                    && let Some((_, from_part)) = t.split_once(" from ")
                    && let Some(spec) = extract_first_quoted(from_part)
                {
                    let resolved = resolve_ts_import(base_dir, &spec);
                    if let Some(br_start) = t.find('{')
                        && let Some(br_end) = t[br_start + 1..].find('}')
                    {
                        for sym in t[br_start + 1..br_start + 1 + br_end].split(',') {
                            let name = sym.split(" as ").last().unwrap_or("").trim();
                            if !name.is_empty() {
                                imports.insert(name.to_string(), resolved.clone());
                            }
                        }
                    } else if let Some(rest) = t.strip_prefix("import ")
                        && let Some((default_sym, _)) = rest.split_once(" from ")
                    {
                        let name = default_sym.trim();
                        if !name.is_empty() && !name.contains(' ') {
                            imports.insert(name.to_string(), resolved);
                        }
                    }
                }
            }

            let lines: Vec<&str> = content.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                if line.contains(".register(") {
                    let window = lines[idx..(idx + 4).min(lines.len())].join(" ");
                    if let Some(reg_pos) = window.find(".register(") {
                        let after = &window[reg_pos + ".register(".len()..];
                        let ident = after
                            .split([',', ')', ' ', '\t'])
                            .find(|s| !s.is_empty())
                            .unwrap_or("");
                        if let Some(p_pos) = after.find("prefix")
                            && let Some(pref) = extract_first_quoted(&after[p_pos..])
                            && let Some(target_stem) = imports.get(ident)
                        {
                            let norm = normalize_route_path(&pref);
                            if norm != "/" {
                                prefix_by_rel.entry(target_stem.clone()).or_insert(norm);
                            }
                        }
                    }
                }
            }
        }

        // Django `path("api/workspaces/", include("plane.app.urls"))`
        if rel.ends_with(".py") && (rel.ends_with("urls.py") || rel.contains("/urls/")) {
            let lines: Vec<&str> = content.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                if (line.contains("path(") || line.contains("re_path(")) && line.contains("include(")
                {
                    let window = lines[idx..(idx + 3).min(lines.len())].join(" ");
                    if let Some(p_pos) = window.find("path(")
                        && let Some(inc_pos) = window.find("include(")
                    {
                        let p_arg = extract_first_quoted(&window[p_pos + 5..inc_pos]);
                        let m_arg = extract_first_quoted(&window[inc_pos + 8..]);
                        if let (Some(pref), Some(mod_path)) = (p_arg, m_arg) {
                            let mod_rel = mod_path.replace('.', "/");
                            let clean_pref = normalize_route_path(&pref);
                            if clean_pref != "/" {
                                django_include_prefix.insert(mod_rel, clean_pref);
                            }
                        }
                    }
                }
            }
        }
    }

    // Match resolved stems and Django include module paths against actual repo relative paths
    let mut final_map: BTreeMap<String, String> = BTreeMap::new();
    for (rel, _) in file_contents {
        let stem = rel
            .trim_end_matches(".ts")
            .trim_end_matches(".js")
            .trim_end_matches(".mjs");
        if let Some(pref) = prefix_by_rel.get(stem) {
            final_map.insert(rel.clone(), pref.clone());
        } else {
            // Also check suffix match for monorepo path aliases
            for (k, pref) in &prefix_by_rel {
                if !k.is_empty() && (stem == k || stem.ends_with(&format!("/{k}"))) {
                    final_map.insert(rel.clone(), pref.clone());
                    break;
                }
            }
        }
        if rel.ends_with(".py") {
            let py_stem = rel.trim_end_matches(".py").trim_end_matches("/__init__");
            for (mod_rel, pref) in &django_include_prefix {
                if py_stem == mod_rel || py_stem.ends_with(&format!("/{mod_rel}")) {
                    final_map.insert(rel.clone(), pref.clone());
                    break;
                }
            }
        }
    }
    final_map
}

fn resolve_ts_import(base_dir: &Path, spec: &str) -> String {
    let clean = spec
        .trim_end_matches(".js")
        .trim_end_matches(".ts")
        .trim_end_matches(".mjs");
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

fn extract_nestjs_decorator_arg(line: &str, decorator: &str) -> Option<String> {
    let pos = line.find(decorator)?;
    let after = &line[pos + decorator.len()..];
    let close = after.find(')').unwrap_or(after.len());
    let arg = after[..close].trim();
    if arg.is_empty() {
        return Some("/".to_string());
    }
    if let Some(q) = extract_first_quoted(arg) {
        return Some(q);
    }
    // Handle enum tokens like `@Controller(ApiPath.ApplicationRegistrationClaim)`
    if let Some(last_seg) = arg.rsplit('.').next() {
        let clean = last_seg.trim();
        if !clean.is_empty() && clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Some(format!("/{}", clean.to_ascii_lowercase()));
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

fn extract_mcp_tools(rel_path: &str, lines: &[&str], out: &mut Vec<String>) {
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if (trimmed.contains("server.tool(") || trimmed.contains("server.registerTool("))
            && let Some(name) = extract_first_quoted(trimmed)
            && !name.is_empty()
            && name.len() <= 64
            && !name.contains(' ')
            && name != "inputSchema"
        {
            out.push(format!("{rel_path}:{}: {name}", idx + 1));
            continue;
        }
        if trimmed.starts_with("@mcp.tool") {
            for next in lines.iter().skip(idx + 1).take(4) {
                let nt = next.trim();
                if let Some(rest) = nt.strip_prefix("async def ").or_else(|| nt.strip_prefix("def ")) {
                    let fn_name = rest.split('(').next().unwrap_or("").trim();
                    if !fn_name.is_empty() {
                        out.push(format!("{rel_path}:{}: {fn_name}", idx + 1));
                    }
                    break;
                }
            }
            continue;
        }
        // Static TS/JS MCP tool schemas (`name: TOOL_NAMES.FOO` or `name: "foo"` near `inputSchema`)
        if (trimmed.starts_with("name:") || trimmed.contains(" name:"))
            && !trimmed.contains("inputSchema")
        {
            let window = lines[idx..(idx + 12).min(lines.len())].join(" ");
            if window.contains("inputSchema") {
                if let Some(after_name) = trimmed.split("name:").nth(1) {
                    if let Some(q) = extract_first_quoted(after_name) {
                        if !q.is_empty() && q.len() <= 64 && !q.contains(' ') {
                            out.push(format!("{rel_path}:{}: {q}", idx + 1));
                        }
                    } else {
                        let tok = after_name
                            .trim()
                            .trim_end_matches(',')
                            .trim();
                        if tok.starts_with("TOOL_NAMES.") {
                            let short = tok.trim_start_matches("TOOL_NAMES.");
                            if !short.is_empty() {
                                out.push(format!("{rel_path}:{}: {short}", idx + 1));
                            }
                        }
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
    let is_template_or_prompt_file = lower_rel.contains("prompt")
        || lower_rel.contains("template")
        || lower_rel.contains("email-sender")
        || lower_rel.contains("cache");

    for (idx, line) in lines.iter().enumerate() {
        if surface.sink_leads.len() >= 40 {
            break;
        }
        let trimmed = line.trim();
        let lower_trimmed = trimmed.to_ascii_lowercase();

        // 1. CORS prefix bypass: require CORS/Origin context, not generic SSRF/URL checks
        if lower_trimmed.contains("startswith(")
            && (lower_trimmed.contains("origin")
                || ((lower_trimmed.contains("127.0.0.1") || lower_trimmed.contains("localhost"))
                    && {
                        let s = idx.saturating_sub(5);
                        let e = (idx + 5).min(lines.len());
                        let ctx = lines[s..e].join(" ").to_ascii_lowercase();
                        ctx.contains("cors")
                            || ctx.contains("access-control-allow-origin")
                            || ctx.contains("allowedorigin")
                            || ctx.contains("headers.origin")
                            || ctx.contains("req.headers['origin']")
                    }))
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
            && !is_template_or_prompt_file
            && (trimmed.contains("/api/") || trimmed.contains("/v2/"))
            && ((trimmed.contains("f\"") && trimmed.contains("/{"))
                || (trimmed.contains("f'") && trimmed.contains("/{"))
                || (trimmed.contains('`') && trimmed.contains("/${")))
            && !lower_trimmed.contains("path.join")
            && !lower_trimmed.contains("readfile")
            && !lower_trimmed.contains("prompts/")
            && !lower_trimmed.contains("templates/")
            && !lower_trimmed.contains("cache")
            && !lower_trimmed.contains(".md")
            && !lower_trimmed.contains(".html")
            && !lower_trimmed.contains(".hbs")
            && {
                let s = idx.saturating_sub(2);
                let e = (idx + 3).min(lines.len());
                let ctx = lines[s..e].join(" ").to_ascii_lowercase();
                ctx.contains("http")
                    || ctx.contains("fetch(")
                    || ctx.contains("axios")
                    || ctx.contains("requests.")
                    || ctx.contains("httpx.")
                    || ctx.contains("client.")
                    || ctx.contains("url")
                    || ctx.contains("endpoint")
            }
        {
            surface.sink_leads.push(format!(
                "{rel_path}:{}: [unencoded-url-path] Dynamic HTTP API path segment without URL encoding in file",
                idx + 1
            ));
        } else if (lower_trimmed.contains("callback") && lower_trimmed.contains("@get("))
            || (lower_trimmed.contains("callback") && lower_trimmed.contains("route("))
        {
            let e = (idx + 35).min(lines.len());
            let ctx = lines[idx..e].join("\n").to_ascii_lowercase();
            let is_public_oauth = ctx.contains("state")
                && ctx.contains("code")
                && (ctx.contains("publicendpointguard")
                    || ctx.contains("securityaccess.public")
                    || ctx.contains("oauth")
                    || ctx.contains("claim"));
            let binds_browser_session = ctx.contains("sessioncookie")
                || ctx.contains("session_token")
                || ctx.contains("resolvesession")
                || ctx.contains("req.cookies")
                || ctx.contains("request.cookies")
                || ctx.contains("state_cookie");
            if is_public_oauth && !binds_browser_session {
                surface.sink_leads.push(format!(
                    "{rel_path}:{}: [oauth-callback-csrf] Public OAuth callback consumes state without browser-session binding",
                    idx + 1
                ));
            }
        }
    }
}

fn inspect_file(
    rel_path: &str,
    content: &str,
    sample_id: &str,
    composed_prefix: Option<&str>,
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

    // 2. NestJS Controllers & GraphQL Resolvers (TypeScript)
    if rel_path.ends_with(".ts") {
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
                    ctrl_prefix = extract_nestjs_decorator_arg(trimmed, "@Controller(");
                    // Check class-level guards within 6 lines of @Controller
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
                            && let Some(raw_path) = extract_nestjs_decorator_arg(trimmed, dec)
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
                            // Find the TypeScript method name within the next 10 lines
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

            // FastAPI explicit method decorators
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

            // Flask / flask-restx `.route(...)` decorator
            if trimmed.starts_with('@') && trimmed.contains(".route(") {
                let dec_window = lines[idx..(idx + 4).min(lines.len())].join(" ");
                let Some(raw_path) = extract_quoted_path(&dec_window) else {
                    continue;
                };
                let full_pattern = join_prefix(effective_prefix.as_deref(), &raw_path);
                let (probe_path, has_param) = materialize_probe_path(&full_pattern, sample_id);

                // Check if this decorator attaches to a flask-restx Resource class or a function
                let mut target_class: Option<String> = None;
                for next in lines.iter().skip(idx + 1).take(12) {
                    let nt = next.trim();
                    if nt.starts_with("class ") {
                        let cname = nt["class ".len()..]
                            .split(['(', ':'])
                            .next()
                            .unwrap_or("")
                            .trim();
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
                    for (meth, meth_line) in meth_list {
                        let auth = detect_auth_hint_ex(
                            &lines,
                            *meth_line,
                            file_router_auth,
                            false,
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

            // flask-restx `api.add_resource(MyResource, "/path")`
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

    // 5. Generic Express / Hono / Fastify / Go / Rust routes (supporting multiline calls like `app.get(\n  '/...'`)
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('*') {
            continue;
        }

        for (needle, method, framework) in [
            (".get(", "GET", "http_router"),
            (".post(", "POST", "http_router"),
            (".put(", "PUT", "http_router"),
            (".patch(", "PATCH", "http_router"),
            (".delete(", "DELETE", "http_router"),
            (".all(", "ALL", "http_router"),
            ("#[get(", "GET", "rust_attr"),
            ("#[post(", "POST", "rust_attr"),
            ("#[put(", "PUT", "rust_attr"),
            ("#[delete(", "DELETE", "rust_attr"),
            (".route(", "GET", "axum_router"),
            ("HandleFunc(", "GET", "go_http"),
        ] {
            if let Some(pos) = trimmed.find(needle) {
                // Avoid matching Map.get(...) or headers.get(...) unless receiver looks like a router/app/fastify
                if framework == "http_router" {
                    let recv = trimmed[..pos].trim_end();
                    let lower_recv = recv.to_ascii_lowercase();
                    let looks_like_router = lower_recv.ends_with("app")
                        || lower_recv.ends_with("router")
                        || lower_recv.ends_with("fastify")
                        || lower_recv.ends_with("server")
                        || lower_recv.ends_with("instance")
                        || lower_recv.ends_with("api")
                        || lower_recv.ends_with("r")
                        || lower_recv.ends_with("e")
                        || lower_recv.ends_with("hono");
                    if !looks_like_router {
                        continue;
                    }
                }

                let call_window = if trimmed[pos + needle.len()..].trim().is_empty() {
                    lines[idx..(idx + 3).min(lines.len())].join(" ")
                } else {
                    trimmed[pos..].to_string()
                };
                if let Some(raw_path) = extract_quoted_path(&call_window) {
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

        // Rust raw HTTP path matchers
        if rel_path.ends_with(".rs")
            && (trimmed.contains("strip_prefix(\"/")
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
                has_auth_hint: detect_auth_hint_ex(&lines, idx, file_router_auth, false, &guarded_configs),
                sibling_rbac_outlier: false,
            });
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
    collect_repo_files(&canonical_root, &canonical_root, max_files, &mut files, &mut skipped_by_cap)?;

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

    // Pass 1: cross-file mount-prefix composition (Fastify/Express/Django)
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
            &mut surface,
            &mut admin_guarded_routes,
        );
    }

    // Deduplicate routes by (method, pattern, source) so distinct files sharing a local path never drop each other
    let mut seen = BTreeSet::new();
    surface.routes.retain(|route| {
        seen.insert((
            route.method.clone(),
            route.pattern.clone(),
            route.source.clone(),
        ))
    });

    // Sibling-route RBAC parity diffing:
    // 1. Flag unguarded non-public routes inside files where sibling routes enforce auth/RBAC.
    // 2. Flag routes under an admin prefix (e.g. /admin/...) that lack admin guard when a sibling under the same prefix has an admin guard.
    let mut file_auth_stats: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut prefix_admin_stats: BTreeMap<(String, String), usize> = BTreeMap::new();
    for route in &surface.routes {
        if is_public_control_path(&route.pattern) {
            continue;
        }
        let entry = file_auth_stats.entry(route.source.clone()).or_insert((0, 0));
        entry.0 += 1;
        if route.has_auth_hint {
            entry.1 += 1;
        }
        if let Some(first_seg) = route.pattern.split('/').find(|s| !s.is_empty())
            && admin_guarded_routes.contains(&(route.source.clone(), route.line))
        {
            *prefix_admin_stats
                .entry((route.source.clone(), first_seg.to_string()))
                .or_insert(0) += 1;
        }
    }

    for route in &mut surface.routes {
        if is_public_control_path(&route.pattern) {
            continue;
        }
        if let Some(&(total, guarded)) = file_auth_stats.get(&route.source)
            && total >= 2
            && guarded >= 1
            && !route.has_auth_hint
        {
            route.sibling_rbac_outlier = true;
        }
        if let Some(first_seg) = route.pattern.split('/').find(|s| !s.is_empty())
            && prefix_admin_stats
                .get(&(route.source.clone(), first_seg.to_string()))
                .copied()
                .unwrap_or(0)
                >= 1
            && !admin_guarded_routes.contains(&(route.source.clone(), route.line))
        {
            route.sibling_rbac_outlier = true;
        }
    }

    // Rank sibling RBAC outliers first, then parameterized / unguarded routes for BOLA testing.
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
        fs::write(
            temp_root.join("api/unit.spec.ts"),
            "app.post('/spec-should-not-appear', () => {});\n",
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
    fn discovers_nestjs_graphql_django_and_flask_methods_and_params() -> Result<()> {
        let temp_root = std::env::temp_dir().join(format!("august-disc-multi-{}", std::process::id()));
        if temp_root.exists() {
            fs::remove_dir_all(&temp_root)?;
        }
        fs::create_dir_all(temp_root.join("nest"))?;
        fs::create_dir_all(temp_root.join("django_app"))?;
        fs::create_dir_all(temp_root.join("flask_app"))?;

        fs::write(
            temp_root.join("nest/items.controller.ts"),
            "@Controller('items')\n@UseGuards(WorkspaceAuthGuard)\nexport class ItemsController {\n  @Get()\n  list() {}\n  @Post(':id/claim')\n  claim() {}\n}\n",
        )?;
        fs::write(
            temp_root.join("nest/items.resolver.ts"),
            "@Resolver()\n@UseGuards(WorkspaceAuthGuard)\nexport class ItemsResolver {\n  @Mutation(() => Boolean)\n  async deleteItem() { return true; }\n}\n",
        )?;
        fs::write(
            temp_root.join("django_app/urls.py"),
            "urlpatterns = [\n  path('workspaces/<str:slug>/intakes/<uuid:intake_id>/', IntakeViewSet.as_view({'get': 'list', 'post': 'create'})),\n]\n",
        )?;
        fs::write(
            temp_root.join("flask_app/app.py"),
            "@app.route('/health')\ndef health():\n  return {'ok': True}\n\n@app.route('/preview', methods=['POST'])\ndef preview():\n  return {}\n\n@app.route('/users/<user_id>/documents/<doc_id>')\ndef get_doc(user_id, doc_id):\n  return {}\n\n@app.route('/admin/users')\ndef admin_list():\n  require_admin()\n  return {}\n\n@app.route('/admin/users/<user_id>')\ndef admin_detail(user_id):\n  require_auth()\n  return {}\n",
        )?;

        let surface = discover_surface(&temp_root, "2002", None)?;
        assert!(surface.routes.iter().any(|r| r.framework == "nestjs_http" && r.method == "GET" && r.pattern == "/items"));
        assert!(surface.routes.iter().any(|r| r.framework == "nestjs_http" && r.method == "POST" && r.pattern == "/items/:id/claim" && r.has_param));
        assert!(surface.routes.iter().any(|r| r.framework == "nestjs_graphql" && r.method == "MUTATION" && r.pattern == "graphql:deleteItem"));
        assert!(surface.routes.iter().any(|r| r.framework == "django_drf" && r.method == "GET" && r.pattern == "/workspaces/<str:slug>/intakes/<uuid:intake_id>" && r.has_param && r.probe_path == "/workspaces/2002/intakes/2002"));
        assert!(surface.routes.iter().any(|r| r.framework == "django_drf" && r.method == "POST" && r.pattern == "/workspaces/<str:slug>/intakes/<uuid:intake_id>"));
        assert!(surface.routes.iter().any(|r| r.framework == "flask" && r.method == "POST" && r.pattern == "/preview"));
        let doc = surface.routes.iter().find(|r| r.pattern == "/users/<user_id>/documents/<doc_id>").expect("flask doc route");
        assert!(doc.has_param);
        assert_eq!(doc.probe_path, "/users/2002/documents/2002");
        let health = surface.routes.iter().find(|r| r.pattern == "/health").expect("health route");
        assert!(!health.has_auth_hint);
        assert!(!health.sibling_rbac_outlier);
        let admin_outlier = surface.routes.iter().find(|r| r.pattern == "/admin/users/<user_id>").expect("admin detail");
        assert!(admin_outlier.sibling_rbac_outlier);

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
        // Non-CORS SSRF check should NOT trigger [cors-prefix-bypass]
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
}
