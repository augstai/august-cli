use std::{
    io::{BufRead as _, Write as _},
    path::Path,
};

use anyhow::{Context as _, Result};
use serde_json::{Value, json};

use crate::{
    discovery::discover_surface,
    finding::{FINDING_PATH, Finding, TRAJECTORY_PATH, load_finding, replay_finding},
    sarif::build_sarif_report,
    scanner::{Review, load as load_scanner_imports, save_review_decision},
    session_db::SessionDb,
    skills::load_skills,
};

fn read_findings_list_file(root: &Path) -> Vec<Finding> {
    let list_path = root.join(".august-cyber").join("findings.json");
    std::fs::read(&list_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Vec<Finding>>(&bytes).ok())
        .unwrap_or_default()
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "august_status",
            "description": "Inspect August Cyber workspace status, recorded findings, scanner observation counts, active sessions, and RL trajectory entries.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "august_routes",
            "description": "Autonomously discover HTTP API routes (with mounted prefixes), GraphQL operations, RLS policies, MCP tool schemas, sibling-RBAC outliers, and sink leads in the repository.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sample_id": {
                        "type": "string",
                        "description": "Sample resource ID to substitute for route parameters (default '2002')"
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "august_findings",
            "description": "Load recorded findings (.august-cyber/finding.json, findings.json, SessionDb findings) and sanitized scanner observations.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string", "description": "Optional SessionDb session ID" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "august_retest",
            "description": "Replay the captured cross-account HTTP/1.1 finding and owner control request against the local target to verify 200 -> 403 remediation.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "august_review",
            "description": "Persist a human review decision (confirmed, dismissed, or candidate) for a scanner observation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "selector": {
                        "type": "string",
                        "description": "1-based observation index or fingerprint prefix"
                    },
                    "decision": {
                        "type": "string",
                        "enum": ["confirmed", "dismissed", "candidate"]
                    }
                },
                "required": ["selector", "decision"],
                "additionalProperties": false
            }
        },
        {
            "name": "august_session_list",
            "description": "List all autonomous assessment sessions persisted in .august-cyber/session.sqlite.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "august_session_start",
            "description": "Create and seed a new persistent SessionDb security session (assets + OPEN hypotheses from static SurfaceGraph).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Authorized target descriptor (e.g. http://127.0.0.1:8080)" },
                    "goal": { "type": "string", "description": "Optional security assessment objective" },
                    "model": { "type": "string", "description": "Model label (default 'mcp-control-plane')" }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        },
        {
            "name": "august_session_status",
            "description": "Inspect full SessionDb state: exploration DAG, assets, hypotheses summary, findings, permission matrix, and pending approvals.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string", "description": "Optional session ID (defaults to latest)" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "august_session_hint",
            "description": "Queue a live steering hint in SessionDb for active or resumed autonomous workers.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "session_id": { "type": "string" }
                },
                "required": ["text"],
                "additionalProperties": false
            }
        },
        {
            "name": "august_session_approve",
            "description": "Approve or deny a pending PolicyGuard human-in-the-loop request in SessionDb.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "integer", "description": "Approval request ID" },
                    "approved": { "type": "boolean" },
                    "note": { "type": "string" }
                },
                "required": ["id", "approved"],
                "additionalProperties": false
            }
        },
        {
            "name": "august_traffic_search",
            "description": "Search captured HTTP traffic in SessionDb by path substring, status code, or response body substring.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "path": { "type": "string" },
                    "status": { "type": "integer" },
                    "body": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "august_traffic_get",
            "description": "Retrieve full raw HTTP request and response wire transcript for a specific tx_id in SessionDb.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_id": { "type": "integer" }
                },
                "required": ["tx_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "august_perm_matrix",
            "description": "Inspect the multi-role permission matrix and detected cross-role authorization anomalies in SessionDb.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "privileged_role": { "type": "string", "description": "Baseline role name for anomaly diffing (default 'owner')" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "august_hypothesis_list",
            "description": "List hypotheses on the persistent SessionDb hypothesis board (OPEN, TESTING, VERIFIED, REFUTED, PIVOT).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "state": { "type": "string", "enum": ["OPEN", "TESTING", "VERIFIED", "REFUTED", "PIVOT"] }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "august_hypothesis_claim",
            "description": "Atomically claim the highest-confidence OPEN hypothesis into TESTING state for a worker.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "worker_id": { "type": "string" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "august_hypothesis_transition",
            "description": "Transition a hypothesis between OPEN, TESTING, VERIFIED, REFUTED, or PIVOT (VERIFIED requires real traffic tx_ids).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "state": { "type": "string", "enum": ["OPEN", "TESTING", "VERIFIED", "REFUTED", "PIVOT"] },
                    "evidence_tx_ids": { "type": "array", "items": { "type": "integer" } },
                    "reason": { "type": "string" }
                },
                "required": ["id", "state"],
                "additionalProperties": false
            }
        },
        {
            "name": "august_hypothesis_pivot",
            "description": "Mark a parent hypothesis PIVOT and create a linked child OPEN hypothesis for an alternate exploit path.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "parent_id": { "type": "string" },
                    "asset_key": { "type": "string" },
                    "category": { "type": "string" },
                    "title": { "type": "string" },
                    "pivot_reason": { "type": "string" },
                    "confidence": { "type": "number" },
                    "evidence_tx_ids": { "type": "array", "items": { "type": "integer" } }
                },
                "required": ["parent_id", "asset_key", "category", "pivot_reason"],
                "additionalProperties": false
            }
        },
        {
            "name": "august_skill_list",
            "description": "List built-in and workspace security playbook skills available to autonomous workers.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "august_skill_load",
            "description": "Load full markdown testing instructions for a specific security skill by ID or name.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "skill_id": { "type": "string" }
                },
                "required": ["skill_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "august_sarif_export",
            "description": "Export recorded workspace findings and scanner observations as a SARIF 2.1.0 JSON document.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }
    ])
}

fn resolve_mcp_session_id(db: &SessionDb, arguments: &Value) -> Result<String> {
    if let Some(explicit) = arguments.get("session_id").and_then(Value::as_str)
        && !explicit.trim().is_empty()
    {
        return Ok(explicit.trim().to_string());
    }
    db.latest_session()?
        .map(|s| s.session_id)
        .context("No SessionDb session exists yet; call august_session_start or run august attack --agent")
}

fn execute_tool(root: &Path, tool_name: &str, arguments: &Value) -> (bool, Value) {
    match tool_name {
        "august_status" => {
            let finding_exists = root.join(FINDING_PATH).is_file();
            let imports = load_scanner_imports(root);
            let trajectory_count = std::fs::read_to_string(root.join(TRAJECTORY_PATH))
                .map(|content| content.lines().filter(|line| !line.trim().is_empty()).count())
                .unwrap_or(0);
            let session_count = SessionDb::open(root)
                .and_then(|db| db.list_sessions())
                .map(|s| s.len())
                .unwrap_or(0);
            (
                false,
                json!({
                    "project_root": root.display().to_string(),
                    "has_recorded_finding": finding_exists,
                    "scanner_files_loaded": imports.files_loaded,
                    "scanner_observations": imports.observations.len(),
                    "sessions_recorded": session_count,
                    "trajectory_events": trajectory_count
                }),
            )
        }
        "august_routes" => {
            let sample_id = arguments
                .get("sample_id")
                .and_then(Value::as_str)
                .unwrap_or("2002");
            match discover_surface(root, sample_id, None) {
                Ok(surface) => (
                    false,
                    serde_json::to_value(surface).unwrap_or_else(|_| json!({})),
                ),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_findings" => {
            let finding = load_finding(root).ok().map(|rec| rec.finding);
            let all_findings = read_findings_list_file(root);
            let imports = load_scanner_imports(root);
            let session_findings = SessionDb::open(root)
                .ok()
                .and_then(|db| {
                    let sid = resolve_mcp_session_id(&db, arguments).ok()?;
                    db.list_findings(&sid).ok()
                })
                .unwrap_or_default();
            (
                false,
                json!({
                    "finding": finding,
                    "findings_list": all_findings,
                    "session_findings": session_findings,
                    "observations": imports.observations,
                    "notices": imports.notices
                }),
            )
        }
        "august_retest" => match load_finding(root).and_then(|rec| replay_finding(&rec.finding)) {
            Ok(result) => (
                false,
                serde_json::to_value(result).unwrap_or_else(|_| json!({})),
            ),
            Err(error) => (true, json!({ "error": format!("{error:#}") })),
        },
        "august_review" => {
            let selector = arguments
                .get("selector")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let raw_decision = arguments
                .get("decision")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let parsed_decision = match raw_decision {
                "confirm" | "confirmed" => Some(Review::Confirmed),
                "dismiss" | "dismissed" => Some(Review::Dismissed),
                "candidate" => Some(Review::Candidate),
                _ => None,
            };
            let Some(decision) = parsed_decision else {
                return (
                    true,
                    json!({ "error": "decision must be confirm/confirmed, dismiss/dismissed, or candidate" }),
                );
            };
            match save_review_decision(root, selector, decision) {
                Ok(updated) => (
                    false,
                    serde_json::to_value(updated).unwrap_or_else(|_| json!({})),
                ),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_session_list" => match SessionDb::open(root).and_then(|db| db.list_sessions()) {
            Ok(sessions) => (false, json!({ "sessions": sessions })),
            Err(error) => (true, json!({ "error": format!("{error:#}") })),
        },
        "august_session_start" => {
            let target = arguments
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if target.is_empty() {
                return (true, json!({ "error": "target is required" }));
            }
            let goal = arguments.get("goal").and_then(Value::as_str);
            let model = arguments
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or("mcp-control-plane");
            let res = (|| -> Result<Value> {
                let db = SessionDb::open(root)?;
                let sid = db.create_session(target, goal, model)?;
                let surface = discover_surface(root, "2002", None).unwrap_or_default();
                let mut seeded_hypotheses = 0usize;
                for lead in surface.sink_leads.iter().take(25) {
                    let cat = lead
                        .strip_prefix('[')
                        .and_then(|s| s.split_once(']'))
                        .map(|(c, _)| c)
                        .unwrap_or("sink_lead");
                    let key = lead
                        .split_once("] ")
                        .map(|(_, rest)| rest.split(" — ").next().unwrap_or(rest))
                        .unwrap_or(lead.as_str());
                    if db
                        .upsert_hypothesis(&sid, key, cat, lead, 0.85, None, None)
                        .is_ok()
                    {
                        seeded_hypotheses += 1;
                    }
                }
                for r in surface.routes.iter().take(40) {
                    if r.has_param || r.sibling_rbac_outlier {
                        let cat = if r.sibling_rbac_outlier {
                            "sibling_rbac_outlier"
                        } else {
                            "bola"
                        };
                        let key = format!("{} {}", r.method, r.pattern);
                        if db
                            .upsert_hypothesis(
                                &sid,
                                &key,
                                cat,
                                &format!("Verify {cat} on {key}"),
                                if r.sibling_rbac_outlier { 0.9 } else { 0.72 },
                                None,
                                None,
                            )
                            .is_ok()
                        {
                            seeded_hypotheses += 1;
                        }
                    }
                }
                Ok(json!({
                    "session_id": sid,
                    "target": target,
                    "routes_discovered": surface.routes.len(),
                    "seeded_hypotheses": seeded_hypotheses
                }))
            })();
            match res {
                Ok(val) => (false, val),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_session_status" => {
            let res = (|| -> Result<Value> {
                let db = SessionDb::open(root)?;
                let sid = resolve_mcp_session_id(&db, arguments)?;
                Ok(json!({
                    "session_id": sid,
                    "nodes": db.list_nodes(&sid)?,
                    "assets": db.list_assets(&sid)?,
                    "hypotheses": db.list_hypotheses(&sid, None)?,
                    "findings": db.list_findings(&sid)?,
                    "traffic_count": db.traffic_count(&sid)?,
                    "approvals": db.list_approvals(&sid)?,
                    "hints": db.list_human_hints(&sid)?
                }))
            })();
            match res {
                Ok(val) => (false, val),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_session_hint" => {
            let text = arguments
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("");
            let res = (|| -> Result<Value> {
                let db = SessionDb::open(root)?;
                let sid = resolve_mcp_session_id(&db, arguments)?;
                let id = db.add_human_hint(&sid, "mcp-operator", text)?;
                Ok(json!({ "ok": true, "session_id": sid, "hint_id": id }))
            })();
            match res {
                Ok(val) => (false, val),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_session_approve" => {
            let Some(id) = arguments.get("id").and_then(Value::as_i64) else {
                return (true, json!({ "error": "id (integer) is required" }));
            };
            let approved = arguments
                .get("approved")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let note = arguments.get("note").and_then(Value::as_str);
            match SessionDb::open(root).and_then(|db| db.resolve_approval(id, approved, note)) {
                Ok(()) => (
                    false,
                    json!({ "ok": true, "id": id, "status": if approved { "approved" } else { "denied" } }),
                ),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_traffic_search" => {
            let path = arguments.get("path").and_then(Value::as_str);
            let status = arguments
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok());
            let body = arguments.get("body").and_then(Value::as_str);
            let limit = arguments
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(30)
                .clamp(1, 200) as usize;
            let res = (|| -> Result<Value> {
                let db = SessionDb::open(root)?;
                let sid = resolve_mcp_session_id(&db, arguments)?;
                let rows = db.search_traffic(&sid, path, status, body, limit)?;
                Ok(json!({ "session_id": sid, "traffic": rows }))
            })();
            match res {
                Ok(val) => (false, val),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_traffic_get" => {
            let Some(tx_id) = arguments.get("tx_id").and_then(Value::as_u64) else {
                return (true, json!({ "error": "tx_id (integer) is required" }));
            };
            match SessionDb::open(root).and_then(|db| db.get_traffic(tx_id)) {
                Ok(Some(rec)) => (
                    false,
                    serde_json::to_value(rec).unwrap_or_else(|_| json!({})),
                ),
                Ok(None) => (true, json!({ "error": format!("tx_id={tx_id} not found") })),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_perm_matrix" => {
            let priv_role = arguments
                .get("privileged_role")
                .and_then(Value::as_str)
                .unwrap_or("owner");
            let res = (|| -> Result<Value> {
                let db = SessionDb::open(root)?;
                let sid = resolve_mcp_session_id(&db, arguments)?;
                Ok(json!({
                    "session_id": sid,
                    "entries": db.list_perm_matrix(&sid)?,
                    "anomalies": db.diff_permission_matrix(&sid, priv_role)?
                }))
            })();
            match res {
                Ok(val) => (false, val),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_hypothesis_list" => {
            let state = arguments.get("state").and_then(Value::as_str);
            let res = (|| -> Result<Value> {
                let db = SessionDb::open(root)?;
                let sid = resolve_mcp_session_id(&db, arguments)?;
                Ok(json!({
                    "session_id": sid,
                    "hypotheses": db.list_hypotheses(&sid, state)?
                }))
            })();
            match res {
                Ok(val) => (false, val),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_hypothesis_claim" => {
            let worker_id = arguments
                .get("worker_id")
                .and_then(Value::as_str)
                .unwrap_or("mcp-worker");
            let res = (|| -> Result<Value> {
                let db = SessionDb::open(root)?;
                let sid = resolve_mcp_session_id(&db, arguments)?;
                Ok(json!({
                    "session_id": sid,
                    "claimed": db.claim_next_open_hypothesis(&sid, worker_id)?
                }))
            })();
            match res {
                Ok(val) => (false, val),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_hypothesis_transition" => {
            let hid = arguments.get("id").and_then(Value::as_str).unwrap_or("");
            let state = arguments.get("state").and_then(Value::as_str).unwrap_or("");
            let reason = arguments.get("reason").and_then(Value::as_str);
            let txs: Vec<u64> = arguments
                .get("evidence_tx_ids")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default();
            match SessionDb::open(root).and_then(|db| db.transition_hypothesis(hid, state, &txs, reason))
            {
                Ok(updated) => (false, json!({ "hypothesis": updated })),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_hypothesis_pivot" => {
            let parent_id = arguments
                .get("parent_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let asset_key = arguments
                .get("asset_key")
                .and_then(Value::as_str)
                .unwrap_or("");
            let category = arguments
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or("bola");
            let title = arguments
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("");
            let reason = arguments
                .get("pivot_reason")
                .and_then(Value::as_str)
                .unwrap_or("");
            let confidence = arguments
                .get("confidence")
                .and_then(Value::as_f64)
                .unwrap_or(0.75);
            let txs: Vec<u64> = arguments
                .get("evidence_tx_ids")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default();
            match SessionDb::open(root).and_then(|db| {
                db.pivot_hypothesis(parent_id, asset_key, category, title, reason, confidence, &txs)
            }) {
                Ok(child) => (false, json!({ "pivot": child })),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_skill_list" => {
            let skills: Vec<Value> = load_skills(root)
                .into_iter()
                .map(|s| {
                    json!({
                        "id": s.id,
                        "name": s.name,
                        "tags": s.tags,
                        "description": s.description,
                        "custom": s.custom
                    })
                })
                .collect();
            (false, json!({ "skills": skills }))
        }
        "august_skill_load" => {
            let skill_id = arguments
                .get("skill_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let all = load_skills(root);
            match all.iter().find(|s| {
                s.id.eq_ignore_ascii_case(skill_id) || s.name.eq_ignore_ascii_case(skill_id)
            }) {
                Some(s) => (
                    false,
                    json!({
                        "id": s.id,
                        "name": s.name,
                        "tags": s.tags,
                        "description": s.description,
                        "custom": s.custom,
                        "guidance": s.guidance
                    }),
                ),
                None => (true, json!({ "error": format!("Skill '{skill_id}' not found") })),
            }
        }
        "august_sarif_export" => {
            let mut findings = read_findings_list_file(root);
            if findings.is_empty()
                && let Ok(single) = load_finding(root)
            {
                findings.push(single.finding);
            }
            let surface = discover_surface(root, "2002", None).ok();
            let doc = build_sarif_report(&findings, surface.as_ref());
            (false, doc)
        }
        other => (true, json!({ "error": format!("Unknown tool: {other}") })),
    }
}

pub fn handle_jsonrpc_line(root: &Path, line: &str) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed: Value = match serde_json::from_str(trimmed) {
        Ok(val) => val,
        Err(_) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error" }
            }));
        }
    };

    let method = parsed.get("method").and_then(Value::as_str).unwrap_or_default();
    let request_id = parsed.get("id").cloned();

    // JSON-RPC notifications have no id and expect no response.
    request_id.as_ref()?;
    let id = request_id.unwrap_or(Value::Null);

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "august-cyber",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": tool_definitions()
            }
        })),
        "tools/call" => {
            let params = parsed.get("params").unwrap_or(&Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or_default();
            let arguments = params.get("arguments").unwrap_or(&Value::Null);
            let (is_error, payload) = execute_tool(root, name, arguments);
            let rendered_text =
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": rendered_text }],
                    "isError": is_error
                }
            }))
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        })),
    }
}

pub fn serve_stdio(root: &Path) -> Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line_result in stdin.lock().lines() {
        let line = line_result?;
        if let Some(reply) = handle_jsonrpc_line(root, &line) {
            let encoded = serde_json::to_vec(&reply)?;
            stdout.write_all(&encoded)?;
            stdout.write_all(b"\n")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_initializes_and_lists_expanded_control_plane_tools() {
        let temp_root = std::env::temp_dir().join(format!("august-mcp-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_root);
        let init = handle_jsonrpc_line(
            &temp_root,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        );
        assert!(init.is_some());
        let list = handle_jsonrpc_line(
            &temp_root,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        )
        .expect("tools/list reply");
        let tools_arr = list
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .expect("tools array");
        assert!(tools_arr.len() >= 18, "expected >=18 MCP tools, got {}", tools_arr.len());

        let tools_json = serde_json::to_string(&list).unwrap_or_default();
        for expected in [
            "august_retest",
            "august_findings",
            "august_session_start",
            "august_hypothesis_list",
            "august_hypothesis_claim",
            "august_hypothesis_transition",
            "august_hypothesis_pivot",
            "august_traffic_search",
            "august_skill_list",
            "august_sarif_export",
        ] {
            assert!(tools_json.contains(expected), "missing MCP tool {expected}");
        }
        let _ = std::fs::remove_dir_all(&temp_root);
    }
}
