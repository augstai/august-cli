use std::{
    io::{BufRead as _, Write as _},
    path::Path,
};

use anyhow::Result;
use serde_json::{Value, json};

use crate::{
    discovery::discover_surface,
    finding::{FINDING_PATH, TRAJECTORY_PATH, load_finding, replay_finding},
    scanner::{Review, load as load_scanner_imports, save_review_decision},
};

fn tool_definitions() -> Value {
    json!([
        {
            "name": "august_status",
            "description": "Inspect August Cyber workspace status, recorded findings, scanner observation counts, and RL trajectory entries.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "august_routes",
            "description": "Autonomously discover HTTP API routes, RLS policies, and MCP tool handlers in the repository.",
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
            "description": "Load the recorded .august-cyber/finding.json and sanitized scanner observations for the current repository.",
            "inputSchema": {
                "type": "object",
                "properties": {},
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
        }
    ])
}

fn execute_tool(root: &Path, tool_name: &str, arguments: &Value) -> (bool, Value) {
    match tool_name {
        "august_status" => {
            let finding_exists = root.join(FINDING_PATH).is_file();
            let imports = load_scanner_imports(root);
            let trajectory_count = std::fs::read_to_string(root.join(TRAJECTORY_PATH))
                .map(|content| content.lines().filter(|line| !line.trim().is_empty()).count())
                .unwrap_or(0);
            (
                false,
                json!({
                    "project_root": root.display().to_string(),
                    "has_recorded_finding": finding_exists,
                    "scanner_files_loaded": imports.files_loaded,
                    "scanner_observations": imports.observations.len(),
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
                Ok(surface) => (false, serde_json::to_value(surface).unwrap_or_else(|_| json!({}))),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
        }
        "august_findings" => {
            let finding = load_finding(root).ok().map(|rec| rec.finding);
            let imports = load_scanner_imports(root);
            (
                false,
                json!({
                    "finding": finding,
                    "observations": imports.observations,
                    "notices": imports.notices
                }),
            )
        }
        "august_retest" => match load_finding(root).and_then(|rec| replay_finding(&rec.finding)) {
            Ok(result) => (false, serde_json::to_value(result).unwrap_or_else(|_| json!({}))),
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
                return (true, json!({ "error": "decision must be confirm/confirmed, dismiss/dismissed, or candidate" }));
            };
            match save_review_decision(root, selector, decision) {
                Ok(updated) => (false, serde_json::to_value(updated).unwrap_or_else(|_| json!({}))),
                Err(error) => (true, json!({ "error": format!("{error:#}") })),
            }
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
    fn mcp_initializes_and_lists_tools() {
        let temp_root = std::env::temp_dir();
        let init = handle_jsonrpc_line(
            &temp_root,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        );
        assert!(init.is_some());
        let list = handle_jsonrpc_line(
            &temp_root,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        );
        let tools_json = serde_json::to_string(&list).unwrap_or_default();
        assert!(tools_json.contains("august_retest"));
        assert!(tools_json.contains("august_findings"));
    }
}
