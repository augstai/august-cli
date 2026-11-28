use std::{collections::BTreeMap, fs, path::Path};

use anyhow::{Context as _, Result};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::{discovery::RepoSurface, finding::Finding};

fn fingerprint_for(rule_id: &str, file: &str, line: u32, message: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(file.as_bytes());
    hasher.update(b"|");
    hasher.update(line.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(message.as_bytes());
    hex::encode(hasher.finalize())[..32].to_string()
}

fn sarif_level(severity: Option<&str>) -> &'static str {
    match severity.unwrap_or("high").to_ascii_lowercase().as_str() {
        "critical" | "high" | "error" => "error",
        "medium" | "warning" => "warning",
        _ => "note",
    }
}

/// Builds a valid SARIF 2.1.0 report suitable for GitHub Code Scanning (`upload-sarif`).
pub fn build_sarif_report(findings: &[Finding], surface: Option<&RepoSurface>) -> Value {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::new();

    for finding in findings {
        let cat = finding.category.as_deref().unwrap_or("bola");
        let rule_id = format!("august/{cat}");
        rules_map.entry(rule_id.clone()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "name": format!("AugustCyber_{}", cat.to_ascii_uppercase()),
                "shortDescription": { "text": format!("August Cyber confirmed {cat} vulnerability") },
                "helpUri": "https://august.so/advisories",
                "defaultConfiguration": { "level": sarif_level(finding.severity.as_deref()) }
            })
        });

        let line = finding.line.max(1);
        let fp = fingerprint_for(&rule_id, &finding.source, line, &finding.title);
        results.push(json!({
            "ruleId": rule_id,
            "level": sarif_level(finding.severity.as_deref()),
            "message": { "text": finding.title },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": finding.source },
                    "region": { "startLine": line }
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": fp
            }
        }));
    }

    if let Some(surf) = surface {
        for route in &surf.routes {
            if !route.sibling_rbac_outlier {
                continue;
            }
            let rule_id = "august/sibling-rbac-outlier".to_string();
            rules_map.entry(rule_id.clone()).or_insert_with(|| {
                json!({
                    "id": rule_id,
                    "name": "SiblingRbacOutlier",
                    "shortDescription": { "text": "Route missing auth/RBAC guard enforced by sibling routes" },
                    "helpUri": "https://august.so/advisories",
                    "defaultConfiguration": { "level": "warning" }
                })
            });
            let msg = format!(
                "Sibling RBAC outlier on {} {} ({})",
                route.method, route.pattern, route.framework
            );
            let line = route.line.max(1);
            let fp = fingerprint_for(&rule_id, &route.source, line, &msg);
            results.push(json!({
                "ruleId": rule_id,
                "level": "warning",
                "message": { "text": msg },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": route.source },
                        "region": { "startLine": line }
                    }
                }],
                "partialFingerprints": {
                    "primaryLocationLineHash": fp
                }
            }));
        }

        for lead in &surf.sink_leads {
            // Format: "<path>:<line>: [<tag>] <message>"
            let Some((loc, rest)) = lead.split_once(": [") else {
                continue;
            };
            let Some((file, line_str)) = loc.rsplit_once(':') else {
                continue;
            };
            let Some((tag, detail)) = rest.split_once("] ") else {
                continue;
            };
            let line: u32 = line_str.parse().unwrap_or(1).max(1);
            let rule_id = format!("august/{tag}");
            rules_map.entry(rule_id.clone()).or_insert_with(|| {
                json!({
                    "id": rule_id,
                    "name": format!("SinkLead_{}", tag.replace('-', "_")),
                    "shortDescription": { "text": format!("High-signal security sink lead ({tag})") },
                    "helpUri": "https://august.so/advisories",
                    "defaultConfiguration": { "level": "warning" }
                })
            });
            let fp = fingerprint_for(&rule_id, file, line, detail);
            results.push(json!({
                "ruleId": rule_id,
                "level": "warning",
                "message": { "text": detail },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": file },
                        "region": { "startLine": line }
                    }
                }],
                "partialFingerprints": {
                    "primaryLocationLineHash": fp
                }
            }));
        }
    }

    let rules: Vec<Value> = rules_map.into_values().collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "August Cyber CLI",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://august.so",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

pub fn write_sarif_file(path: &Path, report: &Value) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("Cannot create SARIF parent directory {}", parent.display()))?;
    }
    let body = serde_json::to_string_pretty(report)?;
    fs::write(path, body).with_context(|| format!("Cannot write SARIF file {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_sarif_2_1_0_with_findings_and_sink_leads() {
        let findings = vec![Finding {
            title: "Cross-account BOLA on GET /users/1002/documents/2002".to_string(),
            request: "GET /users/1002/documents/2002 HTTP/1.1\r\n\r\n".to_string(),
            response: "HTTP/1.1 200 OK\r\n\r\n{}".to_string(),
            source: "app.py".to_string(),
            line: 42,
            severity: Some("high".to_string()),
            category: Some("bola".to_string()),
            evidence_refs: Vec::new(),
            chain_setup: Vec::new(),
            retest: None,
        }];
        let mut surface = RepoSurface::default();
        surface.sink_leads.push(
            "src/server.ts:81: [cors-prefix-bypass] Loopback origin matched with startsWith()".to_string(),
        );

        let sarif = build_sarif_report(&findings, Some(&surface));
        assert_eq!(sarif["version"], "2.1.0");
        let results = sarif["runs"][0]["results"].as_array().expect("results array");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["ruleId"], "august/bola");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[1]["ruleId"], "august/cors-prefix-bypass");
    }
}
