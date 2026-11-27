use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use serde_json::{Value, json};

use crate::auth::{Credentials, LlmProvider};

fn parse_retry_delay_secs(headers: &reqwest::header::HeaderMap, attempt: u32) -> u64 {
    let header_secs = headers
        .get("retry-after")
        .or_else(|| headers.get("x-ratelimit-reset-requests"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().trim_end_matches('s').parse::<u64>().ok());
    let fallback = 1u64 << attempt.min(4);
    header_secs.unwrap_or(fallback).clamp(1, 30)
}

/// Resolves the effective model ID for the active provider. If the user left the CLI default
/// (`august-cybercart-pro` or `august-cybercart-flash`) while running against a BYOK provider,
/// map it cleanly to that provider's configured or default model.
pub fn resolve_model_for_provider(creds: &Credentials, requested_model: &str) -> String {
    let trimmed = requested_model.trim();
    if creds.provider == LlmProvider::Cybercart {
        return trimmed.to_string();
    }
    let is_cybercart_default = matches!(
        trimmed,
        "" | "august-cybercart-pro" | "august-cybercart-flash" | "auto"
    );
    if is_cybercart_default {
        if let Some(custom) = &creds.default_model
            && !custom.trim().is_empty()
        {
            return custom.trim().to_string();
        }
        if trimmed == "august-cybercart-flash" {
            return creds.provider.default_fast_model().to_string();
        }
        return creds.provider.default_model().to_string();
    }
    trimmed.to_string()
}

/// Calls either an OpenAI-compatible `/chat/completions` endpoint (CyberCART, OpenAI, OpenRouter,
/// Gemini OpenAI-compat, Ollama) OR Anthropic's native `/messages` endpoint, returning an
/// OpenAI-shaped assistant message JSON object `{ "role": "assistant", "content": ..., "tool_calls": ... }`.
pub fn chat_completion_message(
    creds: &Credentials,
    requested_model: &str,
    messages: &[Value],
    tools: Option<&[Value]>,
    max_tokens: u32,
) -> Result<Value> {
    let model = resolve_model_for_provider(creds, requested_model);
    if creds.provider == LlmProvider::Anthropic {
        call_anthropic_messages(creds, &model, messages, tools, max_tokens)
    } else {
        call_openai_compat(creds, &model, messages, tools, max_tokens)
    }
}

pub fn chat_completion_text(
    creds: &Credentials,
    requested_model: &str,
    system_prompt: &str,
    user_prompt: &str,
    max_tokens: u32,
) -> Result<String> {
    let messages = vec![
        json!({ "role": "system", "content": system_prompt }),
        json!({ "role": "user", "content": user_prompt }),
    ];
    let msg = chat_completion_message(creds, requested_model, &messages, None, max_tokens)?;
    msg.get("content")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .with_context(|| format!("{} response contained no assistant text content", creds.provider.label()))
}

fn call_openai_compat(
    creds: &Credentials,
    model: &str,
    messages: &[Value],
    tools: Option<&[Value]>,
    max_tokens: u32,
) -> Result<Value> {
    let endpoint = format!("{}/chat/completions", creds.api_base.trim_end_matches('/'));
    let provider_label = creds.provider.label();
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(75))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Cannot build LLM HTTP client")?;

    let mut payload = json!({
        "model": model,
        "messages": messages,
        "temperature": 0.1,
        "max_tokens": max_tokens
    });
    if let Some(t) = tools
        && !t.is_empty()
    {
        payload["tools"] = json!(t);
        payload["tool_choice"] = json!("auto");
    }

    const MAX_ATTEMPTS: u32 = 5;
    for attempt in 0..MAX_ATTEMPTS {
        let mut req = client.post(&endpoint).json(&payload);
        if !creds.api_key.is_empty() && creds.api_key != "ollama-local-no-key" {
            req = req.bearer_auth(&creds.api_key);
        }
        if creds.provider == LlmProvider::Openrouter {
            req = req
                .header("HTTP-Referer", "https://august.so")
                .header("X-Title", "August Cyber CLI");
        }
        let resp = req
            .send()
            .with_context(|| format!("Cannot reach {provider_label} at {endpoint}"))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let raw = resp.text().unwrap_or_default();

        if matches!(status.as_u16(), 429 | 502 | 503 | 504) && attempt + 1 < MAX_ATTEMPTS {
            let wait_secs = parse_retry_delay_secs(&headers, attempt);
            std::thread::sleep(Duration::from_secs(wait_secs));
            continue;
        }

        let body: Value = serde_json::from_str(&raw).with_context(|| {
            format!(
                "{provider_label} returned non-JSON response (HTTP {})",
                status.as_u16()
            )
        })?;
        if !status.is_success() {
            let msg = body
                .pointer("/error/message")
                .and_then(Value::as_str)
                .or_else(|| body.get("message").and_then(Value::as_str))
                .unwrap_or("request failed");
            bail!("{provider_label} HTTP {}: {msg}", status.as_u16());
        }
        let msg_val = body
            .pointer("/choices/0/message")
            .cloned()
            .with_context(|| format!("{provider_label} response missing choices[0].message"))?;
        return Ok(msg_val);
    }
    bail!("{provider_label} request failed after {MAX_ATTEMPTS} attempts")
}

fn call_anthropic_messages(
    creds: &Credentials,
    model: &str,
    messages: &[Value],
    tools: Option<&[Value]>,
    max_tokens: u32,
) -> Result<Value> {
    let endpoint = format!("{}/messages", creds.api_base.trim_end_matches('/'));
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(75))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Cannot build Anthropic HTTP client")?;

    let mut system_parts: Vec<String> = Vec::new();
    let mut anthropic_messages: Vec<Value> = Vec::new();

    for m in messages {
        let role = m.get("role").and_then(Value::as_str).unwrap_or("user");
        match role {
            "system" => {
                if let Some(s) = m.get("content").and_then(Value::as_str) {
                    system_parts.push(s.to_string());
                }
            }
            "tool" => {
                let tool_use_id = m
                    .get("tool_call_id")
                    .and_then(Value::as_str)
                    .unwrap_or("tool_call");
                let content = m.get("content").and_then(Value::as_str).unwrap_or("");
                anthropic_messages.push(json!({
                    "role": "user",
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": tool_use_id,
                        "content": content
                    }]
                }));
            }
            "assistant" => {
                let mut blocks: Vec<Value> = Vec::new();
                if let Some(text) = m.get("content").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    blocks.push(json!({ "type": "text", "text": text }));
                }
                if let Some(calls) = m.get("tool_calls").and_then(Value::as_array) {
                    for tc in calls {
                        let id = tc.get("id").and_then(Value::as_str).unwrap_or("call_1");
                        let name = tc
                            .pointer("/function/name")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let raw_args = tc
                            .pointer("/function/arguments")
                            .and_then(Value::as_str)
                            .unwrap_or("{}");
                        let input: Value =
                            serde_json::from_str(raw_args).unwrap_or_else(|_| json!({}));
                        blocks.push(json!({
                            "type": "tool_use",
                            "id": id,
                            "name": name,
                            "input": input
                        }));
                    }
                }
                if !blocks.is_empty() {
                    anthropic_messages.push(json!({ "role": "assistant", "content": blocks }));
                }
            }
            _ => {
                let text = m.get("content").and_then(Value::as_str).unwrap_or("");
                anthropic_messages.push(json!({ "role": "user", "content": text }));
            }
        }
    }

    let mut payload = json!({
        "model": model,
        "max_tokens": max_tokens,
        "temperature": 0.1,
        "messages": anthropic_messages
    });
    if !system_parts.is_empty() {
        payload["system"] = json!(system_parts.join("\n\n"));
    }
    if let Some(t) = tools
        && !t.is_empty()
    {
        let converted: Vec<Value> = t
            .iter()
            .filter_map(|item| {
                let func = item.get("function")?;
                Some(json!({
                    "name": func.get("name")?.as_str()?,
                    "description": func.get("description").and_then(Value::as_str).unwrap_or(""),
                    "input_schema": func.get("parameters").cloned().unwrap_or_else(|| json!({"type": "object"}))
                }))
            })
            .collect();
        if !converted.is_empty() {
            payload["tools"] = json!(converted);
        }
    }

    const MAX_ATTEMPTS: u32 = 5;
    for attempt in 0..MAX_ATTEMPTS {
        let resp = client
            .post(&endpoint)
            .header("x-api-key", &creds.api_key)
            .header("anthropic-version", "2023-06-01")
            .json(&payload)
            .send()
            .with_context(|| format!("Cannot reach Anthropic at {endpoint}"))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let raw = resp.text().unwrap_or_default();

        if matches!(status.as_u16(), 429 | 502 | 503 | 504 | 529) && attempt + 1 < MAX_ATTEMPTS {
            let wait_secs = parse_retry_delay_secs(&headers, attempt);
            std::thread::sleep(Duration::from_secs(wait_secs));
            continue;
        }

        let body: Value = serde_json::from_str(&raw)
            .with_context(|| format!("Anthropic returned non-JSON response (HTTP {})", status.as_u16()))?;
        if !status.is_success() {
            let msg = body
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("request failed");
            bail!("Anthropic HTTP {}: {msg}", status.as_u16());
        }

        let mut text_parts: Vec<String> = Vec::new();
        let mut tool_calls: Vec<Value> = Vec::new();
        if let Some(blocks) = body.get("content").and_then(Value::as_array) {
            for block in blocks {
                match block.get("type").and_then(Value::as_str) {
                    Some("text") => {
                        if let Some(t) = block.get("text").and_then(Value::as_str) {
                            text_parts.push(t.to_string());
                        }
                    }
                    Some("tool_use") => {
                        let id = block.get("id").and_then(Value::as_str).unwrap_or("call_1");
                        let name = block.get("name").and_then(Value::as_str).unwrap_or("");
                        let input = block.get("input").cloned().unwrap_or_else(|| json!({}));
                        tool_calls.push(json!({
                            "id": id,
                            "type": "function",
                            "function": {
                                "name": name,
                                "arguments": serde_json::to_string(&input).unwrap_or_else(|_| "{}".to_string())
                            }
                        }));
                    }
                    _ => {}
                }
            }
        }

        let content_val = if text_parts.is_empty() {
            Value::Null
        } else {
            Value::String(text_parts.join("\n"))
        };
        let mut out = json!({
            "role": "assistant",
            "content": content_val
        });
        if !tool_calls.is_empty() {
            out["tool_calls"] = Value::Array(tool_calls);
        }
        return Ok(out);
    }
    bail!("Anthropic request failed after {MAX_ATTEMPTS} attempts")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_default_model_for_byok_providers() {
        let openai = Credentials {
            provider: LlmProvider::Openai,
            api_key: "sk-test-1234567890123456".to_string(),
            api_base: LlmProvider::Openai.default_api_base().to_string(),
            default_model: None,
            verified: true,
            updated_at: "test".to_string(),
            profiles: Default::default(),
        };
        assert_eq!(resolve_model_for_provider(&openai, "august-cybercart-pro"), "gpt-4o");
        assert_eq!(resolve_model_for_provider(&openai, "august-cybercart-flash"), "gpt-4o-mini");
        assert_eq!(resolve_model_for_provider(&openai, "o3-mini"), "o3-mini");

        let anthropic = Credentials {
            provider: LlmProvider::Anthropic,
            api_key: "sk-ant-1234567890123456".to_string(),
            api_base: LlmProvider::Anthropic.default_api_base().to_string(),
            default_model: Some("claude-opus-4-1".to_string()),
            verified: true,
            updated_at: "test".to_string(),
            profiles: Default::default(),
        };
        assert_eq!(resolve_model_for_provider(&anthropic, "august-cybercart-pro"), "claude-opus-4-1");
    }
}
