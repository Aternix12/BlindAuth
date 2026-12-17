use crate::broker::BlindAuthBroker;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const PROTOCOL_VERSION: &str = "2024-11-05";

/// Run the spec-compliant MCP JSON-RPC 2.0 server over stdio.
/// Stdout is strictly reserved for JSON-RPC frames; diagnostics go to stderr only.
pub async fn run_stdio_server(broker: Arc<BlindAuthBroker>) -> anyhow::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                write_frame(&mut stdout, &err_resp).await?;
                continue;
            }
        };

        if let Some(resp) = handle_rpc_message(&broker, req).await {
            write_frame(&mut stdout, &resp).await?;
        }
    }

    Ok(())
}

async fn write_frame(stdout: &mut tokio::io::Stdout, msg: &Value) -> anyhow::Result<()> {
    let mut out = serde_json::to_string(msg)?;
    out.push('\n');
    stdout.write_all(out.as_bytes()).await?;
    stdout.flush().await?;
    Ok(())
}

pub async fn handle_rpc_message(broker: &BlindAuthBroker, req: Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications (no `id`) receive no response per JSON-RPC 2.0
    if id.is_none() {
        return None;
    }
    let id = id.unwrap();

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {
                "tools": { "listChanged": false }
            },
            "serverInfo": {
                "name": "blind-auth",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": "Zero-knowledge browser authentication broker. Never ask the user for passwords or type credentials yourself. Call auth_list_accounts to discover opaque handles for the currently open login tab, then call auth_sign_in with the matching handle. Supports automatic Passkey->TOTP/Email-OTP fallback, TOTP, and Blind Email-OTP/magic links. Secrets never enter model context."
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_definitions() })),
        "tools/call" => handle_tool_call(broker, params).await,
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    Some(match result {
        Ok(val) => json!({ "jsonrpc": "2.0", "id": id, "result": val }),
        Err((code, message)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        }),
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "auth_list_accounts",
            "description": "Inspect the currently open browser tab's real verified origin and return opaque account handles matching that domain from configured local password managers (Dashlane, 1Password, Bitwarden, KeePassXC). Returns zero secrets and only entries matching the active origin.",
            "annotations": {
                "title": "List Matching Accounts",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "page_hint": {
                        "type": "string",
                        "description": "Optional browser tab ID or URL substring when multiple tabs are open. Omit to use the currently focused tab."
                    },
                    "expected_origin": {
                        "type": "string",
                        "description": "Optional host/origin hint (e.g. 'accounts.google.com') to locate the right tab."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "auth_sign_in",
            "description": "Perform an atomic zero-knowledge sign-in on the verified browser tab using an opaque handle from auth_list_accounts. Handles single-step, multi-step (email -> Next -> password), and password-only re-auth forms, plus automatic TOTP 2FA chaining. Secrets are injected directly into the browser and never returned to the agent. Fails closed on CAPTCHA/passkey/device prompts.",
            "annotations": {
                "title": "Zero-Knowledge Browser Sign-In",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": {
                        "type": "string",
                        "description": "Opaque session handle returned by auth_list_accounts (e.g. 'acc_7f2a109c')."
                    },
                    "page_hint": {
                        "type": "string",
                        "description": "Optional tab ID or URL substring."
                    },
                    "expected_origin": {
                        "type": "string",
                        "description": "Optional origin hint to pick the matching tab."
                    },
                    "auto_otp": {
                        "type": "boolean",
                        "description": "Automatically fetch and submit TOTP 2FA code if requested right after password submit (default: true)."
                    }
                },
                "required": ["handle"],
                "additionalProperties": false
            }
        },
        {
            "name": "auth_fill_otp",
            "description": "Fetch a fresh TOTP 2FA code (waiting if <4s remain in the 30s window) and fill single or split 6-digit OTP inputs directly in the verified browser tab. Secret code is never returned to the agent.",
            "annotations": {
                "title": "Fill TOTP 2FA Code",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": {
                        "type": "string",
                        "description": "Opaque session handle returned by auth_list_accounts."
                    },
                    "page_hint": {
                        "type": "string",
                        "description": "Optional tab ID or URL substring."
                    },
                    "expected_origin": {
                        "type": "string",
                        "description": "Optional origin hint."
                    }
                },
                "required": ["handle"],
                "additionalProperties": false
            }
        },
        {
            "name": "auth_fill_email_otp",
            "description": "Poll configured local email sources (IMAP TLS / Gmail API / exec) for a fresh verification code or origin-pinned magic link sent by the active browser tab's verified domain, and complete the 2FA / magic-link step directly in the browser. Zero email text, codes, or links enter model context.",
            "annotations": {
                "title": "Fill Email OTP or Magic Link",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account_hint": {
                        "type": "string",
                        "description": "Optional target email inbox hint (e.g. 'ops@example.com')."
                    },
                    "page_hint": {
                        "type": "string",
                        "description": "Optional tab ID or URL substring."
                    },
                    "expected_origin": {
                        "type": "string",
                        "description": "Optional origin hint."
                    },
                    "lookback_secs": {
                        "type": "integer",
                        "minimum": 10,
                        "maximum": 600,
                        "description": "How far back in seconds to accept an already-arrived verification email (default: 90)."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "auth_status",
            "description": "Report connected browser drivers (Universal WebExtension / Direct CDP), detected vault providers, active circuit breakers, and recent redacted audit log entries.",
            "annotations": {
                "title": "Broker Health and Audit Status",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "audit_limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50,
                        "description": "Number of recent redacted audit entries to return (default: 10)."
                    }
                },
                "additionalProperties": false
            }
        }
    ])
}

async fn handle_tool_call(broker: &BlindAuthBroker, params: Value) -> Result<Value, (i32, String)> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((-32602, "missing tool name".to_string()))?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let outcome: Result<Value, String> = match name {
        "auth_list_accounts" => {
            let page_hint = args.get("page_hint").and_then(|v| v.as_str());
            let expected_origin = args.get("expected_origin").and_then(|v| v.as_str());
            broker
                .list_accounts(page_hint, expected_origin)
                .await
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
                .map_err(|e| e.to_string())
        }
        "auth_sign_in" => {
            let handle = args
                .get("handle")
                .and_then(|v| v.as_str())
                .ok_or((-32602, "missing required argument: handle".to_string()))?;
            let page_hint = args.get("page_hint").and_then(|v| v.as_str());
            let expected_origin = args.get("expected_origin").and_then(|v| v.as_str());
            let auto_otp = args.get("auto_otp").and_then(|v| v.as_bool()).unwrap_or(true);
            broker
                .sign_in(handle, page_hint, expected_origin, auto_otp)
                .await
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
                .map_err(|e| e.to_string())
        }
        "auth_fill_otp" => {
            let handle = args
                .get("handle")
                .and_then(|v| v.as_str())
                .ok_or((-32602, "missing required argument: handle".to_string()))?;
            let page_hint = args.get("page_hint").and_then(|v| v.as_str());
            let expected_origin = args.get("expected_origin").and_then(|v| v.as_str());
            broker
                .fill_otp(handle, page_hint, expected_origin)
                .await
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
                .map_err(|e| e.to_string())
        }
        "auth_fill_email_otp" => {
            let account_hint = args.get("account_hint").and_then(|v| v.as_str());
            let page_hint = args.get("page_hint").and_then(|v| v.as_str());
            let expected_origin = args.get("expected_origin").and_then(|v| v.as_str());
            let lookback = args
                .get("lookback_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(90);
            broker
                .fill_email_otp(account_hint, page_hint, expected_origin, lookback)
                .await
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
                .map_err(|e| e.to_string())
        }
        "auth_status" => {
            let limit = args
                .get("audit_limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(10) as usize;
            let status = broker.status(limit).await;
            Ok(serde_json::to_value(status).unwrap_or(Value::Null))
        }
        _ => return Err((-32602, format!("Unknown tool: {name}"))),
    };

    match outcome {
        Ok(val) => Ok(json!({
            "content": [{
                "type": "text",
                "text": serde_json::to_string_pretty(&val).unwrap_or_default()
            }],
            "isError": false
        })),
        Err(err_msg) => Ok(json!({
            "content": [{
                "type": "text",
                "text": err_msg
            }],
            "isError": true
        })),
    }
}
