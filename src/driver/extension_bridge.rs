use crate::driver::{ActiveTabInfo, BrowserDriver, LoginOutcome, LoginStatus};
use crate::error::{AuthError, AuthResult};
use crate::policy::Config;
use crate::security::VerifiedOrigin;
use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Metadata written by `blind-auth daemon` (owner-only file) so MCP / CLI / NMH clients
/// on both Windows AND WSL can authenticate to the local extension bridge daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonLockInfo {
    pub addr: String,
    pub token: String,
    pub pid: u32,
}

impl DaemonLockInfo {
    pub fn default_path() -> PathBuf {
        Config::default_config_dir().join("daemon.lock")
    }

    pub fn load(override_path: Option<&str>) -> Option<Self> {
        let path = override_path
            .map(PathBuf::from)
            .unwrap_or_else(Self::default_path);
        let raw = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&raw).ok()
    }
}

/// Wire protocol between MCP/CLI clients <-> `blind-auth daemon` <-> `blind-auth nmh` <-> WebExtension.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeRequest {
    pub token: String,
    pub role: String, // "client" | "extension"
    pub request_id: String,
    pub cmd: String, // "ping" | "get_active_tab" | "fill_login" | "fill_otp"
    #[serde(default)]
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeResponse {
    pub request_id: String,
    pub ok: bool,
    #[serde(default)]
    pub payload: serde_json::Value,
    pub error: Option<String>,
}

/// Browser driver communicating with the universal MV3 WebExtension (Brave, Chrome, Edge, Arc, Firefox)
/// through the local authenticated `blind-auth daemon` IPC bridge.
pub struct ExtensionBridgeDriver {
    lock_override: Option<String>,
}

impl ExtensionBridgeDriver {
    pub fn new(lock_override: Option<String>) -> Self {
        Self { lock_override }
    }

    fn load_lock(&self) -> Option<DaemonLockInfo> {
        DaemonLockInfo::load(self.lock_override.as_deref())
    }

    async fn rpc(&self, cmd: &str, payload: serde_json::Value) -> AuthResult<serde_json::Value> {
        let lock = self.load_lock().ok_or(AuthError::NoBrowserConnected)?;
        let mut stream = timeout(Duration::from_secs(2), TcpStream::connect(&lock.addr))
            .await
            .map_err(|_| AuthError::Browser {
                driver: "extension".into(),
                message: "timeout connecting to blind-auth daemon".into(),
            })?
            .map_err(|e| AuthError::Browser {
                driver: "extension".into(),
                message: format!("cannot connect to blind-auth daemon: {e}"),
            })?;

        let req_id = format!("req_{:08x}", rand::random::<u32>());
        let req = BridgeRequest {
            token: lock.token,
            role: "client".into(),
            request_id: req_id.clone(),
            cmd: cmd.into(),
            payload,
        };
        let mut line = serde_json::to_string(&req).map_err(|e| AuthError::Browser {
            driver: "extension".into(),
            message: format!("serialize error: {e}"),
        })?;
        line.push('\n');
        stream.write_all(line.as_bytes()).await?;
        stream.flush().await?;

        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        timeout(Duration::from_secs(20), reader.read_line(&mut resp_line))
            .await
            .map_err(|_| AuthError::Browser {
                driver: "extension".into(),
                message: format!("timed out waiting for WebExtension response to {cmd}"),
            })??;

        let resp: BridgeResponse =
            serde_json::from_str(resp_line.trim()).map_err(|e| AuthError::Browser {
                driver: "extension".into(),
                message: format!("invalid response from daemon: {e}"),
            })?;
        if !resp.ok {
            return Err(AuthError::Browser {
                driver: "extension".into(),
                message: resp.error.unwrap_or_else(|| "extension command failed".into()),
            });
        }
        Ok(resp.payload)
    }
}

#[async_trait]
impl BrowserDriver for ExtensionBridgeDriver {
    fn name(&self) -> &'static str {
        "extension"
    }

    async fn is_available(&self) -> bool {
        match self.rpc("ping", serde_json::json!({})).await {
            Ok(v) => v.get("extensionConnected").and_then(|b| b.as_bool()) == Some(true),
            Err(_) => false,
        }
    }

    async fn get_target_tab(
        &self,
        page_hint: Option<&str>,
        expected_origin: Option<&str>,
    ) -> AuthResult<ActiveTabInfo> {
        let val = self
            .rpc(
                "get_active_tab",
                serde_json::json!({
                    "pageHint": page_hint,
                    "expectedOrigin": expected_origin
                }),
            )
            .await?;

        Ok(ActiveTabInfo {
            driver: "extension".into(),
            target_id: val
                .get("tabId")
                .map(|v| v.to_string().trim_matches('"').to_string())
                .unwrap_or_else(|| "active".into()),
            url: val
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            title: val
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }

    async fn fill_login(
        &self,
        target_id: &str,
        expected_origin: &VerifiedOrigin,
        allow_localhost_http: bool,
        username: &str,
        password: &SecretString,
        trust_device: bool,
    ) -> AuthResult<LoginOutcome> {
        let val = self
            .rpc(
                "fill_login",
                serde_json::json!({
                    "tabId": target_id,
                    "expectedOrigin": expected_origin.canonical,
                    "expectedHost": expected_origin.host,
                    "allowLocalhostHttp": allow_localhost_http,
                    "username": username,
                    "password": password.expose_secret(),
                    "trustDevice": trust_device
                }),
            )
            .await?;
        parse_extension_outcome(val)
    }

    async fn fill_otp(
        &self,
        target_id: &str,
        expected_origin: &VerifiedOrigin,
        allow_localhost_http: bool,
        otp_code: &SecretString,
        trust_device: bool,
    ) -> AuthResult<LoginOutcome> {
        let val = self
            .rpc(
                "fill_otp",
                serde_json::json!({
                    "tabId": target_id,
                    "expectedOrigin": expected_origin.canonical,
                    "expectedHost": expected_origin.host,
                    "allowLocalhostHttp": allow_localhost_http,
                    "otp": otp_code.expose_secret(),
                    "trustDevice": trust_device
                }),
            )
            .await?;
        parse_extension_outcome(val)
    }

    async fn switch_2fa_method(
        &self,
        target_id: &str,
        expected_origin: &VerifiedOrigin,
        allow_localhost_http: bool,
        prefer_totp: bool,
        prefer_email: bool,
    ) -> AuthResult<Option<LoginOutcome>> {
        let val = self
            .rpc(
                "switch_2fa_method",
                serde_json::json!({
                    "tabId": target_id,
                    "expectedOrigin": expected_origin.canonical,
                    "expectedHost": expected_origin.host,
                    "allowLocalhostHttp": allow_localhost_http,
                    "preferTotp": prefer_totp,
                    "preferEmail": prefer_email
                }),
            )
            .await?;
        if val.is_null() {
            return Ok(None);
        }
        Ok(Some(parse_extension_outcome(val)?))
    }

    async fn navigate_magic_link(
        &self,
        target_id: &str,
        expected_origin: &VerifiedOrigin,
        allow_localhost_http: bool,
        magic_url: &SecretString,
    ) -> AuthResult<LoginOutcome> {
        let link = magic_url.expose_secret();
        let target_origin = VerifiedOrigin::parse(link, allow_localhost_http)?;
        if target_origin.canonical != expected_origin.canonical
            && !expected_origin.matches_vault_domain(&target_origin.host)
        {
            return Err(AuthError::OriginMismatch(format!(
                "refusing magic link pointing outside verified domain: {}",
                target_origin.canonical
            )));
        }
        let val = self
            .rpc(
                "navigate_magic_link",
                serde_json::json!({
                    "tabId": target_id,
                    "expectedOrigin": expected_origin.canonical,
                    "expectedHost": expected_origin.host,
                    "allowLocalhostHttp": allow_localhost_http,
                    "url": link
                }),
            )
            .await?;
        parse_extension_outcome(val)
    }
}

fn parse_extension_outcome(val: serde_json::Value) -> AuthResult<LoginOutcome> {
    let status = match val
        .get("status")
        .and_then(|s| s.as_str())
        .unwrap_or("submitted")
    {
        "authenticated" => LoginStatus::Authenticated,
        "needs_otp" => LoginStatus::NeedsOtp,
        "needs_email_otp" => LoginStatus::NeedsEmailOtp,
        "needs_human_challenge" => LoginStatus::NeedsHumanChallenge,
        "invalid_credentials" => LoginStatus::InvalidCredentials,
        "no_login_form" => LoginStatus::NoLoginForm,
        _ => LoginStatus::Submitted,
    };
    Ok(LoginOutcome {
        status,
        landed_url: val
            .get("landedUrl")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        detail: val
            .get("detail")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
    })
}
