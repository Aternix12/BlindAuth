use crate::error::{AuthError, AuthResult};
use crate::vault::{extract_totp_digits, find_binary, VaultEntryMeta, VaultProvider};
use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::Value;
use std::path::PathBuf;
use tokio::process::Command;

/// Bitwarden & self-hosted Vaultwarden CLI (`bw`) provider.
pub struct BitwardenProvider {
    bin_override: Option<String>,
}

impl BitwardenProvider {
    pub fn new(bin_override: Option<String>) -> Self {
        Self { bin_override }
    }

    fn resolve_bin(&self) -> Option<PathBuf> {
        let target = self.bin_override.as_deref().unwrap_or("bw");
        find_binary(target, &[])
    }

    async fn run_bw(&self, args: &[&str]) -> AuthResult<String> {
        let bin = self.resolve_bin().ok_or_else(|| AuthError::Vault {
            provider: "bitwarden".into(),
            message: "bw CLI not found in PATH".into(),
        })?;
        let output = Command::new(&bin)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .map_err(|e| AuthError::Vault {
                provider: "bitwarden".into(),
                message: format!("failed to spawn bw: {e}"),
            })?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(AuthError::Vault {
                provider: "bitwarden".into(),
                message: err.lines().next().unwrap_or("bw command failed").to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

#[async_trait]
impl VaultProvider for BitwardenProvider {
    fn name(&self) -> &str {
        "bitwarden"
    }

    fn is_available(&self) -> bool {
        self.resolve_bin().is_some()
    }

    async fn sync(&self) -> AuthResult<()> {
        let _ = self.run_bw(&["sync"]).await?;
        Ok(())
    }

    async fn list_metadata(&self) -> AuthResult<Vec<VaultEntryMeta>> {
        let raw = self.run_bw(&["list", "items"]).await?;
        parse_bw_metadata(&raw)
    }

    async fn fetch_password(&self, internal_id: &str) -> AuthResult<SecretString> {
        let raw = self.run_bw(&["get", "password", internal_id]).await?;
        let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            return Err(AuthError::Vault {
                provider: "bitwarden".into(),
                message: "empty password returned".into(),
            });
        }
        Ok(SecretString::from(trimmed.to_string()))
    }

    async fn fetch_totp(&self, internal_id: &str) -> AuthResult<Option<SecretString>> {
        match self.run_bw(&["get", "totp", internal_id]).await {
            Ok(raw) => Ok(extract_totp_digits(&raw).map(SecretString::from)),
            Err(_) => Ok(None),
        }
    }
}

pub fn parse_bw_metadata(raw_json: &str) -> AuthResult<Vec<VaultEntryMeta>> {
    let parsed: Value = serde_json::from_str(raw_json.trim()).map_err(|e| AuthError::Vault {
        provider: "bitwarden".into(),
        message: format!("invalid bw JSON: {e}"),
    })?;
    let Some(arr) = parsed.as_array() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in arr {
        // Bitwarden type 1 == Login
        if item.get("type").and_then(|v| v.as_u64()) != Some(1) {
            continue;
        }
        let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let title = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("Bitwarden Login")
            .to_string();
        let login_obj = item.get("login");
        let login = login_obj
            .and_then(|l| l.get("username"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let has_otp = login_obj
            .and_then(|l| l.get("totp"))
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        let mut urls = Vec::new();
        if let Some(uris) = login_obj
            .and_then(|l| l.get("uris"))
            .and_then(|v| v.as_array())
        {
            for u in uris {
                if let Some(uri) = u.get("uri").and_then(|v| v.as_str()) {
                    if !uri.trim().is_empty() {
                        urls.push(uri.trim().to_string());
                    }
                }
            }
        }
        out.push(VaultEntryMeta {
            internal_id: id.to_string(),
            provider: "bitwarden".into(),
            title,
            login,
            urls,
            has_otp,
        });
    }
    Ok(out)
}
