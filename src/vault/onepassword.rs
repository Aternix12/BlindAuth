use crate::error::{AuthError, AuthResult};
use crate::vault::{extract_totp_digits, find_binary, VaultEntryMeta, VaultProvider};
use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::Value;
use std::path::PathBuf;
use tokio::process::Command;

/// 1Password CLI (`op`) provider.
/// Supports desktop biometric/OS session integration or `OP_SERVICE_ACCOUNT_TOKEN`.
pub struct OnePasswordProvider {
    bin_override: Option<String>,
}

impl OnePasswordProvider {
    pub fn new(bin_override: Option<String>) -> Self {
        Self { bin_override }
    }

    fn resolve_bin(&self) -> Option<PathBuf> {
        let target = self.bin_override.as_deref().unwrap_or("op");
        find_binary(target, &[])
    }

    async fn run_op(&self, args: &[&str]) -> AuthResult<String> {
        let bin = self.resolve_bin().ok_or_else(|| AuthError::Vault {
            provider: "onepassword".into(),
            message: "op CLI not found in PATH".into(),
        })?;
        let output = Command::new(&bin)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .map_err(|e| AuthError::Vault {
                provider: "onepassword".into(),
                message: format!("failed to spawn op: {e}"),
            })?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(AuthError::Vault {
                provider: "onepassword".into(),
                message: err.lines().next().unwrap_or("op command failed").to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

#[async_trait]
impl VaultProvider for OnePasswordProvider {
    fn name(&self) -> &str {
        "onepassword"
    }

    fn is_available(&self) -> bool {
        self.resolve_bin().is_some()
    }

    async fn sync(&self) -> AuthResult<()> {
        Ok(())
    }

    async fn list_metadata(&self) -> AuthResult<Vec<VaultEntryMeta>> {
        let raw = self
            .run_op(&["item", "list", "--categories", "Login", "--format", "json"])
            .await?;
        parse_op_metadata(&raw)
    }

    async fn fetch_password(&self, internal_id: &str) -> AuthResult<SecretString> {
        let raw = self
            .run_op(&[
                "item",
                "get",
                internal_id,
                "--fields",
                "type=CONCEALED",
                "--reveal",
            ])
            .await?;
        let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            return Err(AuthError::Vault {
                provider: "onepassword".into(),
                message: "empty password returned".into(),
            });
        }
        Ok(SecretString::from(trimmed.to_string()))
    }

    async fn fetch_totp(&self, internal_id: &str) -> AuthResult<Option<SecretString>> {
        match self.run_op(&["item", "get", internal_id, "--otp"]).await {
            Ok(raw) => Ok(extract_totp_digits(&raw).map(SecretString::from)),
            Err(_) => Ok(None),
        }
    }
}

pub fn parse_op_metadata(raw_json: &str) -> AuthResult<Vec<VaultEntryMeta>> {
    let parsed: Value = serde_json::from_str(raw_json.trim()).map_err(|e| AuthError::Vault {
        provider: "onepassword".into(),
        message: format!("invalid op JSON: {e}"),
    })?;
    let Some(arr) = parsed.as_array() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let title = item
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("1Password Login")
            .to_string();
        let login = item
            .get("additional_information")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut urls = Vec::new();
        if let Some(url_arr) = item.get("urls").and_then(|v| v.as_array()) {
            for u in url_arr {
                if let Some(href) = u.get("href").and_then(|v| v.as_str()) {
                    if !href.trim().is_empty() {
                        urls.push(href.trim().to_string());
                    }
                }
            }
        }
        out.push(VaultEntryMeta {
            internal_id: id.to_string(),
            provider: "onepassword".into(),
            title,
            login,
            urls,
            // op list doesn't always expose OTP presence without full item get; try JIT safely
            has_otp: true,
        });
    }
    Ok(out)
}
