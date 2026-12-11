use crate::error::{AuthError, AuthResult};
use crate::vault::{extract_totp_digits, VaultEntryMeta, VaultProvider};
use async_trait::async_trait;
use secrecy::SecretString;
use serde::Deserialize;
use tokio::process::Command;

/// Generic external VaultProvider plugin.
/// Any password manager (Proton Pass, Apple Keychain, Vault, custom corporate secret store)
/// can plug in by implementing 3 subcommands on stdout:
///   `<cmd> list` -> JSON array of `{ id, title, login, urls, has_otp }`
///   `<cmd> password <id>` -> plaintext password on stdout
///   `<cmd> totp <id>` -> 6-8 digit TOTP code on stdout
pub struct ExecProvider {
    cmd: Vec<String>,
}

#[derive(Deserialize)]
struct ExecMetaRow {
    id: String,
    title: String,
    login: String,
    urls: Vec<String>,
    #[serde(default)]
    has_otp: bool,
}

impl ExecProvider {
    pub fn new(cmd: Vec<String>) -> Self {
        Self { cmd }
    }

    async fn run(&self, extra_args: &[&str]) -> AuthResult<String> {
        let Some((program, base_args)) = self.cmd.split_first() else {
            return Err(AuthError::Vault {
                provider: "exec".into(),
                message: "empty exec_provider_cmd".into(),
            });
        };
        let output = Command::new(program)
            .args(base_args)
            .args(extra_args)
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .map_err(|e| AuthError::Vault {
                provider: "exec".into(),
                message: format!("failed to spawn exec provider: {e}"),
            })?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(AuthError::Vault {
                provider: "exec".into(),
                message: err.lines().next().unwrap_or("exec provider failed").to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

#[async_trait]
impl VaultProvider for ExecProvider {
    fn name(&self) -> &str {
        "exec"
    }

    fn is_available(&self) -> bool {
        !self.cmd.is_empty()
    }

    async fn sync(&self) -> AuthResult<()> {
        Ok(())
    }

    async fn list_metadata(&self) -> AuthResult<Vec<VaultEntryMeta>> {
        let raw = self.run(&["list"]).await?;
        let rows: Vec<ExecMetaRow> =
            serde_json::from_str(raw.trim()).map_err(|e| AuthError::Vault {
                provider: "exec".into(),
                message: format!("invalid exec list JSON: {e}"),
            })?;
        Ok(rows
            .into_iter()
            .map(|r| VaultEntryMeta {
                internal_id: r.id,
                provider: "exec".into(),
                title: r.title,
                login: r.login,
                urls: r.urls,
                has_otp: r.has_otp,
            })
            .collect())
    }

    async fn fetch_password(&self, internal_id: &str) -> AuthResult<SecretString> {
        let raw = self.run(&["password", internal_id]).await?;
        let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
        Ok(SecretString::from(trimmed.to_string()))
    }

    async fn fetch_totp(&self, internal_id: &str) -> AuthResult<Option<SecretString>> {
        match self.run(&["totp", internal_id]).await {
            Ok(raw) => Ok(extract_totp_digits(&raw).map(SecretString::from)),
            Err(_) => Ok(None),
        }
    }
}
