use crate::error::{AuthError, AuthResult};
use crate::vault::{extract_totp_digits, find_binary, VaultEntryMeta, VaultProvider};
use async_trait::async_trait;
use secrecy::SecretString;
use std::path::PathBuf;
use tokio::process::Command;

/// KeePassXC CLI (`keepassxc-cli`) provider for local `.kdbx` databases.
/// Uses `KEEPASSXC_KEYFILE` / `KEEPASSXC_PASSWORD` (or YubiKey/unlocked agent) when configured.
pub struct KeePassXcProvider {
    bin_override: Option<String>,
    db_path: PathBuf,
}

impl KeePassXcProvider {
    pub fn new(bin_override: Option<String>, db_path: PathBuf) -> Self {
        Self {
            bin_override,
            db_path,
        }
    }

    fn resolve_bin(&self) -> Option<PathBuf> {
        let target = self.bin_override.as_deref().unwrap_or("keepassxc-cli");
        find_binary(target, &[])
    }

    async fn run_kp(&self, args: &[&str]) -> AuthResult<String> {
        let bin = self.resolve_bin().ok_or_else(|| AuthError::Vault {
            provider: "keepassxc".into(),
            message: "keepassxc-cli not found in PATH".into(),
        })?;
        let mut cmd = Command::new(&bin);
        cmd.args(args);
        if let Ok(keyfile) = std::env::var("KEEPASSXC_KEYFILE") {
            if !keyfile.is_empty() {
                cmd.args(["-k", &keyfile]);
            }
        }
        let output = cmd
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .map_err(|e| AuthError::Vault {
                provider: "keepassxc".into(),
                message: format!("failed to spawn keepassxc-cli: {e}"),
            })?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(AuthError::Vault {
                provider: "keepassxc".into(),
                message: err
                    .lines()
                    .next()
                    .unwrap_or("keepassxc-cli command failed")
                    .to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

#[async_trait]
impl VaultProvider for KeePassXcProvider {
    fn name(&self) -> &str {
        "keepassxc"
    }

    fn is_available(&self) -> bool {
        self.db_path.is_file() && self.resolve_bin().is_some()
    }

    async fn sync(&self) -> AuthResult<()> {
        Ok(())
    }

    async fn list_metadata(&self) -> AuthResult<Vec<VaultEntryMeta>> {
        let db = self.db_path.to_string_lossy().to_string();
        let raw = self.run_kp(&["ls", "-R", "-f", &db]).await?;
        let mut out = Vec::new();
        for line in raw.lines() {
            let entry_path = line.trim();
            if entry_path.is_empty() || entry_path.ends_with('/') {
                continue;
            }
            let url = self
                .run_kp(&["show", "-a", "URL", &db, entry_path])
                .await
                .unwrap_or_default()
                .trim()
                .to_string();
            if url.is_empty() {
                continue;
            }
            let login = self
                .run_kp(&["show", "-a", "UserName", &db, entry_path])
                .await
                .unwrap_or_default()
                .trim()
                .to_string();
            let title = entry_path
                .rsplit('/')
                .next()
                .unwrap_or(entry_path)
                .to_string();
            out.push(VaultEntryMeta {
                internal_id: entry_path.to_string(),
                provider: "keepassxc".into(),
                title,
                login,
                urls: vec![url],
                has_otp: true,
            });
        }
        Ok(out)
    }

    async fn fetch_password(&self, internal_id: &str) -> AuthResult<SecretString> {
        let db = self.db_path.to_string_lossy().to_string();
        let raw = self
            .run_kp(&["show", "-s", "-a", "Password", &db, internal_id])
            .await?;
        let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
        Ok(SecretString::from(trimmed.to_string()))
    }

    async fn fetch_totp(&self, internal_id: &str) -> AuthResult<Option<SecretString>> {
        let db = self.db_path.to_string_lossy().to_string();
        match self.run_kp(&["show", "-t", &db, internal_id]).await {
            Ok(raw) => Ok(extract_totp_digits(&raw).map(SecretString::from)),
            Err(_) => Ok(None),
        }
    }
}
