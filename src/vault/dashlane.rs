use crate::error::{AuthError, AuthResult};
use crate::vault::{extract_totp_digits, find_binary, VaultEntryMeta, VaultProvider};
use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::Value;
use std::path::PathBuf;
use tokio::process::Command;

/// Dashlane CLI (`dcli`) provider.
///
/// Works seamlessly with your full primary Dashlane vault on desktop once you run `dcli sync` once
/// (with default `dcli configure save-master-password true`, which stores the local unlock key in
/// Windows Credential Manager / macOS Keychain / Linux libsecret) OR with non-interactive
/// `DASHLANE_SERVICE_DEVICE_KEYS`.
pub struct DashlaneProvider {
    bin_override: Option<String>,
}

impl DashlaneProvider {
    pub fn new(bin_override: Option<String>) -> Self {
        Self { bin_override }
    }

    fn resolve_bin(&self) -> Option<PathBuf> {
        let mut extras = Vec::new();
        if let Some(local) = dirs::data_local_dir() {
            extras.push(local.join("Programs").join("dcli").join("dcli.exe"));
            extras.push(local.join("dcli").join("dcli.exe"));
        }
        if let Some(home) = dirs::home_dir() {
            extras.push(home.join(".local").join("bin").join("dcli"));
            extras.push(home.join(".local").join("bin").join("dcli.exe"));
            extras.push(home.join("bin").join("dcli.exe"));
        }
        #[cfg(windows)]
        {
            extras.push(PathBuf::from(r"C:\Tools\dcli.exe"));
            extras.push(PathBuf::from(r"C:\Program Files\Dashlane\dcli.exe"));
        }
        let target = self.bin_override.as_deref().unwrap_or("dcli");
        find_binary(target, &extras)
    }

    async fn run_dcli(&self, args: &[&str]) -> AuthResult<String> {
        let bin = self.resolve_bin().ok_or_else(|| AuthError::Vault {
            provider: "dashlane".into(),
            message: "dcli binary not found in PATH".into(),
        })?;

        let output = Command::new(&bin)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .map_err(|e| AuthError::Vault {
                provider: "dashlane".into(),
                message: format!("failed to spawn dcli: {e}"),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let sanitized = sanitize_cli_err(&stderr);
            return Err(AuthError::Vault {
                provider: "dashlane".into(),
                message: format!("dcli {:?} failed: {sanitized}", args.first().unwrap_or(&"")),
            });
        }

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

#[async_trait]
impl VaultProvider for DashlaneProvider {
    fn name(&self) -> &str {
        "dashlane"
    }

    fn is_available(&self) -> bool {
        self.resolve_bin().is_some()
    }

    async fn sync(&self) -> AuthResult<()> {
        let _ = self.run_dcli(&["sync"]).await?;
        Ok(())
    }

    async fn list_metadata(&self) -> AuthResult<Vec<VaultEntryMeta>> {
        // `dcli password -o json` returns matching credentials; we parse immediately and
        // discard `password`, `otpSecret`, and `note` fields so no secret enters metadata cache.
        let raw = self.run_dcli(&["password", "-o", "json"]).await?;
        parse_dashlane_metadata(&raw)
    }

    async fn fetch_password(&self, internal_id: &str) -> AuthResult<SecretString> {
        // Dashlane JSON IDs wrap UUIDs in `{...}`, while `dcli read dl://<uuid>/password` expects bare UUIDs.
        let clean_id = internal_id.trim_matches(|c| c == '{' || c == '}');
        let uri = format!("dl://{clean_id}/password");
        if let Ok(raw) = self.run_dcli(&["read", &uri]).await {
            let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
            if !trimmed.is_empty() {
                return Ok(SecretString::from(trimmed.to_string()));
            }
        }

        // Fallback 1: `dcli password -o console -f password id=<id>`
        let id_filter = format!("id={internal_id}");
        if let Ok(raw) = self
            .run_dcli(&["password", "-o", "console", "-f", "password", &id_filter])
            .await
        {
            let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
            if !trimmed.is_empty() {
                return Ok(SecretString::from(trimmed.to_string()));
            }
        }

        // Fallback 2: `dcli password -o json id=<id>`
        let raw = self.run_dcli(&["password", "-o", "json", &id_filter]).await?;
        extract_dashlane_password_from_json(&raw, internal_id)
    }

    async fn fetch_totp(&self, internal_id: &str) -> AuthResult<Option<SecretString>> {
        let clean_id = internal_id.trim_matches(|c| c == '{' || c == '}');
        let uri = format!("dl://{clean_id}?otp");
        if let Ok(raw) = self.run_dcli(&["read", &uri]).await {
            if let Some(code) = extract_totp_digits(&raw) {
                return Ok(Some(SecretString::from(code)));
            }
        }

        // Fallback: `dcli password -o console -f otp id=<id>`
        let id_filter = format!("id={internal_id}");
        if let Ok(raw) = self
            .run_dcli(&["password", "-o", "console", "-f", "otp", &id_filter])
            .await
        {
            if let Some(code) = extract_totp_digits(&raw) {
                return Ok(Some(SecretString::from(code)));
            }
        }

        Ok(None)
    }
}

/// Parse `dcli password -o json` output into sanitized metadata (zero secrets retained).
pub fn parse_dashlane_metadata(raw_json: &str) -> AuthResult<Vec<VaultEntryMeta>> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let parsed: Value = serde_json::from_str(trimmed).map_err(|e| AuthError::Vault {
        provider: "dashlane".into(),
        message: format!("invalid dcli JSON output: {e}"),
    })?;

    let items: Vec<&Value> = match &parsed {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![&parsed],
        _ => Vec::new(),
    };

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let id = str_field(item, &["id", "Id", "credentialId"])
            .unwrap_or_default();
        if id.is_empty() {
            continue;
        }
        let title = str_field(item, &["title", "Title"])
            .unwrap_or_else(|| "Dashlane Account".into());
        let login = str_field(item, &["email", "login", "secondaryLogin", "Email", "Login"])
            .unwrap_or_default();

        let mut urls = Vec::new();
        for key in ["url", "URL", "userSelectedUrl", "domain", "Domain"] {
            if let Some(v) = item.get(key).and_then(|v| v.as_str()) {
                let s = v.trim();
                if !s.is_empty() && !urls.iter().any(|u| u == s) {
                    urls.push(s.to_string());
                }
            }
        }

        let has_otp = item
            .get("otpSecret")
            .or_else(|| item.get("otp"))
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);

        out.push(VaultEntryMeta {
            internal_id: id,
            provider: "dashlane".into(),
            title,
            login,
            urls,
            has_otp,
        });
    }

    Ok(out)
}

fn extract_dashlane_password_from_json(raw_json: &str, internal_id: &str) -> AuthResult<SecretString> {
    let parsed: Value = serde_json::from_str(raw_json.trim()).map_err(|e| AuthError::Vault {
        provider: "dashlane".into(),
        message: format!("invalid dcli password JSON: {e}"),
    })?;

    let items: Vec<&Value> = match &parsed {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![&parsed],
        _ => Vec::new(),
    };

    let matched = items
        .iter()
        .find(|item| str_field(item, &["id", "Id"]).as_deref() == Some(internal_id))
        .or_else(|| items.first());

    let pw = matched
        .and_then(|item| item.get("password").or_else(|| item.get("Password")))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::Vault {
            provider: "dashlane".into(),
            message: "credential has no password field".into(),
        })?;

    Ok(SecretString::from(pw.to_string()))
}

fn str_field(obj: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn sanitize_cli_err(stderr: &str) -> String {
    let first_line = stderr.lines().next().unwrap_or("unknown error").trim();
    if first_line.len() > 180 {
        format!("{}...", &first_line[..180])
    } else {
        first_line.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn parses_dashlane_json_and_strips_secrets() {
        let sample = r#"[
          {
            "id": "{11111111-2222-3333-4444-555555555555}",
            "title": "Google Workspace",
            "url": "https://accounts.google.com",
            "domain": "google.com",
            "email": "ops@example.com",
            "password": "SUPER_SECRET_PASSWORD",
            "otpSecret": "JBSWY3DPEHPK3PXP",
            "note": "private recovery note"
          }
        ]"#;

        let metas = parse_dashlane_metadata(sample).unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(metas[0].login, "ops@example.com");
        assert!(metas[0].has_otp);
        assert_eq!(metas[0].urls.len(), 2);

        // Confirm debug output of metadata never contains secret values
        let dbg = format!("{:?}", metas[0]);
        assert!(!dbg.contains("SUPER_SECRET_PASSWORD"));
        assert!(!dbg.contains("JBSWY3DPEHPK3PXP"));
        assert!(!dbg.contains("private recovery note"));

        // Confirm JIT fallback password extraction works when needed
        let pw = extract_dashlane_password_from_json(
            sample,
            "{11111111-2222-3333-4444-555555555555}",
        )
        .unwrap();
        assert_eq!(pw.expose_secret(), "SUPER_SECRET_PASSWORD");
    }
}
