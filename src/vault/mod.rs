pub mod bitwarden;
pub mod dashlane;
pub mod exec;
pub mod keepassxc;
pub mod onepassword;

use crate::error::{AuthError, AuthResult};
use crate::policy::VaultsConfig;
use crate::security::VerifiedOrigin;
use async_trait::async_trait;
use rand::Rng;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

/// Internal sanitized metadata returned by a VaultProvider.
/// Never stores plaintext passwords, OTP seeds, or secret notes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntryMeta {
    pub internal_id: String,
    pub provider: String,
    pub title: String,
    pub login: String,
    pub urls: Vec<String>,
    pub has_otp: bool,
}

/// Safe public view returned to the AI agent (opaque session handle, zero secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicAccountHandle {
    pub handle: String,
    pub provider: String,
    pub title: String,
    pub login: String,
    pub has_otp: bool,
}

#[derive(Debug, Clone)]
pub struct ResolvedHandle {
    pub handle: String,
    pub provider: String,
    pub internal_id: String,
    pub title: String,
    pub login: String,
    pub urls: Vec<String>,
    pub has_otp: bool,
}

#[async_trait]
pub trait VaultProvider: Send + Sync {
    fn name(&self) -> &str;
    fn is_available(&self) -> bool;
    async fn sync(&self) -> AuthResult<()>;
    async fn list_metadata(&self) -> AuthResult<Vec<VaultEntryMeta>>;
    async fn fetch_password(&self, internal_id: &str) -> AuthResult<SecretString>;
    async fn fetch_totp(&self, internal_id: &str) -> AuthResult<Option<SecretString>>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiskProviderCache {
    saved_unix_secs: u64,
    entries: Vec<VaultEntryMeta>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DiskMetadataIndex {
    providers: HashMap<String, DiskProviderCache>,
}

fn metadata_cache_path() -> Option<PathBuf> {
    dirs::data_local_dir().map(|d| d.join("blind-auth").join("metadata_index.json"))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_disk_provider_cache(provider_name: &str) -> Option<(u64, Vec<VaultEntryMeta>)> {
    let path = metadata_cache_path()?;
    let raw = std::fs::read_to_string(&path).ok()?;
    let idx: DiskMetadataIndex = serde_json::from_str(&raw).ok()?;
    let entry = idx.providers.get(provider_name)?;
    let age_secs = now_unix_secs().saturating_sub(entry.saved_unix_secs);
    Some((age_secs, entry.entries.clone()))
}

fn save_disk_provider_cache(provider_name: &str, entries: &[VaultEntryMeta]) {
    let Some(path) = metadata_cache_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut idx = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<DiskMetadataIndex>(&s).ok())
        .unwrap_or_default();
    idx.providers.insert(
        provider_name.to_string(),
        DiskProviderCache {
            saved_unix_secs: now_unix_secs(),
            entries: entries.to_vec(),
        },
    );
    if let Ok(json) = serde_json::to_string(&idx) {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

fn clear_disk_provider_cache(provider_name: &str) {
    let Some(path) = metadata_cache_path() else {
        return;
    };
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return;
    };
    let Ok(mut idx) = serde_json::from_str::<DiskMetadataIndex>(&raw) else {
        return;
    };
    if idx.providers.remove(provider_name).is_some() {
        if let Ok(json) = serde_json::to_string(&idx) {
            let _ = std::fs::write(&path, json);
        }
    }
}

struct CachedMetadata {
    fetched_at: Instant,
    entries: Vec<VaultEntryMeta>,
}

/// Multi-vault coordinator: auto-discovers installed password managers, caches safe metadata only,
/// and issues random per-session handles scoped to verified browser origins.
pub struct VaultRegistry {
    providers: Vec<Arc<dyn VaultProvider>>,
    cache_ttl: Duration,
    cache: RwLock<HashMap<String, CachedMetadata>>,
    /// Maps opaque handle ("acc_8f31a2c9") -> ResolvedHandle
    handles: RwLock<HashMap<String, ResolvedHandle>>,
    /// Stable mapping per session from `(provider, internal_id)` -> handle
    id_to_handle: RwLock<HashMap<(String, String), String>>,
}

impl VaultRegistry {
    pub fn from_config(cfg: &VaultsConfig) -> Self {
        let mut providers: Vec<Arc<dyn VaultProvider>> = Vec::new();
        let wanted: Vec<String> = cfg
            .enabled
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let auto = wanted.is_empty();

        if auto || wanted.iter().any(|w| w == "dashlane" || w == "dcli") {
            let p = dashlane::DashlaneProvider::new(cfg.dashlane_bin.clone());
            if !auto || p.is_available() {
                providers.push(Arc::new(p));
            }
        }
        if auto || wanted.iter().any(|w| w == "onepassword" || w == "1password" || w == "op") {
            let p = onepassword::OnePasswordProvider::new(cfg.onepassword_bin.clone());
            if !auto || p.is_available() {
                providers.push(Arc::new(p));
            }
        }
        if auto || wanted.iter().any(|w| w == "bitwarden" || w == "vaultwarden" || w == "bw") {
            let p = bitwarden::BitwardenProvider::new(cfg.bitwarden_bin.clone());
            if !auto || p.is_available() {
                providers.push(Arc::new(p));
            }
        }
        if auto || wanted.iter().any(|w| w == "keepassxc") {
            if let Some(ref db) = cfg.keepassxc_db {
                let p = keepassxc::KeePassXcProvider::new(cfg.keepassxc_bin.clone(), db.clone());
                if !auto || p.is_available() {
                    providers.push(Arc::new(p));
                }
            }
        }
        if let Some(ref cmd) = cfg.exec_provider_cmd {
            if !cmd.is_empty() && (auto || wanted.iter().any(|w| w == "exec")) {
                providers.push(Arc::new(exec::ExecProvider::new(cmd.clone())));
            }
        }

        Self {
            providers,
            cache_ttl: Duration::from_secs(cfg.metadata_cache_ttl_secs),
            cache: RwLock::new(HashMap::new()),
            handles: RwLock::new(HashMap::new()),
            id_to_handle: RwLock::new(HashMap::new()),
        }
    }

    pub fn with_providers(providers: Vec<Arc<dyn VaultProvider>>, cache_ttl_secs: u64) -> Self {
        Self {
            providers,
            cache_ttl: Duration::from_secs(cache_ttl_secs),
            cache: RwLock::new(HashMap::new()),
            handles: RwLock::new(HashMap::new()),
            id_to_handle: RwLock::new(HashMap::new()),
        }
    }

    pub fn provider_names(&self) -> Vec<String> {
        self.providers
            .iter()
            .filter(|p| p.is_available())
            .map(|p| p.name().to_string())
            .collect()
    }

    pub async fn sync_all(&self) -> Vec<(String, Result<(), String>)> {
        let mut results = Vec::new();
        for p in &self.providers {
            if !p.is_available() {
                continue;
            }
            let res = p.sync().await.map_err(|e| e.to_string());
            if res.is_ok() {
                self.cache.write().await.remove(p.name());
                clear_disk_provider_cache(p.name());
            }
            results.push((p.name().to_string(), res));
        }
        results
    }

    /// Return ONLY accounts whose saved URLs/domains match the verified browser origin.
    /// Never exposes unrelated vault entries to the agent.
    pub async fn list_for_origin(
        &self,
        origin: &VerifiedOrigin,
    ) -> AuthResult<Vec<PublicAccountHandle>> {
        let available: Vec<Arc<dyn VaultProvider>> = self
            .providers
            .iter()
            .filter(|p| p.is_available())
            .cloned()
            .collect();

        if available.is_empty() {
            return Err(AuthError::NoVaultProvider);
        }

        let mut matched = Vec::new();
        let mut first_error: Option<AuthError> = None;
        let mut any_succeeded = false;

        for provider in available {
            let entries = match self.get_or_refresh_metadata(&provider).await {
                Ok(e) => {
                    any_succeeded = true;
                    e
                }
                Err(e) => {
                    tracing::warn!(provider = provider.name(), error = %e, "vault metadata fetch failed");
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                    continue;
                }
            };

            for entry in entries {
                let domain_match = entry.urls.iter().any(|u| origin.matches_vault_domain(u));
                if !domain_match {
                    continue;
                }

                let handle = self.issue_or_get_handle(&entry).await;
                matched.push(PublicAccountHandle {
                    handle,
                    provider: entry.provider,
                    title: entry.title,
                    login: entry.login,
                    has_otp: entry.has_otp,
                });
            }
        }

        if !any_succeeded {
            if let Some(err) = first_error {
                return Err(err);
            }
        }

        Ok(matched)
    }

    pub async fn resolve_handle(&self, handle: &str) -> AuthResult<ResolvedHandle> {
        self.handles
            .read()
            .await
            .get(handle)
            .cloned()
            .ok_or_else(|| AuthError::HandleNotFound(handle.to_string()))
    }

    /// Fetch plaintext password JIT (wrapped in SecretString; zeroized on drop).
    /// Also re-verifies that the handle is allowed for `origin`.
    pub async fn fetch_password_for_origin(
        &self,
        handle: &str,
        origin: &VerifiedOrigin,
    ) -> AuthResult<(ResolvedHandle, SecretString)> {
        let resolved = self.resolve_handle(handle).await?;
        self.verify_handle_matches_origin(&resolved, origin)?;
        let provider = self.find_provider(&resolved.provider)?;
        let secret = provider.fetch_password(&resolved.internal_id).await?;
        Ok((resolved, secret))
    }

    /// Fetch live TOTP code JIT (wrapped in SecretString; zeroized on drop).
    pub async fn fetch_totp_for_origin(
        &self,
        handle: &str,
        origin: &VerifiedOrigin,
    ) -> AuthResult<(ResolvedHandle, Option<SecretString>)> {
        let resolved = self.resolve_handle(handle).await?;
        self.verify_handle_matches_origin(&resolved, origin)?;
        let provider = self.find_provider(&resolved.provider)?;
        let otp = provider.fetch_totp(&resolved.internal_id).await?;
        Ok((resolved, otp))
    }

    fn verify_handle_matches_origin(
        &self,
        resolved: &ResolvedHandle,
        origin: &VerifiedOrigin,
    ) -> AuthResult<()> {
        if !resolved.urls.iter().any(|u| origin.matches_vault_domain(u)) {
            return Err(AuthError::OriginMismatch(format!(
                "account handle {} is not valid for active origin {}",
                resolved.handle, origin.canonical
            )));
        }
        Ok(())
    }

    fn find_provider(&self, name: &str) -> AuthResult<Arc<dyn VaultProvider>> {
        self.providers
            .iter()
            .find(|p| p.name() == name)
            .cloned()
            .ok_or_else(|| AuthError::Vault {
                provider: name.to_string(),
                message: "provider not registered".into(),
            })
    }

    async fn get_or_refresh_metadata(
        &self,
        provider: &Arc<dyn VaultProvider>,
    ) -> AuthResult<Vec<VaultEntryMeta>> {
        let fresh_ttl = self.cache_ttl.max(Duration::from_secs(600));
        let stale_ttl_secs: u64 = 3600;

        {
            let cache = self.cache.read().await;
            if let Some(entry) = cache.get(provider.name()) {
                if entry.fetched_at.elapsed() < fresh_ttl {
                    return Ok(entry.entries.clone());
                }
            }
        }

        // Cross-process sanitized metadata-only cache (zero secrets: handles/domains/usernames only!)
        // Cuts cold `blind-auth mcp` `auth_list_accounts` from 14-90s (dcli) down to <5ms!
        if let Some((age_secs, disk_entries)) = load_disk_provider_cache(provider.name()) {
            if !disk_entries.is_empty() && age_secs < stale_ttl_secs {
                self.cache.write().await.insert(
                    provider.name().to_string(),
                    CachedMetadata {
                        fetched_at: Instant::now(),
                        entries: disk_entries.clone(),
                    },
                );
                // Stale-while-revalidate: sync & refresh in background when older than fresh_ttl
                // so foreground `auth_sign_in` never blocks on a 15s cloud vault sync!
                if age_secs >= fresh_ttl.as_secs() {
                    let prov = Arc::clone(provider);
                    tokio::spawn(async move {
                        let _ = prov.sync().await;
                        if let Ok(fresh) = prov.list_metadata().await {
                            save_disk_provider_cache(prov.name(), &fresh);
                        }
                    });
                }
                return Ok(disk_entries);
            }
        }

        let fresh = provider.list_metadata().await?;
        save_disk_provider_cache(provider.name(), &fresh);
        self.cache.write().await.insert(
            provider.name().to_string(),
            CachedMetadata {
                fetched_at: Instant::now(),
                entries: fresh.clone(),
            },
        );
        Ok(fresh)
    }

    async fn issue_or_get_handle(&self, entry: &VaultEntryMeta) -> String {
        let key = (entry.provider.clone(), entry.internal_id.clone());
        if let Some(existing) = self.id_to_handle.read().await.get(&key) {
            return existing.clone();
        }
        let rand_val: u32 = rand::thread_rng().gen();
        let handle = format!("acc_{rand_val:08x}");
        let resolved = ResolvedHandle {
            handle: handle.clone(),
            provider: entry.provider.clone(),
            internal_id: entry.internal_id.clone(),
            title: entry.title.clone(),
            login: entry.login.clone(),
            urls: entry.urls.clone(),
            has_otp: entry.has_otp,
        };
        self.id_to_handle.write().await.insert(key, handle.clone());
        self.handles.write().await.insert(handle.clone(), resolved);
        handle
    }
}

/// Find an executable in PATH or optional extra candidate paths.
pub fn find_binary(name: &str, extra_candidates: &[std::path::PathBuf]) -> Option<std::path::PathBuf> {
    let direct = std::path::Path::new(name);
    if direct.is_absolute() && direct.is_file() {
        return Some(direct.to_path_buf());
    }

    let names: Vec<String> = if cfg!(windows) && !name.to_ascii_lowercase().ends_with(".exe") {
        vec![format!("{name}.exe"), format!("{name}.cmd"), name.to_string()]
    } else {
        vec![name.to_string()]
    };

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for candidate_name in &names {
                let p = dir.join(candidate_name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }

    for candidate in extra_candidates {
        if candidate.is_file() {
            return Some(candidate.clone());
        }
    }

    None
}

/// Extract clean 6-to-8 digit TOTP code from CLI output (ignores trailing expiry text like "24s").
pub fn extract_totp_digits(raw: &str) -> Option<String> {
    for token in raw.split(|c: char| !c.is_ascii_digit()) {
        if (6..=8).contains(&token.len()) {
            return Some(token.to_string());
        }
    }
    None
}
