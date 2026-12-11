use crate::email_otp::{GmailOAuthConfig, ImapAccountConfig};
use crate::error::{AuthError, AuthResult};
use crate::security::{inspect_idp_redirect_target, VerifiedOrigin};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub general: GeneralConfig,
    pub vaults: VaultsConfig,
    pub browser: BrowserConfig,
    pub security: SecurityConfig,
    pub email_otp: EmailOtpConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EmailOtpConfig {
    /// IMAP over TLS (port 993) accounts (Gmail App Password, Fastmail, Proton Bridge, Outlook, etc.)
    pub imap_accounts: Vec<ImapAccountConfig>,
    /// Gmail REST API (`gmail.readonly`) OAuth2 accounts
    pub gmail_accounts: Vec<GmailOAuthConfig>,
    /// Optional custom email reader plugin: `<cmd> recent <domain> [account]` -> JSON array of `{from, subject, received_at, body}`
    pub exec_cmd: Option<Vec<String>>,
    /// Extra allowed sender domains mapped by site registrable domain (e.g. `"xero.com" = ["sendgrid.net"]`)
    pub sender_aliases: HashMap<String, Vec<String>>,
    /// Max seconds to poll inbox waiting for a fresh email OTP or magic link
    pub poll_timeout_secs: u64,
    /// Polling cadence in milliseconds
    pub poll_interval_ms: u64,
}

impl Default for EmailOtpConfig {
    fn default() -> Self {
        Self {
            imap_accounts: Vec::new(),
            gmail_accounts: Vec::new(),
            exec_cmd: None,
            sender_aliases: HashMap::new(),
            poll_timeout_secs: 30,
            poll_interval_ms: 2500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub audit_log_path: Option<PathBuf>,
    pub allow_localhost_http: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultsConfig {
    /// Ordered list of vault providers to enable. Empty = auto-detect installed CLIs.
    /// Supported names: "dashlane", "onepassword", "bitwarden", "keepassxc", "exec".
    pub enabled: Vec<String>,
    pub dashlane_bin: Option<String>,
    pub onepassword_bin: Option<String>,
    pub bitwarden_bin: Option<String>,
    pub keepassxc_bin: Option<String>,
    pub keepassxc_db: Option<PathBuf>,
    pub exec_provider_cmd: Option<Vec<String>>,
    /// Cache metadata index for this many seconds before re-querying CLI.
    pub metadata_cache_ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserConfig {
    /// Preferred driver order: "extension", "cdp", or "auto" (tries extension first, then CDP).
    pub driver: String,
    /// Optional explicit browser profile user-data-dir containing DevToolsActivePort (e.g., Brave's User Data).
    pub user_data_dir: Option<PathBuf>,
    /// Optional explicit CDP HTTP endpoint (e.g., "http://127.0.0.1:9222").
    pub browser_url: Option<String>,
    /// Local IPC pipe / socket path for the Native Messaging extension bridge.
    pub ipc_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// Full-vault 0-HITL is enabled by default. Add origin patterns here only if you want specific sites blocked.
    pub deny_origins: Vec<String>,
    /// Maximum total logins per rolling 60-minute window across all origins.
    pub max_logins_per_hour: usize,
    /// Anomaly burst brake: maximum DISTINCT origins authenticated within `burst_window_secs`.
    pub max_distinct_origins_in_burst: usize,
    pub burst_window_secs: u64,
    /// Minimum seconds between repeated login attempts on the exact same origin.
    pub min_seconds_between_same_origin: u64,
    /// After 1 failed login on (origin, handle), block automated retries for this many seconds.
    pub circuit_breaker_cooldown_secs: u64,
    /// Minimum seconds remaining in the 30-second TOTP window before fetching an OTP code.
    pub totp_min_remaining_secs: u64,
    /// Automatically tick "Remember this device / Trust this browser" checkboxes on login & 2FA forms.
    pub trust_device_on_2fa: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            general: GeneralConfig::default(),
            vaults: VaultsConfig::default(),
            browser: BrowserConfig::default(),
            security: SecurityConfig::default(),
            email_otp: EmailOtpConfig::default(),
        }
    }
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            audit_log_path: None,
            allow_localhost_http: false,
        }
    }
}

impl Default for VaultsConfig {
    fn default() -> Self {
        Self {
            enabled: Vec::new(),
            dashlane_bin: None,
            onepassword_bin: None,
            bitwarden_bin: None,
            keepassxc_bin: None,
            keepassxc_db: None,
            exec_provider_cmd: None,
            metadata_cache_ttl_secs: 300,
        }
    }
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            driver: "auto".into(),
            user_data_dir: None,
            browser_url: None,
            ipc_endpoint: None,
        }
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            deny_origins: Vec::new(),
            max_logins_per_hour: 25,
            max_distinct_origins_in_burst: 4,
            burst_window_secs: 120,
            min_seconds_between_same_origin: 10,
            circuit_breaker_cooldown_secs: 900,
            totp_min_remaining_secs: 4,
            trust_device_on_2fa: true,
        }
    }
}

impl Config {
    pub fn default_config_dir() -> PathBuf {
        dirs::config_local_dir()
            .or_else(dirs::config_dir)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("blind-auth")
    }

    pub fn default_config_path() -> PathBuf {
        Self::default_config_dir().join("config.toml")
    }

    pub fn resolved_audit_log_path(&self) -> PathBuf {
        self.general
            .audit_log_path
            .clone()
            .unwrap_or_else(|| Self::default_config_dir().join("audit.jsonl"))
    }

    pub fn load(explicit_path: Option<&Path>) -> AuthResult<Self> {
        let path = explicit_path
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("BLIND_AUTH_CONFIG").map(PathBuf::from))
            .unwrap_or_else(Self::default_config_path);

        if !path.exists() {
            return Ok(Self::default());
        }

        let raw = std::fs::read_to_string(&path)
            .map_err(|e| AuthError::Config(format!("failed reading {}: {e}", path.display())))?;
        let cfg: Config = toml::from_str(&raw)
            .map_err(|e| AuthError::Config(format!("failed parsing {}: {e}", path.display())))?;
        Ok(cfg)
    }
}

/// Deterministic runtime policy enforcer: denylist, circuit breaker, cooldowns, and anomaly burst brake.
#[derive(Debug)]
pub struct PolicyGuard {
    cfg: SecurityConfig,
    allow_localhost_http: bool,
    hourly_attempts: VecDeque<(Instant, String)>,
    last_origin_attempt: HashMap<String, Instant>,
    /// Keyed by `(canonical_origin, account_label)` so handle rotation cannot bypass a tripped breaker.
    tripped_breakers: HashMap<(String, String), Instant>,
}

impl PolicyGuard {
    pub fn new(cfg: SecurityConfig, allow_localhost_http: bool) -> Self {
        Self {
            cfg,
            allow_localhost_http,
            hourly_attempts: VecDeque::new(),
            last_origin_attempt: HashMap::new(),
            tripped_breakers: HashMap::new(),
        }
    }

    /// Check whether an origin is allowed to even list accounts (denylist check).
    pub fn check_origin_allowed(&self, origin: &VerifiedOrigin, raw_url: &str) -> AuthResult<()> {
        for pat in &self.cfg.deny_origins {
            if origin.matches_pattern(pat) {
                return Err(AuthError::PolicyDenied(format!(
                    "origin {} is blocked by deny_origins rule '{pat}'",
                    origin.canonical
                )));
            }
        }
        inspect_idp_redirect_target(raw_url, &self.cfg.deny_origins, self.allow_localhost_http)?;
        Ok(())
    }

    /// Enforce all deterministic pre-login checks (denylist, circuit breaker, cooldown, anomaly burst brake).
    pub fn check_and_record_attempt(
        &mut self,
        origin: &VerifiedOrigin,
        raw_url: &str,
        account_label: &str,
    ) -> AuthResult<()> {
        self.check_origin_allowed(origin, raw_url)?;

        let now = Instant::now();
        let breaker_key = (origin.canonical.clone(), account_label.to_ascii_lowercase());
        if let Some(&tripped_at) = self.tripped_breakers.get(&breaker_key) {
            let cooldown = Duration::from_secs(self.cfg.circuit_breaker_cooldown_secs);
            if let Some(remaining) = cooldown.checked_sub(now.saturating_duration_since(tripped_at)) {
                return Err(AuthError::CircuitBreakerOpen {
                    origin: origin.canonical.clone(),
                    retry_after_secs: remaining.as_secs().max(1),
                });
            }
            self.tripped_breakers.remove(&breaker_key);
        }

        // Same-origin cooldown
        if self.cfg.min_seconds_between_same_origin > 0 {
            if let Some(&last) = self.last_origin_attempt.get(&origin.canonical) {
                let min_gap = Duration::from_secs(self.cfg.min_seconds_between_same_origin);
                if now.saturating_duration_since(last) < min_gap {
                    return Err(AuthError::AnomalyBrake(format!(
                        "rate limit: repeated login attempt on {} within {}s",
                        origin.canonical, self.cfg.min_seconds_between_same_origin
                    )));
                }
            }
        }

        // Prune attempts older than 1 hour
        let one_hour = Duration::from_secs(3600);
        while let Some((ts, _)) = self.hourly_attempts.front() {
            if now.saturating_duration_since(*ts) > one_hour {
                self.hourly_attempts.pop_front();
            } else {
                break;
            }
        }

        if self.hourly_attempts.len() >= self.cfg.max_logins_per_hour {
            return Err(AuthError::AnomalyBrake(format!(
                "hourly login cap ({}) reached",
                self.cfg.max_logins_per_hour
            )));
        }

        // Anomaly burst brake: distinct origins authenticated inside rolling burst window
        let burst_window = Duration::from_secs(self.cfg.burst_window_secs);
        let mut distinct_recent: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (ts, orig) in &self.hourly_attempts {
            if now.saturating_duration_since(*ts) <= burst_window {
                distinct_recent.insert(orig.as_str());
            }
        }
        distinct_recent.insert(origin.canonical.as_str());
        if distinct_recent.len() > self.cfg.max_distinct_origins_in_burst {
            return Err(AuthError::AnomalyBrake(format!(
                "burst brake: attempted logins across {} distinct origins inside {}s (max {})",
                distinct_recent.len(),
                self.cfg.burst_window_secs,
                self.cfg.max_distinct_origins_in_burst
            )));
        }

        self.hourly_attempts.push_back((now, origin.canonical.clone()));
        self.last_origin_attempt.insert(origin.canonical.clone(), now);
        Ok(())
    }

    /// Trip the circuit breaker after an invalid-credential response to prevent account lockouts.
    pub fn trip_circuit_breaker(&mut self, origin: &VerifiedOrigin, account_label: &str) {
        let key = (origin.canonical.clone(), account_label.to_ascii_lowercase());
        self.tripped_breakers.insert(key, Instant::now());
    }

    pub fn active_breakers(&self) -> Vec<String> {
        let now = Instant::now();
        let cooldown = Duration::from_secs(self.cfg.circuit_breaker_cooldown_secs);
        self.tripped_breakers
            .iter()
            .filter_map(|((orig, acct), ts)| {
                cooldown
                    .checked_sub(now.saturating_duration_since(*ts))
                    .map(|rem| format!("{acct} @ {orig} ({}s remaining)", rem.as_secs()))
            })
            .collect()
    }

    pub fn totp_min_remaining_secs(&self) -> u64 {
        self.cfg.totp_min_remaining_secs
    }

    pub fn trust_device_on_2fa(&self) -> bool {
        self.cfg.trust_device_on_2fa
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circuit_breaker_blocks_retries_after_failure() {
        let mut guard = PolicyGuard::new(
            SecurityConfig {
                min_seconds_between_same_origin: 0,
                circuit_breaker_cooldown_secs: 600,
                ..Default::default()
            },
            false,
        );
        let origin = VerifiedOrigin::parse("https://accounts.google.com/v3/signin", false).unwrap();
        assert!(guard
            .check_and_record_attempt(&origin, "https://accounts.google.com/v3/signin", "ops@example.com")
            .is_ok());

        guard.trip_circuit_breaker(&origin, "ops@example.com");
        let err = guard
            .check_and_record_attempt(&origin, "https://accounts.google.com/v3/signin", "ops@example.com")
            .unwrap_err();
        assert!(matches!(err, AuthError::CircuitBreakerOpen { .. }));
    }

    #[test]
    fn anomaly_burst_brake_stops_cross_domain_spree() {
        let mut guard = PolicyGuard::new(
            SecurityConfig {
                max_distinct_origins_in_burst: 2,
                burst_window_secs: 120,
                min_seconds_between_same_origin: 0,
                ..Default::default()
            },
            false,
        );

        let o1 = VerifiedOrigin::parse("https://a.example.com/login", false).unwrap();
        let o2 = VerifiedOrigin::parse("https://b.example.com/login", false).unwrap();
        let o3 = VerifiedOrigin::parse("https://c.example.com/login", false).unwrap();

        assert!(guard.check_and_record_attempt(&o1, "https://a.example.com/login", "u").is_ok());
        assert!(guard.check_and_record_attempt(&o2, "https://b.example.com/login", "u").is_ok());
        let err = guard
            .check_and_record_attempt(&o3, "https://c.example.com/login", "u")
            .unwrap_err();
        assert!(matches!(err, AuthError::AnomalyBrake(_)));
    }

    #[test]
    fn optional_denylist_blocks_matching_origins() {
        let guard = PolicyGuard::new(
            SecurityConfig {
                deny_origins: vec!["https://*.commbank.com.au".into()],
                ..Default::default()
            },
            false,
        );
        let bank = VerifiedOrigin::parse("https://netbank.commbank.com.au/login", false).unwrap();
        assert!(guard
            .check_origin_allowed(&bank, "https://netbank.commbank.com.au/login")
            .is_err());

        let normal = VerifiedOrigin::parse("https://github.com/login", false).unwrap();
        assert!(guard
            .check_origin_allowed(&normal, "https://github.com/login")
            .is_ok());
    }
}
