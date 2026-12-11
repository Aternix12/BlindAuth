use crate::audit::{AuditEntry, AuditLog};
use crate::driver::{DriverRouter, LoginStatus};
use crate::email_otp::{EmailOtpEngine, EmailVerification};
use crate::error::{AuthError, AuthResult};
use crate::policy::{Config, PolicyGuard};
use crate::security::{totp_wait_duration, VerifiedOrigin};
use crate::vault::{PublicAccountHandle, VaultRegistry};
use chrono::Utc;
use serde::Serialize;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize)]
pub struct ListAccountsResponse {
    pub driver: String,
    pub target_id: String,
    pub origin: String,
    pub title: String,
    pub accounts: Vec<PublicAccountHandle>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignInResponse {
    pub status: LoginStatus,
    pub driver: String,
    pub origin: String,
    pub landed_url: String,
    pub provider: String,
    pub account_label: String,
    pub otp_submitted: bool,
    pub email_otp_used: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusResponse {
    pub available_drivers: Vec<String>,
    pub available_vaults: Vec<String>,
    pub email_otp_sources: Vec<String>,
    pub active_circuit_breakers: Vec<String>,
    pub audit_log_path: String,
    pub recent_audit: Vec<AuditEntry>,
}

/// Central zero-knowledge authentication broker.
/// Orchestrates password fill, Passkey -> TOTP/Email-OTP method switching,
/// TOTP window freshness, blind Email-OTP / origin-pinned Magic Links,
/// "Remember this device" persistence, circuit breakers, and redacted auditing.
pub struct BlindAuthBroker {
    allow_localhost_http: bool,
    vaults: Arc<VaultRegistry>,
    drivers: Arc<DriverRouter>,
    email_otp: Arc<EmailOtpEngine>,
    policy: Mutex<PolicyGuard>,
    audit: AuditLog,
    fill_lock: Mutex<()>,
}

impl BlindAuthBroker {
    pub fn from_config(cfg: Config) -> Self {
        let audit_path = cfg.resolved_audit_log_path();
        let vaults = Arc::new(VaultRegistry::from_config(&cfg.vaults));
        let drivers = Arc::new(DriverRouter::from_config(&cfg.browser));
        let email_otp = Arc::new(EmailOtpEngine::new(cfg.email_otp));
        let policy = Mutex::new(PolicyGuard::new(
            cfg.security,
            cfg.general.allow_localhost_http,
        ));
        Self {
            allow_localhost_http: cfg.general.allow_localhost_http,
            vaults,
            drivers,
            email_otp,
            policy,
            audit: AuditLog::new(audit_path),
            fill_lock: Mutex::new(()),
        }
    }

    pub fn new(
        allow_localhost_http: bool,
        vaults: Arc<VaultRegistry>,
        drivers: Arc<DriverRouter>,
        email_otp: Arc<EmailOtpEngine>,
        policy: PolicyGuard,
        audit: AuditLog,
    ) -> Self {
        Self {
            allow_localhost_http,
            vaults,
            drivers,
            email_otp,
            policy: Mutex::new(policy),
            audit,
            fill_lock: Mutex::new(()),
        }
    }

    pub async fn status(&self, audit_limit: usize) -> StatusResponse {
        let available_drivers = self.drivers.available_drivers().await;
        let available_vaults = self.vaults.provider_names();
        let email_otp_sources = self.email_otp.configured_sources();
        let active_circuit_breakers = self.policy.lock().await.active_breakers();
        let recent_audit = self.audit.tail(audit_limit);
        StatusResponse {
            available_drivers,
            available_vaults,
            email_otp_sources,
            active_circuit_breakers,
            audit_log_path: self.audit.path().display().to_string(),
            recent_audit,
        }
    }

    pub async fn sync_vaults(&self) -> Vec<(String, Result<(), String>)> {
        self.vaults.sync_all().await
    }

    /// Inspect the live browser tab's verified origin and return ONLY matching opaque handles.
    pub async fn list_accounts(
        &self,
        page_hint: Option<&str>,
        expected_origin: Option<&str>,
    ) -> AuthResult<ListAccountsResponse> {
        let (driver, tab) = self
            .drivers
            .get_target_tab(page_hint, expected_origin)
            .await?;

        let origin = VerifiedOrigin::parse(&tab.url, self.allow_localhost_http)?;
        self.policy
            .lock()
            .await
            .check_origin_allowed(&origin, &tab.url)?;

        let accounts = self.vaults.list_for_origin(&origin).await?;

        Ok(ListAccountsResponse {
            driver: driver.name().to_string(),
            target_id: tab.target_id,
            origin: origin.canonical,
            title: tab.title,
            accounts,
        })
    }

    /// Perform an atomic zero-knowledge sign-in on the verified active browser tab.
    /// Automatically handles:
    /// - Hidden email toggles & account choosers
    /// - Single-step, multi-step (`email -> Next -> password`), and password-only re-auth
    /// - Passkey/WebAuthn -> TOTP or Email-OTP automatic fallback switching
    /// - Vault TOTP chaining with 4-second expiry window guard
    /// - Blind Email-OTP code polling & origin-pinned magic link navigation
    /// - "Remember this device" checkbox persistence
    pub async fn sign_in(
        &self,
        handle: &str,
        page_hint: Option<&str>,
        expected_origin: Option<&str>,
        auto_otp: bool,
    ) -> AuthResult<SignInResponse> {
        let _guard = self.fill_lock.lock().await;
        let login_started_at = Utc::now();

        let (driver, tab) = self
            .drivers
            .get_target_tab(page_hint, expected_origin)
            .await?;

        let origin = VerifiedOrigin::parse(&tab.url, self.allow_localhost_http)?;
        let resolved = self.vaults.resolve_handle(handle).await?;

        let trust_device = {
            let mut pol = self.policy.lock().await;
            if let Err(err) = pol.check_and_record_attempt(&origin, &tab.url, &resolved.login) {
                self.audit.record(&AuditEntry {
                    timestamp: Utc::now(),
                    action: "sign_in".into(),
                    origin: origin.canonical.clone(),
                    provider: resolved.provider.clone(),
                    account_label: resolved.login.clone(),
                    decision: "denied".into(),
                    status: "blocked".into(),
                    detail: err.to_string(),
                });
                return Err(err);
            }
            pol.trust_device_on_2fa()
        };

        // JIT password fetch (strictly re-verifies handle belongs to this verified origin)
        let (resolved, password) = self
            .vaults
            .fetch_password_for_origin(handle, &origin)
            .await?;

        let mut outcome = driver
            .fill_login(
                &tab.target_id,
                &origin,
                self.allow_localhost_http,
                &resolved.login,
                &password,
                trust_device,
            )
            .await?;
        drop(password);

        let mut otp_submitted = false;
        let mut email_otp_used = false;
        let has_email_reader = self.email_otp.is_configured();

        // If site defaulted to Passkey / WebAuthn / Push AND we have TOTP or Email-OTP available,
        // automatically click "Use authenticator app" / "More options" / "Email me a code"!
        if auto_otp
            && outcome.status == LoginStatus::NeedsHumanChallenge
            && (resolved.has_otp || has_email_reader)
        {
            if let Ok(Some(switched)) = driver
                .switch_2fa_method(
                    &tab.target_id,
                    &origin,
                    self.allow_localhost_http,
                    resolved.has_otp,
                    has_email_reader,
                )
                .await
            {
                outcome = switched;
            }
        }

        // Chain Vault TOTP automatically when requested
        if auto_otp && outcome.status == LoginStatus::NeedsOtp && resolved.has_otp {
            let min_rem = self.policy.lock().await.totp_min_remaining_secs();
            if let Some(wait_dur) = totp_wait_duration(min_rem) {
                tokio::time::sleep(wait_dur).await;
            }
            if let Ok((_, Some(otp_code))) = self.vaults.fetch_totp_for_origin(handle, &origin).await
            {
                outcome = driver
                    .fill_otp(
                        &tab.target_id,
                        &origin,
                        self.allow_localhost_http,
                        &otp_code,
                        trust_device,
                    )
                    .await?;
                drop(otp_code);
                otp_submitted = true;
            }
        }

        // Chain Blind Email-OTP or Origin-Pinned Magic Link when requested (or when OTP box exists with no TOTP seed)
        if auto_otp
            && has_email_reader
            && (outcome.status == LoginStatus::NeedsEmailOtp
                || (outcome.status == LoginStatus::NeedsOtp && !otp_submitted))
        {
            match self
                .email_otp
                .wait_for_verification(
                    &origin,
                    Some(&resolved.login),
                    login_started_at,
                    self.allow_localhost_http,
                )
                .await
            {
                Ok(EmailVerification::OtpCode(code)) => {
                    outcome = driver
                        .fill_otp(
                            &tab.target_id,
                            &origin,
                            self.allow_localhost_http,
                            &code,
                            trust_device,
                        )
                        .await?;
                    drop(code);
                    otp_submitted = true;
                    email_otp_used = true;
                }
                Ok(EmailVerification::MagicLink(link)) => {
                    outcome = driver
                        .navigate_magic_link(
                            &tab.target_id,
                            &origin,
                            self.allow_localhost_http,
                            &link,
                        )
                        .await?;
                    drop(link);
                    email_otp_used = true;
                }
                Err(e) => {
                    outcome.detail = format!("{} (email_otp fallback: {e})", outcome.detail);
                }
            }
        }

        if outcome.status == LoginStatus::InvalidCredentials {
            self.policy
                .lock()
                .await
                .trip_circuit_breaker(&origin, &resolved.login);
        }

        self.audit.record(&AuditEntry {
            timestamp: Utc::now(),
            action: "sign_in".into(),
            origin: origin.canonical.clone(),
            provider: resolved.provider.clone(),
            account_label: resolved.login.clone(),
            decision: "allow".into(),
            status: format!("{:?}", outcome.status).to_ascii_lowercase(),
            detail: outcome.detail.clone(),
        });

        Ok(SignInResponse {
            status: outcome.status,
            driver: driver.name().to_string(),
            origin: origin.canonical,
            landed_url: outcome.landed_url,
            provider: resolved.provider,
            account_label: resolved.login,
            otp_submitted,
            email_otp_used,
            detail: outcome.detail,
        })
    }

    /// Standalone Vault TOTP / 2FA code fill on the verified active tab.
    pub async fn fill_otp(
        &self,
        handle: &str,
        page_hint: Option<&str>,
        expected_origin: Option<&str>,
    ) -> AuthResult<SignInResponse> {
        let _guard = self.fill_lock.lock().await;

        let (driver, tab) = self
            .drivers
            .get_target_tab(page_hint, expected_origin)
            .await?;
        let origin = VerifiedOrigin::parse(&tab.url, self.allow_localhost_http)?;
        let _ = self.vaults.resolve_handle(handle).await?;

        let (min_rem, trust_device) = {
            let pol = self.policy.lock().await;
            pol.check_origin_allowed(&origin, &tab.url)?;
            (pol.totp_min_remaining_secs(), pol.trust_device_on_2fa())
        };

        if let Some(wait_dur) = totp_wait_duration(min_rem) {
            tokio::time::sleep(wait_dur).await;
        }

        let (resolved, maybe_otp) = self.vaults.fetch_totp_for_origin(handle, &origin).await?;
        let Some(otp_code) = maybe_otp else {
            return Err(AuthError::Vault {
                provider: resolved.provider,
                message: "account has no TOTP authenticator configured in vault".into(),
            });
        };

        let outcome = driver
            .fill_otp(
                &tab.target_id,
                &origin,
                self.allow_localhost_http,
                &otp_code,
                trust_device,
            )
            .await?;
        drop(otp_code);

        self.audit.record(&AuditEntry {
            timestamp: Utc::now(),
            action: "fill_otp".into(),
            origin: origin.canonical.clone(),
            provider: resolved.provider.clone(),
            account_label: resolved.login.clone(),
            decision: "allow".into(),
            status: format!("{:?}", outcome.status).to_ascii_lowercase(),
            detail: outcome.detail.clone(),
        });

        Ok(SignInResponse {
            status: outcome.status,
            driver: driver.name().to_string(),
            origin: origin.canonical,
            landed_url: outcome.landed_url,
            provider: resolved.provider,
            account_label: resolved.login,
            otp_submitted: true,
            email_otp_used: false,
            detail: outcome.detail,
        })
    }

    /// Standalone zero-knowledge Email-OTP / Magic-Link completion on the verified active tab.
    pub async fn fill_email_otp(
        &self,
        account_hint: Option<&str>,
        page_hint: Option<&str>,
        expected_origin: Option<&str>,
        lookback_secs: u64,
    ) -> AuthResult<SignInResponse> {
        let _guard = self.fill_lock.lock().await;

        let (driver, tab) = self
            .drivers
            .get_target_tab(page_hint, expected_origin)
            .await?;
        let origin = VerifiedOrigin::parse(&tab.url, self.allow_localhost_http)?;

        let trust_device = {
            let pol = self.policy.lock().await;
            pol.check_origin_allowed(&origin, &tab.url)?;
            pol.trust_device_on_2fa()
        };

        let since = Utc::now() - chrono::Duration::seconds(lookback_secs.min(600) as i64);
        let verification = self
            .email_otp
            .wait_for_verification(&origin, account_hint, since, self.allow_localhost_http)
            .await?;

        let (outcome, otp_submitted) = match verification {
            EmailVerification::OtpCode(code) => {
                let res = driver
                    .fill_otp(
                        &tab.target_id,
                        &origin,
                        self.allow_localhost_http,
                        &code,
                        trust_device,
                    )
                    .await?;
                drop(code);
                (res, true)
            }
            EmailVerification::MagicLink(link) => {
                let res = driver
                    .navigate_magic_link(
                        &tab.target_id,
                        &origin,
                        self.allow_localhost_http,
                        &link,
                    )
                    .await?;
                drop(link);
                (res, false)
            }
        };

        let label = account_hint.unwrap_or("email_otp").to_string();
        self.audit.record(&AuditEntry {
            timestamp: Utc::now(),
            action: "fill_email_otp".into(),
            origin: origin.canonical.clone(),
            provider: "email_otp".into(),
            account_label: label.clone(),
            decision: "allow".into(),
            status: format!("{:?}", outcome.status).to_ascii_lowercase(),
            detail: outcome.detail.clone(),
        });

        Ok(SignInResponse {
            status: outcome.status,
            driver: driver.name().to_string(),
            origin: origin.canonical,
            landed_url: outcome.landed_url,
            provider: "email_otp".into(),
            account_label: label,
            otp_submitted,
            email_otp_used: true,
            detail: outcome.detail,
        })
    }
}
