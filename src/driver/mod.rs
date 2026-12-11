pub mod cdp;
pub mod extension_bridge;

use crate::error::{AuthError, AuthResult};
use crate::policy::BrowserConfig;
use crate::security::VerifiedOrigin;
use async_trait::async_trait;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveTabInfo {
    pub driver: String,
    pub target_id: String,
    pub url: String,
    pub title: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginStatus {
    Authenticated,
    Submitted,
    NeedsOtp,
    NeedsEmailOtp,
    NeedsHumanChallenge,
    InvalidCredentials,
    NoLoginForm,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginOutcome {
    pub status: LoginStatus,
    pub landed_url: String,
    pub detail: String,
}

#[async_trait]
pub trait BrowserDriver: Send + Sync {
    fn name(&self) -> &'static str;
    async fn is_available(&self) -> bool;
    async fn get_target_tab(
        &self,
        page_hint: Option<&str>,
        expected_origin: Option<&str>,
    ) -> AuthResult<ActiveTabInfo>;
    async fn fill_login(
        &self,
        target_id: &str,
        expected_origin: &VerifiedOrigin,
        allow_localhost_http: bool,
        username: &str,
        password: &SecretString,
        trust_device: bool,
    ) -> AuthResult<LoginOutcome>;
    async fn fill_otp(
        &self,
        target_id: &str,
        expected_origin: &VerifiedOrigin,
        allow_localhost_http: bool,
        otp_code: &SecretString,
        trust_device: bool,
    ) -> AuthResult<LoginOutcome>;

    /// Attempt to switch away from a Passkey / WebAuthn / Push prompt to TOTP Authenticator App
    /// or Email Verification Code when the site offers an alternative 2FA method.
    async fn switch_2fa_method(
        &self,
        _target_id: &str,
        _expected_origin: &VerifiedOrigin,
        _allow_localhost_http: bool,
        _prefer_totp: bool,
        _prefer_email: bool,
    ) -> AuthResult<Option<LoginOutcome>> {
        Ok(None)
    }

    /// Navigate the verified tab directly to an origin-pinned magic sign-in link extracted from email.
    /// The magic link URL (containing a secret token) never enters LLM context.
    async fn navigate_magic_link(
        &self,
        _target_id: &str,
        _expected_origin: &VerifiedOrigin,
        _allow_localhost_http: bool,
        _magic_url: &SecretString,
    ) -> AuthResult<LoginOutcome> {
        Err(AuthError::Browser {
            driver: self.name().into(),
            message: "magic link navigation not supported by this driver".into(),
        })
    }
}

/// Routes browser operations across Universal WebExtension Bridge and Direct CDP Driver.
pub struct DriverRouter {
    drivers: Vec<Arc<dyn BrowserDriver>>,
}

impl DriverRouter {
    pub fn from_config(cfg: &BrowserConfig) -> Self {
        let ext = Arc::new(extension_bridge::ExtensionBridgeDriver::new(
            cfg.ipc_endpoint.clone(),
        )) as Arc<dyn BrowserDriver>;
        let cdp = Arc::new(cdp::CdpDriver::new(
            cfg.user_data_dir.clone(),
            cfg.browser_url.clone(),
        )) as Arc<dyn BrowserDriver>;

        let drivers = match cfg.driver.to_ascii_lowercase().as_str() {
            "cdp" => vec![cdp],
            "extension" | "ext" => vec![ext],
            _ => vec![ext, cdp],
        };
        Self { drivers }
    }

    pub fn with_drivers(drivers: Vec<Arc<dyn BrowserDriver>>) -> Self {
        Self { drivers }
    }

    pub async fn available_drivers(&self) -> Vec<String> {
        let mut out = Vec::new();
        for d in &self.drivers {
            if d.is_available().await {
                out.push(d.name().to_string());
            }
        }
        out
    }

    pub async fn pick_driver(&self) -> AuthResult<Arc<dyn BrowserDriver>> {
        for d in &self.drivers {
            if d.is_available().await {
                return Ok(d.clone());
            }
        }
        Err(AuthError::NoBrowserConnected)
    }

    pub async fn get_target_tab(
        &self,
        page_hint: Option<&str>,
        expected_origin: Option<&str>,
    ) -> AuthResult<(Arc<dyn BrowserDriver>, ActiveTabInfo)> {
        let mut last_err = AuthError::NoBrowserConnected;
        for d in &self.drivers {
            if !d.is_available().await {
                continue;
            }
            match d.get_target_tab(page_hint, expected_origin).await {
                Ok(tab) => return Ok((d.clone(), tab)),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}
