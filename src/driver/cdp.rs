use crate::driver::{ActiveTabInfo, BrowserDriver, LoginOutcome, LoginStatus};
use crate::error::{AuthError, AuthResult};
use crate::security::VerifiedOrigin;
use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};

/// Direct Chrome DevTools Protocol driver.
/// Auto-discovers Brave, Chrome, Edge, Vivaldi, and Chromium via `DevToolsActivePort`,
/// or connects to an explicit `--browser-url` (Playwright / remote debugging port).
///
/// Reuses a single persistent WebSocket connection so Brave/Chrome only prompts
/// "Allow remote debugging?" once per session instead of on every tool call.
///
/// Passwords, OTP codes, and magic links are NEVER interpolated into JavaScript `Runtime.evaluate`.
/// Secrets are injected strictly via native Chromium `DOM.focus` + `Input.insertText` or `Page.navigate`.
pub struct CdpDriver {
    user_data_dir: Option<PathBuf>,
    browser_url: Option<String>,
    conn: Mutex<Option<CdpClient>>,
}

impl CdpDriver {
    pub fn new(user_data_dir: Option<PathBuf>, browser_url: Option<String>) -> Self {
        Self {
            user_data_dir,
            browser_url,
            conn: Mutex::new(None),
        }
    }

    async fn resolve_ws_endpoint(&self) -> AuthResult<String> {
        if let Some(ref url) = self.browser_url {
            if url.starts_with("ws://") || url.starts_with("wss://") {
                return Ok(url.clone());
            }
            return fetch_ws_endpoint_from_http(url).await;
        }

        if let Some(ref dir) = self.user_data_dir {
            return read_devtools_active_port(dir);
        }

        for candidate in discover_browser_user_data_dirs() {
            if let Ok(ws) = read_devtools_active_port(&candidate) {
                return Ok(ws);
            }
        }

        if let Ok(ws) = fetch_ws_endpoint_from_http("http://127.0.0.1:9222").await {
            return Ok(ws);
        }

        Err(AuthError::Browser {
            driver: "cdp".into(),
            message: "no active browser found (enable brave://inspect/#remote-debugging or chrome://inspect/#remote-debugging, or install the BlindAuth WebExtension)".into(),
        })
    }

    async fn ensure_client<'a>(
        &self,
        slot: &'a mut Option<CdpClient>,
    ) -> AuthResult<&'a mut CdpClient> {
        if let Some(ref mut existing) = slot {
            if existing.send("Browser.getVersion", json!({})).await.is_ok() {
                return Ok(slot.as_mut().unwrap());
            }
            *slot = None;
        }
        let ws_url = self.resolve_ws_endpoint().await?;
        let client = CdpClient::connect(&ws_url).await?;
        *slot = Some(client);
        Ok(slot.as_mut().unwrap())
    }
}

#[async_trait]
impl BrowserDriver for CdpDriver {
    fn name(&self) -> &'static str {
        "cdp"
    }

    async fn is_available(&self) -> bool {
        self.resolve_ws_endpoint().await.is_ok()
    }

    async fn get_target_tab(
        &self,
        page_hint: Option<&str>,
        expected_origin: Option<&str>,
    ) -> AuthResult<ActiveTabInfo> {
        let mut slot = self.conn.lock().await;
        let client = self.ensure_client(&mut slot).await?;
        let targets = client.list_page_targets().await?;
        let chosen = select_best_target(client, &targets, page_hint, expected_origin).await?;
        Ok(ActiveTabInfo {
            driver: "cdp".into(),
            target_id: chosen.target_id,
            url: chosen.url,
            title: chosen.title,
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
        let mut slot = self.conn.lock().await;
        let client = self.ensure_client(&mut slot).await?;
        let top_session_id = client.attach_target(target_id).await?;
        client.enable_session_domains(&top_session_id).await;

        let initial_url = client.get_top_frame_url(&top_session_id).await?;
        let verified = VerifiedOrigin::parse(&initial_url, allow_localhost_http)?;
        if verified.canonical != expected_origin.canonical {
            return Err(AuthError::OriginMismatch(format!(
                "tab origin changed before fill: {} != {}",
                verified.canonical, expected_origin.canonical
            )));
        }

        // Step 1: Probe visible form state in top frame OR a verified same-site login iframe/OOPIF
        // (e.g. `https://idmsa.apple.com` embedded inside `https://businessconnect.apple.com`).
        let (mut form_session_id, mut probe) = client
            .resolve_form_session(&top_session_id, expected_origin, allow_localhost_http)
            .await?;

        // Step 1a: If the site hides the email/password form behind a "Log in with email",
        // "Continue with Password", or account picker row, click it first and wait for the form.
        if !probe.has_password && !probe.has_username && !probe.has_otp && !probe.has_challenge {
            let clicked_chooser = client
                .try_click_account_or_email_toggle(&form_session_id, username)
                .await
                .unwrap_or(false)
                || (form_session_id != top_session_id
                    && client
                        .try_click_account_or_email_toggle(&top_session_id, username)
                        .await
                        .unwrap_or(false));
            if clicked_chooser {
                for _ in 0..15 {
                    sleep(Duration::from_millis(350)).await;
                    let cur_url = client.get_top_frame_url(&top_session_id).await?;
                    verify_same_or_related_origin(&cur_url, expected_origin, allow_localhost_http)?;
                    let (sid, p) = client
                        .resolve_form_session(&top_session_id, expected_origin, allow_localhost_http)
                        .await?;
                    form_session_id = sid;
                    probe = p;
                    if probe.has_password || probe.has_username || probe.has_otp || probe.has_challenge {
                        break;
                    }
                }
            }
        }

        if probe.has_challenge {
            let _ = client.cleanup_markers(&form_session_id).await;
            let landed = client
                .get_top_frame_url(&top_session_id)
                .await
                .unwrap_or(initial_url);
            return Ok(LoginOutcome {
                status: LoginStatus::NeedsHumanChallenge,
                landed_url: landed,
                detail: probe
                    .challenge_reason
                    .unwrap_or_else(|| "CAPTCHA, passkey, or human verification detected".into()),
            });
        }

        // Step 2: Handle multi-step flows (email -> Next -> password / magic link / email OTP)
        if probe.has_username && !probe.has_password {
            if !username.is_empty() && probe.username_needs_fill {
                client
                    .focus_and_insert_text(&form_session_id, r#"[data-ba-role="username"]"#, username)
                    .await?;
            }
            if trust_device {
                let _ = client.tick_trust_device_checkbox(&form_session_id).await;
            }
            client
                .submit_form(&form_session_id, form_session_id != top_session_id)
                .await?;

            let mut transitioned = false;
            let mut clicked_pw_toggle = false;
            for _ in 0..20 {
                sleep(Duration::from_millis(400)).await;
                let cur_url = client.get_top_frame_url(&top_session_id).await?;
                verify_same_or_related_origin(&cur_url, expected_origin, allow_localhost_http)?;
                let (sid, p) = match client.probe_form(&form_session_id).await {
                    Ok(p) => (form_session_id.clone(), p),
                    Err(_) => {
                        client
                            .resolve_form_session(
                                &top_session_id,
                                expected_origin,
                                allow_localhost_http,
                            )
                            .await?
                    }
                };
                form_session_id = sid;
                probe = p;

                // Sites like Apple ID (`idmsa.apple.com`) sometimes show a "Continue with Password"
                // button after the email step before revealing the password input.
                if !probe.has_password && !probe.has_error && !clicked_pw_toggle {
                    if client
                        .try_click_password_option(&form_session_id)
                        .await
                        .unwrap_or(false)
                    {
                        clicked_pw_toggle = true;
                        continue;
                    }
                }

                if probe.has_password
                    || probe.has_challenge
                    || probe.has_otp
                    || probe.has_email_otp_prompt
                    || probe.has_error
                {
                    transitioned = true;
                    break;
                }
            }

            let landed = client
                .get_top_frame_url(&top_session_id)
                .await
                .unwrap_or_else(|_| initial_url.clone());

            if probe.has_email_otp_prompt && !probe.has_password {
                let _ = client.cleanup_markers(&form_session_id).await;
                return Ok(LoginOutcome {
                    status: LoginStatus::NeedsEmailOtp,
                    landed_url: landed,
                    detail: "Site sent an email verification code or magic sign-in link".into(),
                });
            }
            if probe.has_challenge {
                let _ = client.cleanup_markers(&form_session_id).await;
                return Ok(LoginOutcome {
                    status: LoginStatus::NeedsHumanChallenge,
                    landed_url: landed,
                    detail: probe
                        .challenge_reason
                        .unwrap_or_else(|| "Human verification challenge appeared after email step".into()),
                });
            }
            if probe.has_error && !probe.has_password {
                let _ = client.cleanup_markers(&form_session_id).await;
                return Ok(LoginOutcome {
                    status: LoginStatus::InvalidCredentials,
                    landed_url: landed,
                    detail: probe
                        .error_text
                        .unwrap_or_else(|| "Login identifier rejected".into()),
                });
            }
            if !transitioned && !probe.has_password {
                let _ = client.cleanup_markers(&form_session_id).await;
                return Ok(LoginOutcome {
                    status: LoginStatus::NoLoginForm,
                    landed_url: landed,
                    detail: "Password input did not appear after email step".into(),
                });
            }
        }

        if !probe.has_password {
            let _ = client.cleanup_markers(&form_session_id).await;
            let cur_url = client
                .get_top_frame_url(&top_session_id)
                .await
                .unwrap_or(initial_url);
            if probe.has_email_otp_prompt {
                return Ok(LoginOutcome {
                    status: LoginStatus::NeedsEmailOtp,
                    landed_url: cur_url,
                    detail: "Page is requesting an email verification code or magic link".into(),
                });
            }
            if probe.has_otp {
                return Ok(LoginOutcome {
                    status: LoginStatus::NeedsOtp,
                    landed_url: cur_url,
                    detail: "Page is already requesting a TOTP / 2FA code".into(),
                });
            }
            return Ok(LoginOutcome {
                status: LoginStatus::NoLoginForm,
                landed_url: cur_url,
                detail: "No visible password field found in verified top frame or same-site login iframe".into(),
            });
        }

        if probe.password_is_visible_text {
            let _ = client.cleanup_markers(&form_session_id).await;
            return Err(AuthError::PolicyDenied(
                "refusing to fill password into a non-masked text field (Show password may be enabled)".into(),
            ));
        }

        // Re-verify real top-frame origin AND iframe origin (if inside OOPIF) right before touching password bytes!
        let pre_pw_url = client.get_top_frame_url(&top_session_id).await?;
        verify_same_or_related_origin(&pre_pw_url, expected_origin, allow_localhost_http)?;
        if form_session_id != top_session_id {
            let iframe_url = client.get_top_frame_url(&form_session_id).await?;
            expected_origin.verify_same_site_frame_origin(&iframe_url, allow_localhost_http)?;
        }

        if probe.has_username && !username.is_empty() && probe.username_needs_fill {
            client
                .focus_and_insert_text(&form_session_id, r#"[data-ba-role="username"]"#, username)
                .await?;
        }

        if trust_device {
            let _ = client.tick_trust_device_checkbox(&form_session_id).await;
        }

        // Native CDP `DOM.focus` + `Input.insertText` -> password never enters JS evaluation!
        client
            .focus_and_insert_text(
                &form_session_id,
                r#"[data-ba-role="password"]"#,
                password.expose_secret(),
            )
            .await?;

        client
            .submit_form(&form_session_id, form_session_id != top_session_id)
            .await?;

        let outcome = client
            .wait_for_post_submit(
                &top_session_id,
                &form_session_id,
                &pre_pw_url,
                true,
                expected_origin,
                allow_localhost_http,
            )
            .await?;
        let _ = client.cleanup_markers(&form_session_id).await;
        Ok(outcome)
    }

    async fn fill_otp(
        &self,
        target_id: &str,
        expected_origin: &VerifiedOrigin,
        allow_localhost_http: bool,
        otp_code: &SecretString,
        trust_device: bool,
    ) -> AuthResult<LoginOutcome> {
        let mut slot = self.conn.lock().await;
        let client = self.ensure_client(&mut slot).await?;
        let top_session_id = client.attach_target(target_id).await?;
        client.enable_session_domains(&top_session_id).await;

        let cur_url = client.get_top_frame_url(&top_session_id).await?;
        verify_same_or_related_origin(&cur_url, expected_origin, allow_localhost_http)?;

        let (form_session_id, probe) = client
            .resolve_form_session(&top_session_id, expected_origin, allow_localhost_http)
            .await?;
        if probe.has_captcha {
            let _ = client.cleanup_markers(&form_session_id).await;
            return Ok(LoginOutcome {
                status: LoginStatus::NeedsHumanChallenge,
                landed_url: cur_url,
                detail: probe
                    .challenge_reason
                    .unwrap_or_else(|| "CAPTCHA challenge detected on 2FA screen".into()),
            });
        }
        if !probe.has_otp {
            let _ = client.cleanup_markers(&form_session_id).await;
            return Ok(LoginOutcome {
                status: LoginStatus::NoLoginForm,
                landed_url: cur_url,
                detail: "No visible TOTP / 2FA input field found".into(),
            });
        }

        if form_session_id != top_session_id {
            let iframe_url = client.get_top_frame_url(&form_session_id).await?;
            expected_origin.verify_same_site_frame_origin(&iframe_url, allow_localhost_http)?;
        }

        if trust_device {
            let _ = client.tick_trust_device_checkbox(&form_session_id).await;
        }

        let digits = otp_code.expose_secret();
        if probe.otp_box_count >= 6 {
            client
                .focus_selector(&form_session_id, r#"[data-ba-role="otp-0"]"#)
                .await?;
            for (idx, ch) in digits.chars().enumerate() {
                if idx > 0 {
                    let sel = format!(r#"[data-ba-role="otp-{idx}"]"#);
                    let _ = client.focus_selector(&form_session_id, &sel).await;
                }
                client
                    .send_session(
                        &form_session_id,
                        "Input.insertText",
                        json!({ "text": ch.to_string() }),
                    )
                    .await?;
            }
        } else {
            client
                .focus_and_insert_text(&form_session_id, r#"[data-ba-role="otp"]"#, digits)
                .await?;
        }

        client
            .submit_form(&form_session_id, form_session_id != top_session_id)
            .await?;
        let outcome = client
            .wait_for_post_submit(
                &top_session_id,
                &form_session_id,
                &cur_url,
                false,
                expected_origin,
                allow_localhost_http,
            )
            .await?;
        let _ = client.cleanup_markers(&form_session_id).await;
        Ok(outcome)
    }

    async fn switch_2fa_method(
        &self,
        target_id: &str,
        expected_origin: &VerifiedOrigin,
        allow_localhost_http: bool,
        prefer_totp: bool,
        prefer_email: bool,
    ) -> AuthResult<Option<LoginOutcome>> {
        if !prefer_totp && !prefer_email {
            return Ok(None);
        }

        let mut slot = self.conn.lock().await;
        let client = self.ensure_client(&mut slot).await?;
        let top_session_id = client.attach_target(target_id).await?;
        client.enable_session_domains(&top_session_id).await;

        let cur_url = client.get_top_frame_url(&top_session_id).await?;
        verify_same_or_related_origin(&cur_url, expected_origin, allow_localhost_http)?;

        // Never attempt method switching if a CAPTCHA widget is gating the page
        let (mut form_session_id, probe) = client
            .resolve_form_session(&top_session_id, expected_origin, allow_localhost_http)
            .await?;
        if probe.has_captcha {
            return Ok(None);
        }

        // Up to 2 clicks: Step 1 may click "More options" / "Try another way", Step 2 picks "Authenticator app" or "Email code"
        let mut clicked_any = false;
        for _step in 0..2 {
            let clicked = client
                .try_click_2fa_fallback(&form_session_id, prefer_totp, prefer_email)
                .await
                .unwrap_or(false);
            if !clicked {
                break;
            }
            clicked_any = true;
            for _ in 0..12 {
                sleep(Duration::from_millis(350)).await;
                let now_url = client.get_top_frame_url(&top_session_id).await?;
                verify_same_or_related_origin(&now_url, expected_origin, allow_localhost_http)?;
                let (sid, p) = client
                    .resolve_form_session(&top_session_id, expected_origin, allow_localhost_http)
                    .await?;
                form_session_id = sid;
                if p.has_otp && !p.has_email_otp_prompt {
                    let _ = client.cleanup_markers(&form_session_id).await;
                    return Ok(Some(LoginOutcome {
                        status: LoginStatus::NeedsOtp,
                        landed_url: now_url,
                        detail: "Switched 2FA method to authenticator app (TOTP)".into(),
                    }));
                }
                if p.has_email_otp_prompt {
                    let _ = client.cleanup_markers(&form_session_id).await;
                    return Ok(Some(LoginOutcome {
                        status: LoginStatus::NeedsEmailOtp,
                        landed_url: now_url,
                        detail: "Switched 2FA method to email verification code".into(),
                    }));
                }
            }
        }

        let _ = client.cleanup_markers(&form_session_id).await;
        if clicked_any {
            let now_url = client
                .get_top_frame_url(&top_session_id)
                .await
                .unwrap_or(cur_url);
            let p = client.probe_form(&form_session_id).await.ok();
            if let Some(p) = p {
                if p.has_email_otp_prompt {
                    return Ok(Some(LoginOutcome {
                        status: LoginStatus::NeedsEmailOtp,
                        landed_url: now_url,
                        detail: "Email verification prompt ready".into(),
                    }));
                }
                if p.has_otp {
                    return Ok(Some(LoginOutcome {
                        status: LoginStatus::NeedsOtp,
                        landed_url: now_url,
                        detail: "TOTP prompt ready".into(),
                    }));
                }
            }
        }
        Ok(None)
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

        let mut slot = self.conn.lock().await;
        let client = self.ensure_client(&mut slot).await?;
        let session_id = client.attach_target(target_id).await?;
        client.enable_session_domains(&session_id).await;

        let start_url = client.get_top_frame_url(&session_id).await?;
        client
            .send_session(&session_id, "Page.navigate", json!({ "url": link }))
            .await?;

        let outcome = client
            .wait_for_post_submit(
                &session_id,
                &session_id,
                &start_url,
                false,
                expected_origin,
                allow_localhost_http,
            )
            .await?;
        let _ = client.cleanup_markers(&session_id).await;
        Ok(outcome)
    }
}

fn verify_same_or_related_origin(
    raw_url: &str,
    expected_origin: &VerifiedOrigin,
    allow_localhost_http: bool,
) -> AuthResult<()> {
    let cur = VerifiedOrigin::parse(raw_url, allow_localhost_http)?;
    if cur.canonical == expected_origin.canonical
        || cur.matches_vault_domain(&expected_origin.host)
    {
        Ok(())
    } else {
        Err(AuthError::OriginMismatch(format!(
            "unexpected cross-domain transition: {} (expected {})",
            cur.canonical, expected_origin.canonical
        )))
    }
}

fn url_looks_like_2fa_or_challenge(url: &str) -> Option<LoginStatus> {
    let lc = url.to_ascii_lowercase();
    if lc.contains("/two-factor/webauthn")
        || lc.contains("/two-factor/security-key")
        || lc.contains("/challenge/sk")
        || lc.contains("/challenge/dp")
        || lc.contains("/challenge/pwd")
        || lc.contains("/passkey")
        || lc.contains("/webauthn")
    {
        return Some(LoginStatus::NeedsHumanChallenge);
    }
    if lc.contains("/two-factor/app")
        || lc.contains("/two-factor/otp")
        || lc.contains("/challenge/totp")
        || lc.contains("/mfa")
        || lc.contains("/2fa")
        || lc.contains("/two-factor")
    {
        return Some(LoginStatus::NeedsOtp);
    }
    if lc.contains("/verify-email") || lc.contains("/email-otp") || lc.contains("/magic-link") {
        return Some(LoginStatus::NeedsEmailOtp);
    }
    None
}

// ---------------------------------------------------------------------------
// Discovery helpers
// ---------------------------------------------------------------------------

pub fn discover_browser_user_data_dirs() -> Vec<PathBuf> {
    let mut dirs_list = Vec::new();

    #[cfg(windows)]
    if let Some(local) = dirs::data_local_dir() {
        dirs_list.push(local.join("BraveSoftware").join("Brave-Browser").join("User Data"));
        dirs_list.push(local.join("BraveSoftware").join("Brave-Browser-Beta").join("User Data"));
        dirs_list.push(local.join("Google").join("Chrome").join("User Data"));
        dirs_list.push(local.join("Google").join("Chrome Beta").join("User Data"));
        dirs_list.push(local.join("Microsoft").join("Edge").join("User Data"));
        dirs_list.push(local.join("Vivaldi").join("User Data"));
        dirs_list.push(local.join("Chromium").join("User Data"));
    }

    #[cfg(target_os = "macos")]
    if let Some(app_sup) = dirs::data_local_dir() {
        dirs_list.push(app_sup.join("BraveSoftware").join("Brave-Browser"));
        dirs_list.push(app_sup.join("Google").join("Chrome"));
        dirs_list.push(app_sup.join("Microsoft Edge"));
        dirs_list.push(app_sup.join("Arc").join("User Data"));
        dirs_list.push(app_sup.join("Vivaldi"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    if let Some(cfg) = dirs::config_dir() {
        dirs_list.push(cfg.join("BraveSoftware").join("Brave-Browser"));
        dirs_list.push(cfg.join("google-chrome"));
        dirs_list.push(cfg.join("chromium"));
        dirs_list.push(cfg.join("microsoft-edge"));
        dirs_list.push(cfg.join("vivaldi"));
    }

    dirs_list
}

pub fn read_devtools_active_port(user_data_dir: &Path) -> AuthResult<String> {
    let port_file = user_data_dir.join("DevToolsActivePort");
    let content = std::fs::read_to_string(&port_file).map_err(|e| AuthError::Browser {
        driver: "cdp".into(),
        message: format!("cannot read {}: {e}", port_file.display()),
    })?;
    let mut lines = content.lines().map(str::trim).filter(|l| !l.is_empty());
    let port: u16 = lines
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| AuthError::Browser {
            driver: "cdp".into(),
            message: "invalid port in DevToolsActivePort".into(),
        })?;
    let ws_path = lines.next().ok_or_else(|| AuthError::Browser {
        driver: "cdp".into(),
        message: "missing ws path in DevToolsActivePort".into(),
    })?;
    Ok(format!("ws://127.0.0.1:{port}{ws_path}"))
}

async fn fetch_ws_endpoint_from_http(base_url: &str) -> AuthResult<String> {
    let parsed = url::Url::parse(base_url).map_err(|e| AuthError::Browser {
        driver: "cdp".into(),
        message: format!("invalid browser_url: {e}"),
    })?;
    let host = parsed.host_str().unwrap_or("127.0.0.1");
    let port = parsed.port_or_known_default().unwrap_or(9222);

    let mut stream = timeout(Duration::from_secs(3), TcpStream::connect((host, port)))
        .await
        .map_err(|_| AuthError::Browser {
            driver: "cdp".into(),
            message: format!("timeout connecting to {host}:{port}"),
        })?
        .map_err(|e| AuthError::Browser {
            driver: "cdp".into(),
            message: format!("cannot connect to {host}:{port}: {e}"),
        })?;

    let req = format!(
        "GET /json/version HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    timeout(Duration::from_secs(3), stream.read_to_end(&mut buf))
        .await
        .map_err(|_| AuthError::Browser {
            driver: "cdp".into(),
            message: "timeout reading /json/version".into(),
        })??;

    let raw = String::from_utf8_lossy(&buf);
    let body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or(&raw);
    let v: Value = serde_json::from_str(body.trim()).map_err(|e| AuthError::Browser {
        driver: "cdp".into(),
        message: format!("invalid JSON from /json/version: {e}"),
    })?;
    v.get("webSocketDebuggerUrl")
        .and_then(|s| s.as_str())
        .map(String::from)
        .ok_or_else(|| AuthError::Browser {
            driver: "cdp".into(),
            message: "missing webSocketDebuggerUrl in /json/version".into(),
        })
}

// ---------------------------------------------------------------------------
// Raw WebSocket CDP Client
// ---------------------------------------------------------------------------

struct CdpClient {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
}

#[derive(Debug, Clone)]
struct PageTarget {
    target_id: String,
    url: String,
    title: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FormProbe {
    has_username: bool,
    username_needs_fill: bool,
    has_password: bool,
    password_is_visible_text: bool,
    has_otp: bool,
    otp_box_count: usize,
    has_email_otp_prompt: bool,
    has_captcha: bool,
    has_challenge: bool,
    challenge_reason: Option<String>,
    has_error: bool,
    error_text: Option<String>,
}

impl CdpClient {
    async fn connect(ws_url: &str) -> AuthResult<Self> {
        let (ws, _) = timeout(Duration::from_secs(45), connect_async(ws_url))
            .await
            .map_err(|_| AuthError::Browser {
                driver: "cdp".into(),
                message: "timeout connecting to CDP WebSocket (check Brave/Chrome for an 'Allow remote debugging?' prompt)".into(),
            })?
            .map_err(|e| AuthError::Browser {
                driver: "cdp".into(),
                message: format!("CDP WebSocket error: {e}"),
            })?;
        Ok(Self { ws, next_id: 1 })
    }

    async fn enable_session_domains(&mut self, session_id: &str) {
        let _ = self.send_session(session_id, "DOM.enable", json!({})).await;
        let _ = self.send_session(session_id, "Page.enable", json!({})).await;
        let _ = self
            .send_session(session_id, "Runtime.enable", json!({}))
            .await;
    }

    async fn send(&mut self, method: &str, params: Value) -> AuthResult<Value> {
        self.send_raw(None, method, params).await
    }

    async fn send_session(
        &mut self,
        session_id: &str,
        method: &str,
        params: Value,
    ) -> AuthResult<Value> {
        self.send_raw(Some(session_id), method, params).await
    }

    async fn send_raw(
        &mut self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
    ) -> AuthResult<Value> {
        let id = self.next_id;
        self.next_id += 1;

        let mut payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id {
            payload["sessionId"] = json!(sid);
        }

        self.ws
            .send(Message::Text(payload.to_string().into()))
            .await
            .map_err(|e| AuthError::Browser {
                driver: "cdp".into(),
                message: format!("CDP send error ({method}): {e}"),
            })?;

        let fut = async {
            while let Some(msg) = self.ws.next().await {
                let msg = msg.map_err(|e| AuthError::Browser {
                    driver: "cdp".into(),
                    message: format!("CDP read error ({method}): {e}"),
                })?;
                let Message::Text(txt) = msg else { continue };
                let Ok(val) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                if val.get("id").and_then(|v| v.as_u64()) == Some(id) {
                    if let Some(err) = val.get("error") {
                        let emsg = err
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("unknown CDP error");
                        return Err(AuthError::Browser {
                            driver: "cdp".into(),
                            message: format!("{method} failed: {emsg}"),
                        });
                    }
                    return Ok(val.get("result").cloned().unwrap_or(Value::Null));
                }
            }
            Err(AuthError::Browser {
                driver: "cdp".into(),
                message: format!("CDP socket closed while awaiting {method}"),
            })
        };

        timeout(Duration::from_secs(12), fut)
            .await
            .map_err(|_| AuthError::Browser {
                driver: "cdp".into(),
                message: format!("CDP call timed out: {method}"),
            })?
    }

    async fn list_page_targets(&mut self) -> AuthResult<Vec<PageTarget>> {
        let res = self.send("Target.getTargets", json!({})).await?;
        let mut pages = Vec::new();
        if let Some(arr) = res.get("targetInfos").and_then(|v| v.as_array()) {
            for t in arr {
                if t.get("type").and_then(|v| v.as_str()) != Some("page") {
                    continue;
                }
                let url = t.get("url").and_then(|v| v.as_str()).unwrap_or("");
                if !url.starts_with("http://") && !url.starts_with("https://") {
                    continue;
                }
                let target_id = t
                    .get("targetId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let title = t
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if !target_id.is_empty() {
                    pages.push(PageTarget {
                        target_id,
                        url: url.to_string(),
                        title,
                    });
                }
            }
        }
        Ok(pages)
    }

    async fn attach_target(&mut self, target_id: &str) -> AuthResult<String> {
        let res = self
            .send(
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
            )
            .await?;
        res.get("sessionId")
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| AuthError::Browser {
                driver: "cdp".into(),
                message: "attachToTarget returned no sessionId".into(),
            })
    }

    async fn get_top_frame_url(&mut self, session_id: &str) -> AuthResult<String> {
        let res = self
            .send_session(session_id, "Page.getFrameTree", json!({}))
            .await?;
        res.pointer("/frameTree/frame/url")
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| AuthError::Browser {
                driver: "cdp".into(),
                message: "Page.getFrameTree missing top frame URL".into(),
            })
    }

    async fn list_child_frame_entries(&mut self, top_session_id: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Ok(res) = self
            .send_session(top_session_id, "Page.getFrameTree", json!({}))
            .await
        {
            if let Some(tree) = res.get("frameTree") {
                collect_child_frames(tree, true, &mut out);
            }
        }
        out
    }

    async fn list_iframe_targets(&mut self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Ok(res) = self.send("Target.getTargets", json!({})).await {
            if let Some(arr) = res.get("targetInfos").and_then(|v| v.as_array()) {
                for t in arr {
                    if t.get("type").and_then(|v| v.as_str()) != Some("iframe") {
                        continue;
                    }
                    let tid = t
                        .get("targetId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let url = t
                        .get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if !tid.is_empty() && !url.is_empty() {
                        out.push((tid, url));
                    }
                }
            }
        }
        out
    }

    /// Probes the top frame first; if no login/OTP/challenge form is visible there, safely inspects
    /// verified same-site child iframes / OOPIFs (e.g. `https://idmsa.apple.com` inside
    /// `https://businessconnect.apple.com`) while rejecting cross-site or opaque iframes.
    async fn resolve_form_session(
        &mut self,
        top_session_id: &str,
        expected_origin: &VerifiedOrigin,
        allow_localhost_http: bool,
    ) -> AuthResult<(String, FormProbe)> {
        let top_probe = self.probe_form(top_session_id).await?;
        if top_probe.has_password
            || top_probe.has_username
            || top_probe.has_otp
            || top_probe.has_email_otp_prompt
            || top_probe.has_challenge
        {
            return Ok((top_session_id.to_string(), top_probe));
        }

        // Gather verified same-site child iframe candidates:
        // 1. Direct child frames from this tab's Page.getFrameTree (their frameId == OOPIF targetId in Chromium)
        // 2. Any same-site `type == "iframe"` OOPIF target from Target.getTargets
        let mut candidates: Vec<(String, String)> = Vec::new();
        let child_frames = self.list_child_frame_entries(top_session_id).await;
        for (fid, url) in child_frames {
            if expected_origin
                .verify_same_site_frame_origin(&url, allow_localhost_http)
                .is_ok()
                && !candidates.iter().any(|(id, _)| id == &fid)
            {
                candidates.push((fid, url));
            }
        }
        let iframe_targets = self.list_iframe_targets().await;
        for (tid, url) in iframe_targets {
            if expected_origin
                .verify_same_site_frame_origin(&url, allow_localhost_http)
                .is_ok()
                && !candidates.iter().any(|(id, _)| id == &tid)
            {
                candidates.push((tid, url));
            }
        }

        for (iframe_tid, _url) in candidates {
            let Ok(iframe_sid) = self.attach_target(&iframe_tid).await else {
                continue;
            };
            self.enable_session_domains(&iframe_sid).await;
            // Re-verify live frame URL directly via CDP after attach
            let Ok(live_url) = self.get_top_frame_url(&iframe_sid).await else {
                continue;
            };
            if expected_origin
                .verify_same_site_frame_origin(&live_url, allow_localhost_http)
                .is_err()
            {
                continue;
            }
            if let Ok(p) = self.probe_form(&iframe_sid).await {
                if p.has_password
                    || p.has_username
                    || p.has_otp
                    || p.has_email_otp_prompt
                    || p.has_challenge
                {
                    return Ok((iframe_sid, p));
                }
            }
        }

        Ok((top_session_id.to_string(), top_probe))
    }

    async fn try_click_password_option(&mut self, session_id: &str) -> AuthResult<bool> {
        let expr = r#"(() => {
  const isVis = (el) => {
    if (!el || el.disabled) return false;
    const s = window.getComputedStyle(el);
    if (!s || s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 8 && r.height > 8;
  };
  const clickables = Array.from(document.querySelectorAll('button, a, [role="button"]')).filter(isVis);
  const btn = clickables.find(el => {
    const txt = (el.innerText || el.getAttribute('aria-label') || el.id || '').replace(/\s+/g, ' ').trim();
    return /^(continue with password|use password|sign in with password|enter password|continue-password)$/i.test(txt);
  });
  if (btn) { btn.click(); return true; }
  return false;
})()"#;
        let res = self
            .send_session(
                session_id,
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
            )
            .await?;
        Ok(res
            .pointer("/result/value")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    async fn probe_form(&mut self, session_id: &str) -> AuthResult<FormProbe> {
        let res = self
            .send_session(
                session_id,
                "Runtime.evaluate",
                json!({
                    "expression": FORM_PROBE_JS,
                    "returnByValue": true
                }),
            )
            .await?;
        let val = res
            .pointer("/result/value")
            .cloned()
            .ok_or_else(|| AuthError::Browser {
                driver: "cdp".into(),
                message: "form probe returned no value".into(),
            })?;
        serde_json::from_value(val).map_err(|e| AuthError::Browser {
            driver: "cdp".into(),
            message: format!("invalid form probe payload: {e}"),
        })
    }

    async fn cleanup_markers(&mut self, session_id: &str) -> AuthResult<()> {
        let _ = self
            .send_session(
                session_id,
                "Runtime.evaluate",
                json!({
                    "expression": "(() => { document.querySelectorAll('[data-ba-role]').forEach(el => el.removeAttribute('data-ba-role')); })()",
                    "returnByValue": true
                }),
            )
            .await;
        Ok(())
    }

    async fn tick_trust_device_checkbox(&mut self, session_id: &str) -> AuthResult<()> {
        let _ = self
            .send_session(
                session_id,
                "Runtime.evaluate",
                json!({
                    "expression": TRUST_DEVICE_JS,
                    "returnByValue": true
                }),
            )
            .await;
        Ok(())
    }

    async fn try_click_account_or_email_toggle(
        &mut self,
        session_id: &str,
        username: &str,
    ) -> AuthResult<bool> {
        let user_json = serde_json::to_string(username).unwrap_or_else(|_| "\"\"".into());
        let expr = format!(
            r#"((targetUser) => {{
  const isVis = (el) => {{
    if (!el || el.disabled) return false;
    const s = window.getComputedStyle(el);
    if (!s || s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 8 && r.height > 8;
  }};
  const clickables = Array.from(document.querySelectorAll('button, a, [role="button"], [role="link"], li[data-identifier], div[data-identifier]')).filter(isVis);
  // 1. Account chooser row matching the exact non-secret login email (e.g. Google Choose an account)
  if (targetUser) {{
    const uLc = targetUser.toLowerCase();
    const acctEl = clickables.find(el => {{
      const di = (el.getAttribute('data-identifier') || '').toLowerCase();
      const txt = (el.innerText || '').toLowerCase();
      return di === uLc || (txt.includes(uLc) && txt.length < 180);
    }});
    if (acctEl) {{ acctEl.click(); return true; }}
  }}
  // 2. Hidden email/password form toggle (e.g. Netlify "Log in with email", Apple "Continue with Password", Linear, Notion)
  const toggle = clickables.find(el => {{
    const txt = (el.innerText || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();
    return /^(log in with email|sign in with email|continue with email|use email|use password|continue with password|sign in with password|next)$/i.test(txt);
  }});
  if (toggle) {{ toggle.click(); return true; }}
  return false;
}})({user_json})"#
        );
        let res = self
            .send_session(
                session_id,
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
            )
            .await?;
        Ok(res
            .pointer("/result/value")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    async fn try_click_2fa_fallback(
        &mut self,
        session_id: &str,
        prefer_totp: bool,
        prefer_email: bool,
    ) -> AuthResult<bool> {
        let expr = format!(
            r#"((preferTotp, preferEmail) => {{
  const isVis = (el) => {{
    if (!el || el.disabled) return false;
    const s = window.getComputedStyle(el);
    if (!s || s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 8 && r.height > 8;
  }};
  const clickables = Array.from(document.querySelectorAll('a, button, [role="button"], [role="link"], [role="menuitem"], summary')).filter(isVis);
  const label = (el) => (el.innerText || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();

  if (preferTotp) {{
    const totpEl = clickables.find(el => /(authenticator app|totp|verification code from.*authenticator|use an authenticator|enter a code from your authenticator|authenticator code|one-time code)/i.test(label(el)));
    if (totpEl) {{ totpEl.click(); return true; }}
  }}
  if (preferEmail) {{
    const emailEl = clickables.find(el => /(email.*code|send.*email|verify.*email|get a verification code at.*@|email verification|sign in with email)/i.test(label(el)));
    if (emailEl) {{ emailEl.click(); return true; }}
  }}
  // Intermediate chooser menu ("More options", "Try another way", "Use a different verification method")
  const moreEl = clickables.find(el => /^(more options|try another way|use another method|other ways to verify|choose another way|verify another way|having trouble|different verification)/i.test(label(el)));
  if (moreEl) {{ moreEl.click(); return true; }}
  return false;
}})({prefer_totp}, {prefer_email})"#
        );
        let res = self
            .send_session(
                session_id,
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
            )
            .await?;
        Ok(res
            .pointer("/result/value")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    async fn focus_selector(&mut self, session_id: &str, selector: &str) -> AuthResult<i64> {
        let doc = self
            .send_session(session_id, "DOM.getDocument", json!({ "depth": 1 }))
            .await?;
        let root_id = doc
            .pointer("/root/nodeId")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| AuthError::Browser {
                driver: "cdp".into(),
                message: "DOM.getDocument returned no root nodeId".into(),
            })?;

        let q = self
            .send_session(
                session_id,
                "DOM.querySelector",
                json!({ "nodeId": root_id, "selector": selector }),
            )
            .await?;
        let node_id = q.get("nodeId").and_then(|v| v.as_i64()).unwrap_or(0);
        if node_id <= 0 {
            return Err(AuthError::Browser {
                driver: "cdp".into(),
                message: format!("target input not found for selector {selector}"),
            });
        }

        self.send_session(session_id, "DOM.focus", json!({ "nodeId": node_id }))
            .await?;
        Ok(node_id)
    }

    async fn focus_and_insert_text(
        &mut self,
        session_id: &str,
        selector: &str,
        text: &str,
    ) -> AuthResult<()> {
        self.focus_selector(session_id, selector).await?;

        let modifier = if cfg!(target_os = "macos") { 4 } else { 2 };
        let _ = self
            .send_session(
                session_id,
                "Input.dispatchKeyEvent",
                json!({
                    "type": "keyDown",
                    "key": "a",
                    "code": "KeyA",
                    "windowsVirtualKeyCode": 65,
                    "modifiers": modifier
                }),
            )
            .await;
        let _ = self
            .send_session(
                session_id,
                "Input.dispatchKeyEvent",
                json!({
                    "type": "keyUp",
                    "key": "a",
                    "code": "KeyA",
                    "windowsVirtualKeyCode": 65,
                    "modifiers": modifier
                }),
            )
            .await;
        let _ = self
            .send_session(
                session_id,
                "Input.dispatchKeyEvent",
                json!({
                    "type": "keyDown",
                    "key": "Backspace",
                    "code": "Backspace",
                    "windowsVirtualKeyCode": 8
                }),
            )
            .await;
        let _ = self
            .send_session(
                session_id,
                "Input.dispatchKeyEvent",
                json!({
                    "type": "keyUp",
                    "key": "Backspace",
                    "code": "Backspace",
                    "windowsVirtualKeyCode": 8
                }),
            )
            .await;

        self.send_session(session_id, "Input.insertText", json!({ "text": text }))
            .await?;
        Ok(())
    }

    async fn submit_form(&mut self, session_id: &str, is_iframe: bool) -> AuthResult<()> {
        // Inside an OOPIF iframe session, native DOM click avoids viewport-offset discrepancies
        // between OOPIF local rects and top-level Input.dispatchMouseEvent coordinates.
        if is_iframe {
            let clicked = self
                .send_session(
                    session_id,
                    "Runtime.evaluate",
                    json!({
                        "expression": r#"(() => {
                          const btn = document.querySelector('[data-ba-role="submit"]');
                          if (!btn || btn.disabled) return false;
                          btn.scrollIntoView({ block: 'center', inline: 'center' });
                          btn.click();
                          return true;
                        })()"#,
                        "returnByValue": true
                    }),
                )
                .await
                .ok()
                .and_then(|v| v.pointer("/result/value").and_then(|b| b.as_bool()))
                .unwrap_or(false);
            if clicked {
                return Ok(());
            }
        }

        let click_point = self
            .send_session(
                session_id,
                "Runtime.evaluate",
                json!({
                    "expression": r#"(() => {
                      const btn = document.querySelector('[data-ba-role="submit"]');
                      if (!btn) return null;
                      btn.scrollIntoView({ block: 'center', inline: 'center' });
                      const r = btn.getBoundingClientRect();
                      if (r.width <= 0 || r.height <= 0) return null;
                      return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
                    })()"#,
                    "returnByValue": true
                }),
            )
            .await
            .ok()
            .and_then(|v| v.pointer("/result/value").cloned())
            .filter(|v| !v.is_null());

        if let Some(pt) = click_point {
            if let (Some(x), Some(y)) = (
                pt.get("x").and_then(|v| v.as_f64()),
                pt.get("y").and_then(|v| v.as_f64()),
            ) {
                let _ = self
                    .send_session(
                        session_id,
                        "Input.dispatchMouseEvent",
                        json!({ "type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1 }),
                    )
                    .await;
                let _ = self
                    .send_session(
                        session_id,
                        "Input.dispatchMouseEvent",
                        json!({ "type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1 }),
                    )
                    .await;
                return Ok(());
            }
        }

        self.send_session(
            session_id,
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyDown",
                "key": "Enter",
                "code": "Enter",
                "windowsVirtualKeyCode": 13,
                "text": "\r"
            }),
        )
        .await?;
        let _ = self
            .send_session(
                session_id,
                "Input.dispatchKeyEvent",
                json!({
                    "type": "keyUp",
                    "key": "Enter",
                    "code": "Enter",
                    "windowsVirtualKeyCode": 13
                }),
            )
            .await;
        Ok(())
    }

    async fn wait_for_post_submit(
        &mut self,
        top_session_id: &str,
        form_session_id: &str,
        start_url: &str,
        was_password_step: bool,
        expected_origin: &VerifiedOrigin,
        allow_localhost_http: bool,
    ) -> AuthResult<LoginOutcome> {
        let mut last_url = start_url.to_string();
        let mut active_form_sid = form_session_id.to_string();
        let started_in_iframe = form_session_id != top_session_id;
        for _ in 0..16 {
            sleep(Duration::from_millis(450)).await;
            let cur_url = match self.get_top_frame_url(top_session_id).await {
                Ok(u) => u,
                Err(_) => continue,
            };
            last_url = cur_url.clone();

            let probe = match self.probe_form(&active_form_sid).await {
                Ok(p) => p,
                Err(_) => {
                    // Login iframe likely detached or navigated after successful auth; re-resolve!
                    match self
                        .resolve_form_session(top_session_id, expected_origin, allow_localhost_http)
                        .await
                    {
                        Ok((sid, p)) => {
                            active_form_sid = sid;
                            p
                        }
                        Err(_) => continue,
                    }
                }
            };

            // Explicit error banner check first
            if probe.has_error {
                return Ok(LoginOutcome {
                    status: LoginStatus::InvalidCredentials,
                    landed_url: cur_url,
                    detail: probe
                        .error_text
                        .unwrap_or_else(|| "Site reported invalid credentials".into()),
                });
            }

            // CAPTCHA always fails closed immediately
            if probe.has_captcha {
                return Ok(LoginOutcome {
                    status: LoginStatus::NeedsHumanChallenge,
                    landed_url: cur_url,
                    detail: probe
                        .challenge_reason
                        .unwrap_or_else(|| "CAPTCHA / anti-bot widget detected".into()),
                });
            }

            // Email OTP / Magic link prompt
            if probe.has_email_otp_prompt && !probe.has_password {
                return Ok(LoginOutcome {
                    status: LoginStatus::NeedsEmailOtp,
                    landed_url: cur_url,
                    detail: "Site requested an email verification code or magic link".into(),
                });
            }

            // Standard TOTP / 6-digit security code input
            if was_password_step && probe.has_otp && !probe.has_password {
                return Ok(LoginOutcome {
                    status: LoginStatus::NeedsOtp,
                    landed_url: cur_url,
                    detail: "2FA / TOTP verification requested".into(),
                });
            }

            // Passkey / WebAuthn / device push challenge (detected by DOM OR URL path!)
            if probe.has_challenge {
                return Ok(LoginOutcome {
                    status: LoginStatus::NeedsHumanChallenge,
                    landed_url: cur_url,
                    detail: probe
                        .challenge_reason
                        .unwrap_or_else(|| "Passkey or device push approval requested".into()),
                });
            }

            if let Some(url_status) = url_looks_like_2fa_or_challenge(&cur_url) {
                let detail = match url_status {
                    LoginStatus::NeedsHumanChallenge => "Landed on WebAuthn / passkey / device challenge page",
                    LoginStatus::NeedsOtp => "Landed on 2FA verification page",
                    LoginStatus::NeedsEmailOtp => "Landed on email verification page",
                    _ => "Additional verification required",
                };
                return Ok(LoginOutcome {
                    status: url_status,
                    landed_url: cur_url,
                    detail: detail.into(),
                });
            }

            let url_changed = strip_query_hash(&cur_url) != strip_query_hash(start_url);
            if url_changed && !probe.has_password && !probe.has_otp {
                return Ok(LoginOutcome {
                    status: LoginStatus::Authenticated,
                    landed_url: cur_url,
                    detail: "Navigated away from login form".into(),
                });
            }
            if started_in_iframe
                && active_form_sid == top_session_id
                && !probe.has_password
                && !probe.has_username
                && !probe.has_otp
                && !probe.has_email_otp_prompt
            {
                return Ok(LoginOutcome {
                    status: LoginStatus::Authenticated,
                    landed_url: cur_url,
                    detail: "Embedded login iframe closed after authentication".into(),
                });
            }
            if !was_password_step && !probe.has_otp && !probe.has_password && !probe.has_email_otp_prompt {
                return Ok(LoginOutcome {
                    status: LoginStatus::Authenticated,
                    landed_url: cur_url,
                    detail: "2FA form cleared".into(),
                });
            }
        }

        Ok(LoginOutcome {
            status: LoginStatus::Submitted,
            landed_url: last_url,
            detail: "Credentials submitted; inspect page state to confirm completion".into(),
        })
    }
}

async fn select_best_target(
    client: &mut CdpClient,
    targets: &[PageTarget],
    page_hint: Option<&str>,
    expected_origin: Option<&str>,
) -> AuthResult<PageTarget> {
    if targets.is_empty() {
        return Err(AuthError::Browser {
            driver: "cdp".into(),
            message: "no open HTTP/HTTPS browser tabs found".into(),
        });
    }

    if let Some(hint) = page_hint {
        if let Some(t) = targets
            .iter()
            .find(|t| t.target_id == hint || t.url.contains(hint))
        {
            return Ok(t.clone());
        }
    }

    if let Some(orig) = expected_origin {
        let orig_lc = orig.to_ascii_lowercase();
        // Prefer a tab matching `expected_origin` that is also on a login/2FA path if multiple exist
        let matching: Vec<&PageTarget> = targets
            .iter()
            .filter(|t| t.url.to_ascii_lowercase().contains(&orig_lc))
            .collect();
        if let Some(login_match) = matching.iter().find(|t| is_auth_url(&t.url)) {
            return Ok((*login_match).clone());
        }
        if let Some(first) = matching.first() {
            return Ok((*first).clone());
        }
    }

    for t in targets {
        if let Ok(sid) = client.attach_target(&t.target_id).await {
            if let Ok(res) = client
                .send_session(
                    &sid,
                    "Runtime.evaluate",
                    json!({ "expression": "document.hasFocus()", "returnByValue": true }),
                )
                .await
            {
                if res.pointer("/result/value").and_then(|v| v.as_bool()) == Some(true) {
                    return Ok(t.clone());
                }
            }
        }
    }

    if let Some(login_tab) = targets.iter().find(|t| is_auth_url(&t.url)) {
        return Ok(login_tab.clone());
    }

    Ok(targets[0].clone())
}

fn is_auth_url(url: &str) -> bool {
    let u = url.to_ascii_lowercase();
    u.contains("signin")
        || u.contains("sign-in")
        || u.contains("login")
        || u.contains("log-in")
        || u.contains("two-factor")
        || u.contains("challenge")
        || u.contains("mfa")
        || u.contains("auth")
        || u.contains("accounts.google.com")
}

fn collect_child_frames(node: &Value, is_root: bool, out: &mut Vec<(String, String)>) {
    if !is_root {
        if let Some(frame) = node.get("frame") {
            let id = frame
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let url = frame
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if !id.is_empty() && !url.is_empty() {
                out.push((id, url));
            }
        }
    }
    if let Some(children) = node.get("childFrames").and_then(|v| v.as_array()) {
        for ch in children {
            collect_child_frames(ch, false, out);
        }
    }
}

fn strip_query_hash(u: &str) -> &str {
    let no_hash = u.split('#').next().unwrap_or(u);
    no_hash.split('?').next().unwrap_or(no_hash)
}

const TRUST_DEVICE_JS: &str = r#"(() => {
  const boxes = Array.from(document.querySelectorAll('input[type="checkbox"]'));
  for (const cb of boxes) {
    if (cb.disabled || cb.checked) continue;
    const lbl = cb.closest('label')?.innerText || document.querySelector(`label[for="${cb.id}"]`)?.innerText || cb.getAttribute('aria-label') || cb.name || '';
    if (/(remember|trust this|keep me signed|stay signed|don.?t ask again|30 days)/i.test(lbl)) {
      cb.click();
    }
  }
})()"#;

/// Read-only DOM locator injected into the verified top frame.
/// Receives ZERO secrets and returns ONLY structural form state.
const FORM_PROBE_JS: &str = r#"(() => {
  document.querySelectorAll('[data-ba-role]').forEach(el => el.removeAttribute('data-ba-role'));

  const isVisible = (el) => {
    if (!el || el.disabled || el.getAttribute('aria-hidden') === 'true') return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity || '1') === 0) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 4 && rect.height > 4;
  };

  const inputs = Array.from(document.querySelectorAll('input')).filter(isVisible);

  // Detect password field
  const pwInput = inputs.find(i => (i.type || '').toLowerCase() === 'password');
  let passwordIsVisibleText = false;
  if (pwInput) {
    pwInput.setAttribute('data-ba-role', 'password');
  } else {
    const revealedPw = inputs.find(i => {
      const ac = (i.autocomplete || '').toLowerCase();
      const nm = ((i.name || '') + ' ' + (i.id || '') + ' ' + (i.getAttribute('aria-label') || '')).toLowerCase();
      return (i.type || 'text').toLowerCase() === 'text' && (ac.includes('password') || /\bpassword\b/.test(nm));
    });
    if (revealedPw) {
      passwordIsVisibleText = true;
    }
  }

  // Detect OTP / 2FA fields (either single box or split 6-digit inputs)
  const splitOtp = inputs.filter(i => {
    const t = (i.type || 'text').toLowerCase();
    return (t === 'text' || t === 'tel' || t === 'number') && i.maxLength === 1;
  });
  let hasOtp = false;
  let otpBoxCount = 0;
  if (splitOtp.length >= 6 && splitOtp.length <= 8) {
    hasOtp = true;
    otpBoxCount = splitOtp.length;
    splitOtp.forEach((el, idx) => el.setAttribute('data-ba-role', 'otp-' + idx));
  } else {
    const otpInput = inputs.find(i => {
      if (i === pwInput) return false;
      const ac = (i.autocomplete || '').toLowerCase();
      const meta = ((i.name || '') + ' ' + (i.id || '') + ' ' + (i.placeholder || '') + ' ' + (i.getAttribute('aria-label') || '')).toLowerCase();
      return ac === 'one-time-code' || /\b(otp|totp|2fa|mfa|verification.?code|authenticator|pin|passcode|security.?code|email.?code)\b/.test(meta);
    });
    if (otpInput) {
      hasOtp = true;
      otpBoxCount = 1;
      otpInput.setAttribute('data-ba-role', 'otp');
    }
  }

  // Detect username / email field (handles underscored IDs like Apple's `account_name_text_field`)
  const userInput = inputs.find(i => {
    if (i === pwInput || i.hasAttribute('data-ba-role')) return false;
    const t = (i.type || 'text').toLowerCase();
    if (!['email', 'text', 'tel'].includes(t)) return false;
    const ac = (i.autocomplete || '').toLowerCase();
    const meta = ((i.name || '') + ' ' + (i.id || '') + ' ' + (i.placeholder || '') + ' ' + (i.getAttribute('aria-label') || '')).toLowerCase();
    return t === 'email' || ac.includes('username') || ac.includes('email') || /(email|user|login|identifier|account|apple.?id)/i.test(meta);
  }) || (pwInput ? inputs.find(i => i !== pwInput && !i.hasAttribute('data-ba-role') && ['email', 'text'].includes((i.type || 'text').toLowerCase())) : null);

  let usernameNeedsFill = false;
  if (userInput) {
    userInput.setAttribute('data-ba-role', 'username');
    usernameNeedsFill = !userInput.value || userInput.value.trim().length === 0;
  }

  // Detect primary submit / Next button (includes Apple's `#sign-in` arrow button)
  const scopeForm = (pwInput && pwInput.form) || (userInput && userInput.form) || document;
  const buttons = Array.from(scopeForm.querySelectorAll('button, input[type="submit"], [role="button"]')).filter(isVisible);
  const btnLabel = (b) => (b.innerText || b.value || b.getAttribute('aria-label') || b.id || '').replace(/\s+/g, ' ').trim();
  const submitBtn =
    buttons.find(b => (b.type || '').toLowerCase() === 'submit') ||
    buttons.find(b => /^(next|sign in|sign-in|log in|login|continue|verify|submit|confirm)$/i.test(btnLabel(b))) ||
    buttons.find(b => /(sign.?in|log.?in|next|continue|verify)/i.test(btnLabel(b)));
  if (submitBtn) {
    submitBtn.setAttribute('data-ba-role', 'submit');
  }

  const bodyText = (document.body ? document.body.innerText : '').toLowerCase();

  // Detect email verification / magic-link prompt
  const hasEmailOtpPrompt = !pwInput && /(sent a (verification |security |login |sign-in )?(code|link) to|check your (email|inbox)|enter the code (we )?sent to|emailed (you )?a (code|link)|code has been sent to.*@)/i.test(bodyText);

  // Detect CAPTCHA separately (always fail-closed; never try 2FA switching on CAPTCHA)
  let hasCaptcha = false;
  let hasChallenge = false;
  let challengeReason = null;
  if (document.querySelector('iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="challenges.cloudflare.com"], .cf-turnstile, .g-recaptcha')) {
    hasCaptcha = true;
    hasChallenge = true;
    challengeReason = 'CAPTCHA / anti-bot widget detected';
  } else if (!hasOtp && /(tap yes on your phone|check your phone|use your passkey|touch your security key|verify it.?s you with your device|confirm with passkey|use a security key|two-factor authentication.*security key|waiting for passkey)/i.test(bodyText)) {
    hasChallenge = true;
    challengeReason = 'Passkey, security key, or device push approval requested by site';
  }

  // Detect explicit credential error banners
  let hasError = false;
  let errorText = null;
  const alertEls = Array.from(document.querySelectorAll('[role="alert"], .error, .alert-danger, .flash-error, [aria-live="assertive"]')).filter(isVisible);
  for (const el of alertEls) {
    const txt = (el.innerText || '').trim();
    if (/(wrong password|incorrect password|invalid password|incorrect username|invalid credentials|couldn.?t find your|authentication failed|incorrect code|invalid code|two-factor code.*invalid)/i.test(txt)) {
      hasError = true;
      errorText = txt.slice(0, 140);
      break;
    }
  }

  return {
    hasUsername: Boolean(userInput),
    usernameNeedsFill,
    hasPassword: Boolean(pwInput),
    passwordIsVisibleText,
    hasOtp,
    otpBoxCount,
    hasEmailOtpPrompt,
    hasCaptcha,
    hasChallenge,
    challengeReason,
    hasError,
    errorText
  };
})()"#;
