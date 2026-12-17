use async_trait::async_trait;
use blind_auth::audit::AuditLog;
use blind_auth::broker::BlindAuthBroker;
use blind_auth::driver::{ActiveTabInfo, BrowserDriver, DriverRouter, LoginOutcome, LoginStatus};
use blind_auth::email_otp::EmailOtpEngine;
use blind_auth::error::AuthResult;
use blind_auth::mcp::handle_rpc_message;
use blind_auth::policy::{EmailOtpConfig, PolicyGuard, SecurityConfig};
use blind_auth::security::VerifiedOrigin;
use blind_auth::vault::{VaultEntryMeta, VaultProvider, VaultRegistry};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;

struct MockVault {
    entries: Vec<VaultEntryMeta>,
    password: String,
    otp: Option<String>,
}

#[async_trait]
impl VaultProvider for MockVault {
    fn name(&self) -> &str {
        "mock_dashlane"
    }
    fn is_available(&self) -> bool {
        true
    }
    async fn sync(&self) -> AuthResult<()> {
        Ok(())
    }
    async fn list_metadata(&self) -> AuthResult<Vec<VaultEntryMeta>> {
        Ok(self.entries.clone())
    }
    async fn fetch_password(&self, _internal_id: &str) -> AuthResult<SecretString> {
        Ok(SecretString::from(self.password.clone()))
    }
    async fn fetch_totp(&self, _internal_id: &str) -> AuthResult<Option<SecretString>> {
        Ok(self.otp.clone().map(SecretString::from))
    }
}

struct MockDriver {
    active_url: Mutex<String>,
    login_outcome: Mutex<LoginOutcome>,
    switch_outcome: Mutex<Option<LoginOutcome>>,
    otp_outcome: Mutex<LoginOutcome>,
    magic_outcome: Mutex<LoginOutcome>,
    captured_password: Mutex<Option<String>>,
    captured_otp: Mutex<Option<String>>,
    captured_magic_link: Mutex<Option<String>>,
    switch_called: Mutex<bool>,
}

impl MockDriver {
    fn new(url: &str, login_status: LoginStatus) -> Self {
        Self {
            active_url: Mutex::new(url.to_string()),
            login_outcome: Mutex::new(LoginOutcome {
                status: login_status,
                landed_url: "https://search.google.com/search-console".into(),
                detail: "mock login result".into(),
            }),
            switch_outcome: Mutex::new(None),
            otp_outcome: Mutex::new(LoginOutcome {
                status: LoginStatus::Authenticated,
                landed_url: "https://search.google.com/search-console".into(),
                detail: "mock otp accepted".into(),
            }),
            magic_outcome: Mutex::new(LoginOutcome {
                status: LoginStatus::Authenticated,
                landed_url: "https://linear.app/workspace".into(),
                detail: "magic link accepted".into(),
            }),
            captured_password: Mutex::new(None),
            captured_otp: Mutex::new(None),
            captured_magic_link: Mutex::new(None),
            switch_called: Mutex::new(false),
        }
    }
}

#[async_trait]
impl BrowserDriver for MockDriver {
    fn name(&self) -> &'static str {
        "mock_cdp"
    }
    async fn is_available(&self) -> bool {
        true
    }
    async fn get_target_tab(
        &self,
        _page_hint: Option<&str>,
        _expected_origin: Option<&str>,
    ) -> AuthResult<ActiveTabInfo> {
        Ok(ActiveTabInfo {
            driver: "mock_cdp".into(),
            target_id: "tab-1".into(),
            url: self.active_url.lock().unwrap().clone(),
            title: "Sign in".into(),
        })
    }
    async fn fill_login(
        &self,
        _target_id: &str,
        _expected_origin: &VerifiedOrigin,
        _allow_localhost_http: bool,
        _username: &str,
        password: &SecretString,
        _trust_device: bool,
    ) -> AuthResult<LoginOutcome> {
        *self.captured_password.lock().unwrap() = Some(password.expose_secret().to_string());
        Ok(self.login_outcome.lock().unwrap().clone())
    }
    async fn fill_otp(
        &self,
        _target_id: &str,
        _expected_origin: &VerifiedOrigin,
        _allow_localhost_http: bool,
        otp_code: &SecretString,
        _trust_device: bool,
    ) -> AuthResult<LoginOutcome> {
        *self.captured_otp.lock().unwrap() = Some(otp_code.expose_secret().to_string());
        Ok(self.otp_outcome.lock().unwrap().clone())
    }
    async fn switch_2fa_method(
        &self,
        _target_id: &str,
        _expected_origin: &VerifiedOrigin,
        _allow_localhost_http: bool,
        _prefer_totp: bool,
        _prefer_email: bool,
    ) -> AuthResult<Option<LoginOutcome>> {
        *self.switch_called.lock().unwrap() = true;
        Ok(self.switch_outcome.lock().unwrap().clone())
    }
    async fn navigate_magic_link(
        &self,
        _target_id: &str,
        _expected_origin: &VerifiedOrigin,
        _allow_localhost_http: bool,
        magic_url: &SecretString,
    ) -> AuthResult<LoginOutcome> {
        *self.captured_magic_link.lock().unwrap() = Some(magic_url.expose_secret().to_string());
        Ok(self.magic_outcome.lock().unwrap().clone())
    }
}

fn make_broker(
    driver: Arc<MockDriver>,
    password: &str,
    otp: Option<&str>,
    sec: SecurityConfig,
    email_cfg: EmailOtpConfig,
) -> (BlindAuthBroker, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");

    let vault = Arc::new(MockVault {
        entries: vec![
            VaultEntryMeta {
                internal_id: "dl-google-1".into(),
                provider: "mock_dashlane".into(),
                title: "Workspace Google".into(),
                login: "ops@example.com".into(),
                urls: vec!["https://accounts.google.com".into()],
                has_otp: otp.is_some(),
            },
            VaultEntryMeta {
                internal_id: "dl-github-1".into(),
                provider: "mock_dashlane".into(),
                title: "GitHub".into(),
                login: "dev@example.com".into(),
                urls: vec!["https://github.com".into()],
                has_otp: otp.is_some(),
            },
        ],
        password: password.into(),
        otp: otp.map(String::from),
    });

    let registry = Arc::new(VaultRegistry::with_providers(vec![vault], 300));
    let router = Arc::new(DriverRouter::with_drivers(vec![driver]));
    let email_engine = Arc::new(EmailOtpEngine::new(email_cfg));
    let policy = PolicyGuard::new(sec, false);
    let broker = BlindAuthBroker::new(
        false,
        registry,
        router,
        email_engine,
        policy,
        AuditLog::new(audit_path),
    );
    (broker, dir)
}

#[tokio::test]
async fn mcp_end_to_end_login_and_auto_otp_never_leaks_secrets() {
    let secret_pw = "ULTRA_SECRET_PW_98765!";
    let secret_otp = "482910";
    let driver = Arc::new(MockDriver::new(
        "https://accounts.google.com/v3/signin",
        LoginStatus::NeedsOtp,
    ));
    let (broker, _tmp) = make_broker(
        driver.clone(),
        secret_pw,
        Some(secret_otp),
        SecurityConfig {
            totp_min_remaining_secs: 0,
            ..Default::default()
        },
        EmailOtpConfig::default(),
    );

    let init = handle_rpc_message(&broker, json!({"jsonrpc":"2.0","id":1,"method":"initialize"}))
        .await
        .unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "blind-auth");

    let list_resp = handle_rpc_message(
        &broker,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"auth_list_accounts","arguments":{}}}),
    )
    .await
    .unwrap();
    let list_text = list_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(list_text.contains("ops@example.com"));
    assert!(!list_text.contains("dev@example.com"));
    assert!(!list_text.contains(secret_pw));
    assert!(!list_text.contains(secret_otp));

    let list_val: serde_json::Value = serde_json::from_str(list_text).unwrap();
    let handle = list_val["accounts"][0]["handle"].as_str().unwrap().to_string();

    let sign_resp = handle_rpc_message(
        &broker,
        json!({
            "jsonrpc":"2.0",
            "id":3,
            "method":"tools/call",
            "params":{
                "name":"auth_sign_in",
                "arguments":{"handle": handle, "auto_otp": true}
            }
        }),
    )
    .await
    .unwrap();
    let sign_text = sign_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!sign_text.contains(secret_pw));
    assert!(!sign_text.contains(secret_otp));

    let sign_val: serde_json::Value = serde_json::from_str(sign_text).unwrap();
    assert_eq!(sign_val["status"], "authenticated");
    assert_eq!(sign_val["otp_submitted"], true);

    assert_eq!(
        driver.captured_password.lock().unwrap().as_deref(),
        Some(secret_pw)
    );
    assert_eq!(
        driver.captured_otp.lock().unwrap().as_deref(),
        Some(secret_otp)
    );

    let status = broker.status(10).await;
    assert_eq!(status.recent_audit.len(), 1);
    let audit_json = serde_json::to_string(&status).unwrap();
    assert!(!audit_json.contains(secret_pw));
    assert!(!audit_json.contains(secret_otp));
}

#[tokio::test]
async fn passkey_challenge_auto_switches_to_totp_and_authenticates() {
    let secret_pw = "GH_SECRET_PW_42";
    let secret_otp = "739104";
    let driver = Arc::new(MockDriver::new(
        "https://github.com/login",
        LoginStatus::NeedsHumanChallenge,
    ));
    *driver.switch_outcome.lock().unwrap() = Some(LoginOutcome {
        status: LoginStatus::NeedsOtp,
        landed_url: "https://github.com/sessions/two-factor/app".into(),
        detail: "Switched from WebAuthn passkey to TOTP authenticator".into(),
    });

    let (broker, _tmp) = make_broker(
        driver.clone(),
        secret_pw,
        Some(secret_otp),
        SecurityConfig {
            totp_min_remaining_secs: 0,
            ..Default::default()
        },
        EmailOtpConfig::default(),
    );

    let listed = broker.list_accounts(None, None).await.unwrap();
    let handle = listed.accounts[0].handle.clone();
    let res = broker.sign_in(&handle, None, None, true).await.unwrap();

    assert!(*driver.switch_called.lock().unwrap());
    assert_eq!(res.status, LoginStatus::Authenticated);
    assert!(res.otp_submitted);
    assert_eq!(
        driver.captured_otp.lock().unwrap().as_deref(),
        Some(secret_otp)
    );
}

#[tokio::test]
async fn blind_email_magic_link_auto_chains_without_leaking_token() {
    let secret_pw = "GH_SECRET_PW_99";
    let secret_magic = "https://github.com/sessions/verify-email?token=TOP_SECRET_MAGIC_TOKEN_XYZ";
    let driver = Arc::new(MockDriver::new(
        "https://github.com/login",
        LoginStatus::NeedsEmailOtp,
    ));

    // Tiny cross-platform exec plugin via `node -e` returning a fresh verified GitHub magic-link email
    let script = format!(
        r#"console.log(JSON.stringify([{{from:"GitHub <noreply@github.com>",subject:"Verify your login",received_at:new Date().toISOString(),body:"Click to verify: {secret_magic}"}}]))"#
    );
    let email_cfg = EmailOtpConfig {
        exec_cmd: Some(vec!["node".into(), "-e".into(), script]),
        poll_timeout_secs: 8,
        poll_interval_ms: 1000,
        ..Default::default()
    };

    let (broker, _tmp) = make_broker(
        driver.clone(),
        secret_pw,
        None,
        SecurityConfig::default(),
        email_cfg,
    );

    let listed = broker.list_accounts(None, None).await.unwrap();
    let handle = listed.accounts[0].handle.clone();
    let res = broker.sign_in(&handle, None, None, true).await.unwrap();

    assert_eq!(res.status, LoginStatus::Authenticated);
    assert!(res.email_otp_used);
    assert_eq!(
        driver.captured_magic_link.lock().unwrap().as_deref(),
        Some(secret_magic)
    );

    // Ensure neither the magic-link secret token nor password ever appears in response or audit log
    let resp_json = serde_json::to_string(&res).unwrap();
    assert!(!resp_json.contains("TOP_SECRET_MAGIC_TOKEN_XYZ"));
    assert!(!resp_json.contains(secret_pw));
    let audit_json = serde_json::to_string(&broker.status(10).await).unwrap();
    assert!(!audit_json.contains("TOP_SECRET_MAGIC_TOKEN_XYZ"));
    assert!(!audit_json.contains(secret_pw));
}

#[tokio::test]
async fn phishing_origin_swap_between_list_and_sign_in_is_hard_blocked() {
    let secret_pw = "MY_REAL_GOOGLE_PW";
    let driver = Arc::new(MockDriver::new(
        "https://accounts.google.com/v3/signin",
        LoginStatus::Authenticated,
    ));
    let (broker, _tmp) = make_broker(
        driver.clone(),
        secret_pw,
        None,
        SecurityConfig::default(),
        EmailOtpConfig::default(),
    );

    let listed = broker.list_accounts(None, None).await.unwrap();
    let handle = listed.accounts[0].handle.clone();

    *driver.active_url.lock().unwrap() = "https://accounts-google.evil.com/signin".into();

    let err = broker.sign_in(&handle, None, None, true).await.unwrap_err();
    assert!(err.to_string().contains("not valid for active origin"));
    assert!(driver.captured_password.lock().unwrap().is_none());
}

#[tokio::test]
async fn wrong_password_trips_circuit_breaker_on_second_attempt() {
    let driver = Arc::new(MockDriver::new(
        "https://accounts.google.com/v3/signin",
        LoginStatus::InvalidCredentials,
    ));
    let (broker, _tmp) = make_broker(
        driver.clone(),
        "WRONG_PW",
        None,
        SecurityConfig {
            min_seconds_between_same_origin: 0,
            circuit_breaker_cooldown_secs: 600,
            ..Default::default()
        },
        EmailOtpConfig::default(),
    );

    let listed = broker.list_accounts(None, None).await.unwrap();
    let handle = listed.accounts[0].handle.clone();

    let first = broker.sign_in(&handle, None, None, false).await.unwrap();
    assert_eq!(first.status, LoginStatus::InvalidCredentials);

    let second_err = broker.sign_in(&handle, None, None, false).await.unwrap_err();
    assert!(second_err.to_string().contains("circuit breaker open"));
}

#[tokio::test]
async fn daemon_ipc_hub_authenticates_and_forwards_extension_commands() {
    use blind_auth::daemon::run_daemon;
    use blind_auth::driver::extension_bridge::{
        BridgeRequest, BridgeResponse, DaemonLockInfo, ExtensionBridgeDriver,
    };
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    let dir = tempdir().unwrap();
    let lock_path = dir.path().join("daemon.lock");
    let lp = lock_path.clone();

    let daemon_task = tokio::spawn(async move {
        let _ = run_daemon(Some(lp)).await;
    });

    let lock = loop {
        if let Some(l) = DaemonLockInfo::load(lock_path.to_str()) {
            break l;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    };

    let stream = TcpStream::connect(&lock.addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let hello = BridgeRequest {
        token: lock.token.clone(),
        role: "extension".into(),
        request_id: "hello".into(),
        cmd: "register".into(),
        payload: json!({}),
    };
    write_half
        .write_all(format!("{}\n", serde_json::to_string(&hello).unwrap()).as_bytes())
        .await
        .unwrap();

    let ext_task = tokio::spawn(async move {
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
            let req: BridgeRequest = serde_json::from_str(line.trim()).unwrap();
            let resp = BridgeResponse {
                request_id: req.request_id,
                ok: true,
                payload: json!({
                    "tabId": "42",
                    "url": "https://portal.example.com/login",
                    "title": "Example Portal"
                }),
                error: None,
            };
            write_half
                .write_all(format!("{}\n", serde_json::to_string(&resp).unwrap()).as_bytes())
                .await
                .unwrap();
            line.clear();
        }
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let drv = ExtensionBridgeDriver::new(Some(lock_path.to_string_lossy().to_string()));
    assert!(drv.is_available().await);
    let tab = drv.get_target_tab(None, None).await.unwrap();
    assert_eq!(tab.target_id, "42");
    assert_eq!(tab.url, "https://portal.example.com/login");

    ext_task.abort();
    daemon_task.abort();
}

#[tokio::test]
async fn mcp_tools_list_annotations_and_remaining_tools_dispatch_cleanly() {
    let secret_pw = "OTP_TEST_PW_111!";
    let secret_otp = "654321";
    let driver = Arc::new(MockDriver::new(
        "https://accounts.google.com/v3/signin",
        LoginStatus::NeedsOtp,
    ));
    let (broker, _tmp) = make_broker(
        driver.clone(),
        secret_pw,
        Some(secret_otp),
        SecurityConfig {
            totp_min_remaining_secs: 0,
            ..Default::default()
        },
        EmailOtpConfig::default(),
    );

    let tools_resp = handle_rpc_message(&broker, json!({"jsonrpc":"2.0","id":10,"method":"tools/list"}))
        .await
        .unwrap();
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 5);

    let expected_annotations = [
        ("auth_list_accounts", true, false, true, false),
        ("auth_sign_in", false, false, false, true),
        ("auth_fill_otp", false, false, false, true),
        ("auth_fill_email_otp", false, false, false, true),
        ("auth_status", true, false, true, false),
    ];
    for (name, ro, destr, idemp, open_world) in expected_annotations {
        let tool = tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing tool {name}"));
        let ann = &tool["annotations"];
        assert_eq!(ann["readOnlyHint"], ro, "{name} readOnlyHint");
        assert_eq!(ann["destructiveHint"], destr, "{name} destructiveHint");
        assert_eq!(ann["idempotentHint"], idemp, "{name} idempotentHint");
        assert_eq!(ann["openWorldHint"], open_world, "{name} openWorldHint");
    }

    let list_resp = handle_rpc_message(
        &broker,
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"auth_list_accounts","arguments":{}}}),
    )
    .await
    .unwrap();
    let list_val: serde_json::Value =
        serde_json::from_str(list_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let handle = list_val["accounts"][0]["handle"].as_str().unwrap().to_string();

    let otp_resp = handle_rpc_message(
        &broker,
        json!({
            "jsonrpc":"2.0",
            "id":12,
            "method":"tools/call",
            "params":{"name":"auth_fill_otp","arguments":{"handle": handle}}
        }),
    )
    .await
    .unwrap();
    let otp_text = otp_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!otp_text.contains(secret_otp));
    assert!(!otp_text.contains(secret_pw));
    assert_eq!(
        driver.captured_otp.lock().unwrap().as_deref(),
        Some(secret_otp)
    );

    let email_resp = handle_rpc_message(
        &broker,
        json!({
            "jsonrpc":"2.0",
            "id":13,
            "method":"tools/call",
            "params":{"name":"auth_fill_email_otp","arguments":{"lookback_secs": 30}}
        }),
    )
    .await
    .unwrap();
    assert_eq!(email_resp["result"]["isError"], true);

    let status_resp = handle_rpc_message(
        &broker,
        json!({
            "jsonrpc":"2.0",
            "id":14,
            "method":"tools/call",
            "params":{"name":"auth_status","arguments":{"audit_limit": 5}}
        }),
    )
    .await
    .unwrap();
    let status_text = status_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!status_text.contains(secret_pw));
    assert!(!status_text.contains(secret_otp));
    let status_val: serde_json::Value = serde_json::from_str(status_text).unwrap();
    assert!(status_val["available_drivers"].is_array());
    assert!(status_val["available_vaults"].is_array());
}
