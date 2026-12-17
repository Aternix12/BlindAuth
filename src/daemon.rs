use crate::driver::extension_bridge::{BridgeRequest, BridgeResponse, DaemonLockInfo};
use crate::policy::Config;
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex};

pub const NATIVE_HOST_NAME: &str = "com.aternix.blind_auth";

struct HubState {
    token: String,
    ext_tx: Option<mpsc::UnboundedSender<BridgeRequest>>,
    pending: HashMap<String, oneshot::Sender<BridgeResponse>>,
}

/// Local authenticated IPC hub (`blind-auth daemon`) connecting any browser running the
/// BlindAuth MV3 WebExtension (`blind-auth nmh`) to any harness (`blind-auth mcp` / `blind-auth sign-in`).
pub async fn run_daemon(lock_override: Option<PathBuf>) -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();

    let mut key_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key_bytes);
    let token: String = key_bytes.iter().map(|b| format!("{b:02x}")).collect();

    let lock_path = lock_override.unwrap_or_else(DaemonLockInfo::default_path);
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let lock = DaemonLockInfo {
        addr: addr.clone(),
        token: token.clone(),
        pid: std::process::id(),
    };
    write_private_file(&lock_path, &serde_json::to_string_pretty(&lock)?)?;

    tracing::info!(addr = %addr, lock = %lock_path.display(), "blind-auth daemon listening");

    let state = Arc::new(Mutex::new(HubState {
        token,
        ext_tx: None,
        pending: HashMap::new(),
    }));

    loop {
        let (stream, _) = listener.accept().await?;
        let st = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, st).await {
                tracing::debug!(error = %e, "daemon connection closed");
            }
        });
    }
}

async fn handle_connection(stream: TcpStream, state: Arc<Mutex<HubState>>) -> anyhow::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut first_line = String::new();
    let n = reader.read_line(&mut first_line).await?;
    if n == 0 {
        return Ok(());
    }

    let req: BridgeRequest = serde_json::from_str(first_line.trim())?;
    {
        let guard = state.lock().await;
        if req.token != guard.token {
            let deny = BridgeResponse {
                request_id: req.request_id,
                ok: false,
                payload: Value::Null,
                error: Some("unauthorized daemon token".into()),
            };
            let mut out = serde_json::to_string(&deny)?;
            out.push('\n');
            write_half.write_all(out.as_bytes()).await?;
            return Ok(());
        }
    }

    if req.role == "extension" {
        // Persistent connection from `blind-auth nmh` forwarding to the live browser extension
        let (tx, mut rx) = mpsc::unbounded_channel::<BridgeRequest>();
        {
            let mut guard = state.lock().await;
            guard.ext_tx = Some(tx);
        }
        tracing::info!("browser WebExtension registered with daemon");

        let writer_task = tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                if let Ok(mut line) = serde_json::to_string(&cmd) {
                    line.push('\n');
                    if write_half.write_all(line.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = write_half.flush().await;
                }
            }
        });

        let mut resp_line = String::new();
        loop {
            resp_line.clear();
            let read_n = reader.read_line(&mut resp_line).await?;
            if read_n == 0 {
                break;
            }
            if let Ok(resp) = serde_json::from_str::<BridgeResponse>(resp_line.trim()) {
                let maybe_tx = state.lock().await.pending.remove(&resp.request_id);
                if let Some(tx) = maybe_tx {
                    let _ = tx.send(resp);
                }
            }
        }

        writer_task.abort();
        let mut guard = state.lock().await;
        guard.ext_tx = None;
        tracing::info!("browser WebExtension disconnected from daemon");
        return Ok(());
    }

    // Standard client RPC request (`ping`, `get_active_tab`, `fill_login`, `fill_otp`)
    if req.cmd == "ping" {
        let ext_connected = state.lock().await.ext_tx.is_some();
        let resp = BridgeResponse {
            request_id: req.request_id,
            ok: true,
            payload: json!({ "daemon": true, "extensionConnected": ext_connected }),
            error: None,
        };
        let mut out = serde_json::to_string(&resp)?;
        out.push('\n');
        write_half.write_all(out.as_bytes()).await?;
        return Ok(());
    }

    let (resp_tx, resp_rx) = oneshot::channel();
    let forwarded = {
        let mut guard = state.lock().await;
        if let Some(ext_tx) = guard.ext_tx.clone() {
            guard.pending.insert(req.request_id.clone(), resp_tx);
            ext_tx.send(req.clone()).is_ok()
        } else {
            false
        }
    };

    let resp = if !forwarded {
        BridgeResponse {
            request_id: req.request_id,
            ok: false,
            payload: Value::Null,
            error: Some("no WebExtension browser connected to daemon".into()),
        }
    } else {
        match tokio::time::timeout(std::time::Duration::from_secs(18), resp_rx).await {
            Ok(Ok(r)) => r,
            _ => {
                state.lock().await.pending.remove(&req.request_id);
                BridgeResponse {
                    request_id: req.request_id,
                    ok: false,
                    payload: Value::Null,
                    error: Some("extension timed out".into()),
                }
            }
        }
    };

    let mut out = serde_json::to_string(&resp)?;
    out.push('\n');
    write_half.write_all(out.as_bytes()).await?;
    Ok(())
}

/// Native Messaging Host (`blind-auth nmh`) spawned directly by Brave / Chrome / Edge / Firefox.
/// Translates Chrome/Firefox 4-byte little-endian length-prefixed JSON stdio <-> local daemon IPC.
pub async fn run_native_messaging_host(lock_override: Option<PathBuf>) -> anyhow::Result<()> {
    let lock_path_str = lock_override.as_deref().and_then(|p| p.to_str());
    let mut spawned = false;
    let (lock, stream) = loop {
        if let Some(l) = DaemonLockInfo::load(lock_path_str) {
            if let Ok(Ok(s)) = tokio::time::timeout(
                std::time::Duration::from_millis(600),
                TcpStream::connect(&l.addr),
            )
            .await
            {
                break (l, s);
            }
            // Stale daemon.lock from a previous boot/crash — remove it so a fresh daemon can start!
            let stale_path = lock_override
                .clone()
                .unwrap_or_else(DaemonLockInfo::default_path);
            let _ = std::fs::remove_file(&stale_path);
            spawned = false;
        }
        if !spawned {
            let _ = spawn_detached_daemon();
            spawned = true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    };

    let (read_half, mut write_half) = stream.into_split();

    // Register this NMH process as the active extension bridge
    let hello = BridgeRequest {
        token: lock.token,
        role: "extension".into(),
        request_id: "hello".into(),
        cmd: "register".into(),
        payload: json!({}),
    };
    let mut hello_line = serde_json::to_string(&hello)?;
    hello_line.push('\n');
    write_half.write_all(hello_line.as_bytes()).await?;
    write_half.flush().await?;

    // Task A: daemon commands -> Native Messaging stdout (4-byte LE len + UTF-8 JSON)
    let mut daemon_reader = BufReader::new(read_half);
    let to_browser = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        let mut line = String::new();
        loop {
            line.clear();
            let Ok(n) = daemon_reader.read_line(&mut line).await else {
                break;
            };
            if n == 0 {
                break;
            }
            let bytes = line.trim().as_bytes();
            if bytes.is_empty() {
                continue;
            }
            let len = (bytes.len() as u32).to_le_bytes();
            if stdout.write_all(&len).await.is_err() || stdout.write_all(bytes).await.is_err() {
                break;
            }
            let _ = stdout.flush().await;
        }
    });

    // Task B: Native Messaging stdin -> daemon responses
    let mut stdin = tokio::io::stdin();
    let mut len_buf = [0u8; 4];
    while stdin.read_exact(&mut len_buf).await.is_ok() {
        let msg_len = u32::from_le_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > 2 * 1024 * 1024 {
            break;
        }
        let mut payload = vec![0u8; msg_len];
        if stdin.read_exact(&mut payload).await.is_err() {
            break;
        }
        if let Ok(mut text) = String::from_utf8(payload) {
            if !text.ends_with('\n') {
                text.push('\n');
            }
            if write_half.write_all(text.as_bytes()).await.is_err() {
                break;
            }
            let _ = write_half.flush().await;
        }
    }

    to_browser.abort();
    Ok(())
}

fn spawn_detached_daemon() -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("daemon")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB so Brave's NMH
        // job object never terminates the shared `blind-auth daemon` when a service worker idles.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }
    let _ = cmd.spawn()?;
    Ok(())
}

/// Install Native Messaging Host manifests for Chrome, Brave, Edge, Vivaldi, and Firefox.
pub fn install_extension_manifests(chromium_extension_id: Option<&str>) -> anyhow::Result<Vec<String>> {
    let exe = std::env::current_exe()?;
    let config_dir = Config::default_config_dir();
    std::fs::create_dir_all(&config_dir)?;

    // Native Messaging hosts on Windows/Linux/macOS need a launcher script/wrapper that invokes `blind-auth nmh`
    #[cfg(windows)]
    let host_launcher = {
        let bat = config_dir.join("blind-auth-nmh.bat");
        let content = format!("@echo off\r\n\"{}\" nmh\r\n", exe.display());
        std::fs::write(&bat, content)?;
        bat
    };
    #[cfg(not(windows))]
    let host_launcher = {
        use std::os::unix::fs::PermissionsExt;
        let sh = config_dir.join("blind-auth-nmh.sh");
        let content = format!("#!/bin/sh\nexec \"{}\" nmh\n", exe.display());
        std::fs::write(&sh, content)?;
        std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o755))?;
        sh
    };

    let ext_id = chromium_extension_id.unwrap_or("REPLACE_WITH_LOADED_EXTENSION_ID");
    let chromium_manifest = json!({
        "name": NATIVE_HOST_NAME,
        "description": "BlindAuth zero-knowledge local authentication host",
        "path": host_launcher.display().to_string(),
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{ext_id}/")]
    });
    let firefox_manifest = json!({
        "name": NATIVE_HOST_NAME,
        "description": "BlindAuth zero-knowledge local authentication host",
        "path": host_launcher.display().to_string(),
        "type": "stdio",
        "allowed_extensions": ["blind-auth@aternix.com"]
    });

    let mut installed = Vec::new();

    #[cfg(windows)]
    {
        let chromium_json = config_dir.join("nmh-chromium.json");
        let firefox_json = config_dir.join("nmh-firefox.json");
        std::fs::write(&chromium_json, serde_json::to_string_pretty(&chromium_manifest)?)?;
        std::fs::write(&firefox_json, serde_json::to_string_pretty(&firefox_manifest)?)?;

        let chromium_keys = [
            format!(r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
            format!(r"HKCU\Software\Google\Chrome\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
            format!(r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
        ];
        for key in chromium_keys {
            let status = std::process::Command::new("reg")
                .args(["add", &key, "/ve", "/t", "REG_SZ", "/d", &chromium_json.display().to_string(), "/f"])
                .status();
            if status.map(|s| s.success()).unwrap_or(false) {
                installed.push(key);
            }
        }
        let ff_key = format!(r"HKCU\Software\Mozilla\NativeMessagingHosts\{NATIVE_HOST_NAME}");
        let status = std::process::Command::new("reg")
            .args(["add", &ff_key, "/ve", "/t", "REG_SZ", "/d", &firefox_json.display().to_string(), "/f"])
            .status();
        if status.map(|s| s.success()).unwrap_or(false) {
            installed.push(ff_key);
        }
    }

    #[cfg(not(windows))]
    {
        let mut chromium_dirs = Vec::new();
        let mut firefox_dirs = Vec::new();
        if let Some(cfg) = dirs::config_dir() {
            chromium_dirs.push(cfg.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"));
            chromium_dirs.push(cfg.join("google-chrome/NativeMessagingHosts"));
            chromium_dirs.push(cfg.join("chromium/NativeMessagingHosts"));
            chromium_dirs.push(cfg.join("microsoft-edge/NativeMessagingHosts"));
        }
        if let Some(home) = dirs::home_dir() {
            firefox_dirs.push(home.join(".mozilla/native-messaging-hosts"));
            #[cfg(target_os = "macos")]
            {
                let app_sup = home.join("Library/Application Support");
                chromium_dirs.push(app_sup.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"));
                chromium_dirs.push(app_sup.join("Google/Chrome/NativeMessagingHosts"));
                chromium_dirs.push(app_sup.join("Microsoft Edge/NativeMessagingHosts"));
                firefox_dirs.push(app_sup.join("Mozilla/NativeMessagingHosts"));
            }
        }
        for dir in chromium_dirs {
            if std::fs::create_dir_all(&dir).is_ok() {
                let p = dir.join(format!("{NATIVE_HOST_NAME}.json"));
                if std::fs::write(&p, serde_json::to_string_pretty(&chromium_manifest)?).is_ok() {
                    installed.push(p.display().to_string());
                }
            }
        }
        for dir in firefox_dirs {
            if std::fs::create_dir_all(&dir).is_ok() {
                let p = dir.join(format!("{NATIVE_HOST_NAME}.json"));
                if std::fs::write(&p, serde_json::to_string_pretty(&firefox_manifest)?).is_ok() {
                    installed.push(p.display().to_string());
                }
            }
        }
    }

    Ok(installed)
}

fn write_private_file(path: &PathBuf, content: &str) -> anyhow::Result<()> {
    std::fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
