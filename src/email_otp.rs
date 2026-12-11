use crate::error::{AuthError, AuthResult};
use crate::policy::EmailOtpConfig;
use crate::security::{extract_host, registrable_domain_for_host, VerifiedOrigin};
use base64::Engine;
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::{sleep, timeout};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

/// Extracted verification payload from a fresh, sender-domain-verified email.
/// Both variants wrap secret material in `SecretString` (zeroized on drop; never logged or sent to LLM).
pub enum EmailVerification {
    OtpCode(SecretString),
    MagicLink(SecretString),
}

#[derive(Debug, Clone)]
pub struct RawEmailSnippet {
    pub from_header: String,
    pub subject: String,
    pub received_at: Option<DateTime<Utc>>,
    pub body_text: String,
}

/// Zero-knowledge blind email-OTP and origin-pinned magic-link reader.
/// Supports:
///   1. Native IMAPS (TLS port 993): Gmail/Workspace App Passwords, Fastmail, Proton Bridge, Outlook, iCloud, self-hosted
///   2. Gmail REST API (OAuth2 `gmail.readonly` refresh token)
///   3. Custom `email_exec_cmd` plugin (e.g., `gws`, `himalaya`, custom local script)
pub struct EmailOtpEngine {
    cfg: EmailOtpConfig,
}

impl EmailOtpEngine {
    pub fn new(cfg: EmailOtpConfig) -> Self {
        Self { cfg }
    }

    pub fn is_configured(&self) -> bool {
        !self.cfg.imap_accounts.is_empty()
            || !self.cfg.gmail_accounts.is_empty()
            || self
                .cfg
                .exec_cmd
                .as_ref()
                .map(|c| !c.is_empty())
                .unwrap_or(false)
    }

    pub fn configured_sources(&self) -> Vec<String> {
        let mut out = Vec::new();
        for a in &self.cfg.imap_accounts {
            out.push(format!("imap:{}", a.username));
        }
        for g in &self.cfg.gmail_accounts {
            out.push(format!("gmail:{}", g.email));
        }
        if let Some(ref cmd) = self.cfg.exec_cmd {
            if let Some(bin) = cmd.first() {
                out.push(format!("exec:{bin}"));
            }
        }
        out
    }

    /// Poll all configured email sources for a fresh verification code or origin-pinned magic link
    /// sent after `since` from a sender matching `expected_origin`.
    pub async fn wait_for_verification(
        &self,
        expected_origin: &VerifiedOrigin,
        account_hint: Option<&str>,
        since: DateTime<Utc>,
        allow_localhost_http: bool,
    ) -> AuthResult<EmailVerification> {
        if !self.is_configured() {
            return Err(AuthError::Config(
                "no email_otp source configured in config.toml (add [[email_otp.imap_accounts]], [[email_otp.gmail_accounts]], or email_otp.exec_cmd)".into(),
            ));
        }

        let max_wait = Duration::from_secs(self.cfg.poll_timeout_secs.max(5));
        let interval = Duration::from_millis(self.cfg.poll_interval_ms.clamp(1000, 10000));
        let deadline = tokio::time::Instant::now() + max_wait;
        // Allow 15s clock skew between mail server and local clock
        let cutoff = since - chrono::Duration::seconds(15);

        loop {
            let snippets = self
                .fetch_recent_candidates(account_hint, expected_origin)
                .await;

            for msg in snippets {
                if let Some(ts) = msg.received_at {
                    if ts < cutoff {
                        continue;
                    }
                }
                if !sender_matches_origin(&msg.from_header, expected_origin, &self.cfg.sender_aliases)
                {
                    continue;
                }
                if let Some(found) = extract_verification_from_email(
                    &msg.subject,
                    &msg.body_text,
                    expected_origin,
                    allow_localhost_http,
                ) {
                    return Ok(found);
                }
            }

            if tokio::time::Instant::now() >= deadline {
                return Err(AuthError::Browser {
                    driver: "email_otp".into(),
                    message: format!(
                        "timed out after {}s waiting for a fresh verification email from {}",
                        self.cfg.poll_timeout_secs, expected_origin.host
                    ),
                });
            }
            sleep(interval).await;
        }
    }

    async fn fetch_recent_candidates(
        &self,
        account_hint: Option<&str>,
        expected_origin: &VerifiedOrigin,
    ) -> Vec<RawEmailSnippet> {
        let mut out = Vec::new();
        let hint_lc = account_hint.map(|s| s.to_ascii_lowercase());

        // Prioritize matching inbox if account_hint matches an email, otherwise check all configured inboxes
        for acc in &self.cfg.imap_accounts {
            if let Some(ref h) = hint_lc {
                if h.contains('@')
                    && self.cfg.imap_accounts.len() > 1
                    && acc.username.to_ascii_lowercase() != *h
                {
                    // Still allow fallback if no exact account matched below
                    continue;
                }
            }
            match fetch_imap_recent(acc).await {
                Ok(mut msgs) => out.append(&mut msgs),
                Err(e) => tracing::warn!(account = %acc.username, error = %e, "IMAP poll error"),
            }
        }
        if out.is_empty() && self.cfg.imap_accounts.len() > 1 {
            for acc in &self.cfg.imap_accounts {
                if let Ok(mut msgs) = fetch_imap_recent(acc).await {
                    out.append(&mut msgs);
                }
            }
        }

        for acc in &self.cfg.gmail_accounts {
            match fetch_gmail_recent(acc, expected_origin).await {
                Ok(mut msgs) => out.append(&mut msgs),
                Err(e) => tracing::warn!(account = %acc.email, error = %e, "Gmail API poll error"),
            }
        }

        if let Some(ref cmd) = self.cfg.exec_cmd {
            if !cmd.is_empty() {
                match fetch_exec_recent(cmd, &expected_origin.host, account_hint).await {
                    Ok(mut msgs) => out.append(&mut msgs),
                    Err(e) => tracing::warn!(error = %e, "email_exec_cmd poll error"),
                }
            }
        }

        out
    }
}

// ---------------------------------------------------------------------------
// Sender verification & safe OTP / Origin-Pinned Magic Link extraction
// ---------------------------------------------------------------------------

pub fn sender_matches_origin(
    from_header: &str,
    expected_origin: &VerifiedOrigin,
    aliases: &std::collections::HashMap<String, Vec<String>>,
) -> bool {
    let Some(sender_domain) = extract_email_domain(from_header) else {
        return false;
    };
    if expected_origin.matches_vault_domain(&sender_domain) {
        return true;
    }

    // Check explicit user aliases (e.g., `xero.com` -> `["sendgrid.net", "post.xero.com"]`)
    let target_reg = expected_origin
        .registrable_domain
        .as_deref()
        .unwrap_or(&expected_origin.host);
    if let Some(allowed) = aliases
        .get(target_reg)
        .or_else(|| aliases.get(&expected_origin.host))
    {
        let sender_reg = registrable_domain_for_host(&sender_domain);
        for a in allowed {
            let a_lc = a.to_ascii_lowercase();
            if sender_domain == a_lc
                || sender_domain.ends_with(&format!(".{a_lc}"))
                || sender_reg.as_deref() == Some(a_lc.as_str())
            {
                return true;
            }
        }
    }

    false
}

fn extract_email_domain(from_header: &str) -> Option<String> {
    // Parse `"GitHub <noreply@github.com>"` or `noreply@accounts.google.com`
    let candidate = if let (Some(lt), Some(gt)) = (from_header.find('<'), from_header.rfind('>')) {
        if gt > lt {
            &from_header[lt + 1..gt]
        } else {
            from_header
        }
    } else {
        from_header
    };
    let (_, domain) = candidate.trim().rsplit_once('@')?;
    let clean = domain
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
        .to_ascii_lowercase();
    if clean.contains('.') {
        Some(clean)
    } else {
        None
    }
}

/// Extract a 6–8 digit OTP code OR an origin-pinned magic sign-in URL from email subject + body.
pub fn extract_verification_from_email(
    subject: &str,
    body_raw: &str,
    expected_origin: &VerifiedOrigin,
    allow_localhost_http: bool,
) -> Option<EmailVerification> {
    let clean_body = strip_html_tags(body_raw);
    let combined = format!("{subject}\n{clean_body}");

    // Priority 1: Explicit OTP code on a line with verification keywords
    let kw_lines = combined.lines().filter(|line| {
        let lc = line.to_ascii_lowercase();
        lc.contains("code")
            || lc.contains("otp")
            || lc.contains("passcode")
            || lc.contains("verification")
            || lc.contains("verify")
            || lc.contains("pin")
            || lc.contains("security")
            || lc.contains("sign in")
            || lc.contains("log in")
            || lc.contains("authenticate")
    });
    for line in kw_lines {
        if let Some(code) = find_otp_token_in_line(line) {
            return Some(EmailVerification::OtpCode(SecretString::from(code)));
        }
    }

    // Priority 2: Standalone 6-to-8 digit code on its own line (very common in HTML emails)
    for line in clean_body.lines() {
        let trimmed = line.trim();
        let compact: String = trimmed
            .chars()
            .filter(|c| *c != ' ' && *c != '-')
            .collect();
        if (6..=8).contains(&compact.len()) && compact.chars().all(|c| c.is_ascii_digit()) {
            return Some(EmailVerification::OtpCode(SecretString::from(compact)));
        }
    }

    // Priority 3: Origin-pinned Magic Sign-In Link (strictly matching expected_origin's registrable domain!)
    if let Some(magic_url) = find_origin_pinned_magic_link(body_raw, expected_origin, allow_localhost_http) {
        return Some(EmailVerification::MagicLink(SecretString::from(magic_url)));
    }

    None
}

fn find_otp_token_in_line(line: &str) -> Option<String> {
    // Support formats like `123456`, `123-456`, `123 456`, `G-123456`, `12345678`
    let tokens: Vec<&str> = line
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .filter(|t| !t.is_empty())
        .collect();

    for (idx, tok) in tokens.iter().enumerate() {
        // Strip leading `G-` (Google SMS/email format) or hyphens inside `123-456`
        let stripped = tok.strip_prefix("G-").unwrap_or(tok);
        let digits: String = stripped.chars().filter(|c| c.is_ascii_digit()).collect();
        let only_digits_or_dash = stripped
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-');

        if only_digits_or_dash && (6..=8).contains(&digits.len()) && !looks_like_date_or_hex(tok, line) {
            return Some(digits);
        }

        // Handle split `123 456` across two adjacent 3-digit tokens
        if tok.len() == 3 && tok.chars().all(|c| c.is_ascii_digit()) {
            if let Some(next) = tokens.get(idx + 1) {
                if next.len() == 3 && next.chars().all(|c| c.is_ascii_digit()) {
                    return Some(format!("{tok}{next}"));
                }
            }
        }
    }
    None
}

fn looks_like_date_or_hex(tok: &str, line: &str) -> bool {
    // Avoid matching CSS hex colors like `#123456`
    if line.contains(&format!("#{tok}")) {
        return true;
    }
    // Avoid matching YYYYMMDD like 20261212
    if tok.len() == 8 && (tok.starts_with("202") || tok.starts_with("203")) {
        return true;
    }
    false
}

fn find_origin_pinned_magic_link(
    raw: &str,
    expected_origin: &VerifiedOrigin,
    allow_localhost_http: bool,
) -> Option<String> {
    let mut best: Option<String> = None;
    let mut cursor = raw;
    while let Some(pos) = cursor.find("https://") {
        let slice = &cursor[pos..];
        let end = slice
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
            .unwrap_or(slice.len());
        let candidate = slice[..end]
            .replace("&amp;", "&")
            .trim_end_matches(&['.', ',', ';'][..])
            .to_string();
        cursor = &slice[end..];

        let Ok(parsed) = VerifiedOrigin::parse(&candidate, allow_localhost_http) else {
            continue;
        };
        let Some(host) = extract_host(&candidate) else {
            continue;
        };
        // Strict origin pin: Magic link MUST belong to the exact same registrable domain as the active login tab!
        if !expected_origin.matches_vault_domain(&host) && parsed.canonical != expected_origin.canonical {
            continue;
        }
        let lc = candidate.to_ascii_lowercase();
        if lc.contains("unsubscribe") || lc.contains("privacy") || lc.contains("terms") {
            continue;
        }
        if lc.contains("verify")
            || lc.contains("magic")
            || lc.contains("signin")
            || lc.contains("sign-in")
            || lc.contains("login")
            || lc.contains("auth")
            || lc.contains("confirm")
            || lc.contains("token=")
            || lc.contains("code=")
        {
            best = Some(candidate);
            break;
        }
    }
    best
}

fn strip_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    let mut in_style_or_script = false;
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let rest = &input[i..].to_ascii_lowercase();
            if rest.starts_with("<style") || rest.starts_with("<script") {
                in_style_or_script = true;
            } else if rest.starts_with("</style") || rest.starts_with("</script") {
                in_style_or_script = false;
            } else if rest.starts_with("<br") || rest.starts_with("</p") || rest.starts_with("</div") || rest.starts_with("</tr") {
                out.push('\n');
            }
            in_tag = true;
        } else if bytes[i] == b'>' {
            in_tag = false;
        } else if !in_tag && !in_style_or_script {
            out.push(bytes[i] as char);
        }
        i += 1;
    }
    out.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&#x20;", " ")
}

// ---------------------------------------------------------------------------
// Backend 1: Pure-Rust IMAPS (TLS port 993) client (zero OpenSSL C deps!)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ImapAccountConfig {
    pub host: String,
    #[serde(default = "default_imap_port")]
    pub port: u16,
    pub username: String,
    /// Name of env var containing the IMAP / App Password (never hardcode plaintext in config).
    pub password_env: Option<String>,
    /// Optional Dashlane / Vault ID or `dcli` lookup hint (`dl://<uuid>/password`) to keep password out of env too.
    pub dashlane_secret_id: Option<String>,
    #[serde(default = "default_imap_mailbox")]
    pub mailbox: String,
}

fn default_imap_port() -> u16 {
    993
}
fn default_imap_mailbox() -> String {
    "INBOX".into()
}

async fn resolve_imap_password(acc: &ImapAccountConfig) -> AuthResult<SecretString> {
    if let Some(ref env_key) = acc.password_env {
        if let Ok(val) = std::env::var(env_key) {
            if !val.trim().is_empty() {
                return Ok(SecretString::from(val.trim().to_string()));
            }
        }
    }
    if let Some(ref dl_id) = acc.dashlane_secret_id {
        let clean = dl_id.trim_matches(|c| c == '{' || c == '}');
        let uri = format!("dl://{clean}/password");
        if let Some(bin) = crate::vault::find_binary("dcli", &[]) {
            if let Ok(out) = Command::new(bin)
                .args(["read", &uri])
                .stdin(std::process::Stdio::null())
                .output()
                .await
            {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout)
                        .trim_end_matches(&['\r', '\n'][..])
                        .to_string();
                    if !s.is_empty() {
                        return Ok(SecretString::from(s));
                    }
                }
            }
        }
    }
    Err(AuthError::Config(format!(
        "no IMAP password available for {} (set password_env or dashlane_secret_id)",
        acc.username
    )))
}

async fn fetch_imap_recent(acc: &ImapAccountConfig) -> AuthResult<Vec<RawEmailSnippet>> {
    let password = resolve_imap_password(acc).await?;

    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let tcp = timeout(
        Duration::from_secs(8),
        TcpStream::connect((acc.host.as_str(), acc.port)),
    )
    .await
    .map_err(|_| AuthError::Browser {
        driver: "email_otp".into(),
        message: format!("IMAP connect timeout to {}:{}", acc.host, acc.port),
    })??;

    let server_name = rustls_pki_types::ServerName::try_from(acc.host.clone()).map_err(|_| {
        AuthError::Config(format!("invalid IMAP hostname: {}", acc.host))
    })?;
    let tls_stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| AuthError::Browser {
            driver: "email_otp".into(),
            message: format!("IMAP TLS handshake failed: {e}"),
        })?;

    let (read_half, mut writer) = tokio::io::split(tls_stream);
    let mut reader = BufReader::new(read_half);

    // Read greeting
    let mut greeting = String::new();
    timeout(Duration::from_secs(6), reader.read_line(&mut greeting))
        .await
        .map_err(|_| AuthError::Browser {
            driver: "email_otp".into(),
            message: "IMAP greeting timeout".into(),
        })??;

    // LOGIN (quoted-string escaped)
    let u_esc = imap_quote(&acc.username);
    let p_esc = imap_quote(password.expose_secret());
    imap_cmd(&mut reader, &mut writer, "A1", &format!("LOGIN {u_esc} {p_esc}")).await?;
    drop(password);

    // EXAMINE mailbox (read-only so we NEVER alter \Seen / unread flags on user emails!)
    let mbox_resp = imap_cmd(
        &mut reader,
        &mut writer,
        "A2",
        &format!("EXAMINE {}", imap_quote(&acc.mailbox)),
    )
    .await?;

    let exists = parse_imap_exists(&mbox_resp).unwrap_or(0);
    if exists == 0 {
        let _ = imap_cmd(&mut reader, &mut writer, "A9", "LOGOUT").await;
        return Ok(Vec::new());
    }

    // Fetch only the 5 newest messages (read-only BODY.PEEK)
    let start = exists.saturating_sub(4).max(1);
    let fetch_resp = imap_cmd(
        &mut reader,
        &mut writer,
        "A3",
        &format!(
            "FETCH {start}:{exists} (BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)] BODY.PEEK[TEXT]<0.16384>)"
        ),
    )
    .await?;
    let _ = imap_cmd(&mut reader, &mut writer, "A9", "LOGOUT").await;

    Ok(parse_imap_fetch_snippets(&fetch_resp))
}

fn imap_quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

async fn imap_cmd<R, W>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    tag: &str,
    cmd: &str,
) -> AuthResult<String>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let wire = format!("{tag} {cmd}\r\n");
    writer.write_all(wire.as_bytes()).await?;
    writer.flush().await?;

    let mut acc = String::new();
    let ok_prefix = format!("{tag} OK");
    let no_prefix = format!("{tag} NO");
    let bad_prefix = format!("{tag} BAD");

    loop {
        let mut line = String::new();
        let n = timeout(Duration::from_secs(10), reader.read_line(&mut line))
            .await
            .map_err(|_| AuthError::Browser {
                driver: "email_otp".into(),
                message: format!("IMAP timeout on tag {tag}"),
            })??;
        if n == 0 {
            break;
        }
        acc.push_str(&line);
        if line.starts_with(&ok_prefix) {
            return Ok(acc);
        }
        if line.starts_with(&no_prefix) || line.starts_with(&bad_prefix) {
            return Err(AuthError::Browser {
                driver: "email_otp".into(),
                message: format!("IMAP command rejected ({tag})"),
            });
        }
    }
    Ok(acc)
}

fn parse_imap_exists(resp: &str) -> Option<u32> {
    for line in resp.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[0] == "*" && parts[2].eq_ignore_ascii_case("EXISTS") {
            if let Ok(n) = parts[1].parse::<u32>() {
                return Some(n);
            }
        }
    }
    None
}

fn parse_imap_fetch_snippets(resp: &str) -> Vec<RawEmailSnippet> {
    let mut out = Vec::new();
    // Split per `* <seq> FETCH (` block; newest first
    let chunks: Vec<&str> = resp.split("\r\n* ").collect();
    for chunk in chunks.into_iter().rev() {
        if !chunk.contains("FETCH") {
            continue;
        }
        let mut from = String::new();
        let mut subject = String::new();
        let mut date_str = String::new();
        for line in chunk.lines() {
            let trimmed = line.trim();
            if let Some(v) = strip_header_prefix(trimmed, "from:") {
                from = v;
            } else if let Some(v) = strip_header_prefix(trimmed, "subject:") {
                subject = v;
            } else if let Some(v) = strip_header_prefix(trimmed, "date:") {
                date_str = v;
            }
        }
        let received_at = DateTime::parse_from_rfc2822(date_str.trim())
            .ok()
            .map(|dt| dt.with_timezone(&Utc));
        let body_text = decode_quoted_printable_basic(chunk);
        if !from.is_empty() {
            out.push(RawEmailSnippet {
                from_header: from,
                subject,
                received_at,
                body_text,
            });
        }
    }
    out
}

fn strip_header_prefix(line: &str, prefix_lc: &str) -> Option<String> {
    if line.len() >= prefix_lc.len()
        && line[..prefix_lc.len()].eq_ignore_ascii_case(prefix_lc)
    {
        Some(line[prefix_lc.len()..].trim().to_string())
    } else {
        None
    }
}

fn decode_quoted_printable_basic(input: &str) -> String {
    input
        .replace("=\r\n", "")
        .replace("=\n", "")
        .replace("=3D", "=")
        .replace("=20", " ")
}

// ---------------------------------------------------------------------------
// Backend 2: Gmail REST API (`gmail.readonly` OAuth2 refresh token)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GmailOAuthConfig {
    pub email: String,
    pub client_id_env: String,
    pub client_secret_env: String,
    pub refresh_token_env: String,
}

async fn fetch_gmail_recent(
    acc: &GmailOAuthConfig,
    expected_origin: &VerifiedOrigin,
) -> AuthResult<Vec<RawEmailSnippet>> {
    let client_id = std::env::var(&acc.client_id_env).map_err(|_| {
        AuthError::Config(format!("missing env var {}", acc.client_id_env))
    })?;
    let client_secret = std::env::var(&acc.client_secret_env).map_err(|_| {
        AuthError::Config(format!("missing env var {}", acc.client_secret_env))
    })?;
    let refresh_token = std::env::var(&acc.refresh_token_env).map_err(|_| {
        AuthError::Config(format!("missing env var {}", acc.refresh_token_env))
    })?;

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| AuthError::Browser {
            driver: "email_otp".into(),
            message: format!("http client build failed: {e}"),
        })?;

    #[derive(Deserialize)]
    struct TokenResp {
        access_token: String,
    }

    let tok: TokenResp = http
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("refresh_token", refresh_token.as_str()),
            ("grant_type", "refresh_token"),
        ])
        .send()
        .await
        .map_err(|e| AuthError::Browser {
            driver: "email_otp".into(),
            message: format!("Gmail OAuth refresh failed: {e}"),
        })?
        .json()
        .await
        .map_err(|e| AuthError::Browser {
            driver: "email_otp".into(),
            message: format!("Gmail OAuth token parse failed: {e}"),
        })?;

    let query = format!(
        "newer_than:1h {}",
        expected_origin
            .registrable_domain
            .as_deref()
            .unwrap_or(&expected_origin.host)
    );
    let list_val: serde_json::Value = http
        .get("https://gmail.googleapis.com/gmail/v1/users/me/messages")
        .bearer_auth(&tok.access_token)
        .query(&[("q", query.as_str()), ("maxResults", "5")])
        .send()
        .await
        .map_err(|e| AuthError::Browser {
            driver: "email_otp".into(),
            message: format!("Gmail list failed: {e}"),
        })?
        .json()
        .await
        .map_err(|e| AuthError::Browser {
            driver: "email_otp".into(),
            message: format!("Gmail list parse failed: {e}"),
        })?;

    let Some(msgs) = list_val.get("messages").and_then(|v| v.as_array()) else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for m in msgs.iter().take(5) {
        let Some(id) = m.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let detail: serde_json::Value = match http
            .get(format!(
                "https://gmail.googleapis.com/gmail/v1/users/me/messages/{id}"
            ))
            .bearer_auth(&tok.access_token)
            .query(&[("format", "full")])
            .send()
            .await
        {
            Ok(r) => match r.json().await {
                Ok(v) => v,
                Err(_) => continue,
            },
            Err(_) => continue,
        };

        let mut from = String::new();
        let mut subject = String::new();
        if let Some(headers) = detail.pointer("/payload/headers").and_then(|v| v.as_array()) {
            for h in headers {
                let name = h.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let val = h.get("value").and_then(|v| v.as_str()).unwrap_or("");
                if name.eq_ignore_ascii_case("From") {
                    from = val.to_string();
                } else if name.eq_ignore_ascii_case("Subject") {
                    subject = val.to_string();
                }
            }
        }
        let received_at = detail
            .get("internalDate")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<i64>().ok())
            .and_then(DateTime::from_timestamp_millis);

        let mut body_text = detail
            .get("snippet")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(decoded) = extract_gmail_body_text(detail.get("payload")) {
            body_text.push('\n');
            body_text.push_str(&decoded);
        }

        out.push(RawEmailSnippet {
            from_header: from,
            subject,
            received_at,
            body_text,
        });
    }

    Ok(out)
}

fn extract_gmail_body_text(payload: Option<&serde_json::Value>) -> Option<String> {
    let p = payload?;
    let mut collected = String::new();
    if let Some(data) = p.pointer("/body/data").and_then(|v| v.as_str()) {
        if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(data) {
            if let Ok(s) = String::from_utf8(bytes) {
                collected.push_str(&s);
            }
        }
    }
    if let Some(parts) = p.get("parts").and_then(|v| v.as_array()) {
        for part in parts {
            if let Some(sub) = extract_gmail_body_text(Some(part)) {
                collected.push('\n');
                collected.push_str(&sub);
            }
        }
    }
    if collected.is_empty() {
        None
    } else {
        Some(collected)
    }
}

// ---------------------------------------------------------------------------
// Backend 3: Generic external exec plugin (`<cmd> recent <domain> [account]`)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ExecEmailRow {
    from: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    received_at: Option<DateTime<Utc>>,
    body: String,
}

async fn fetch_exec_recent(
    cmd: &[String],
    domain: &str,
    account_hint: Option<&str>,
) -> AuthResult<Vec<RawEmailSnippet>> {
    let Some((prog, base)) = cmd.split_first() else {
        return Ok(Vec::new());
    };
    let mut c = Command::new(prog);
    c.args(base).arg("recent").arg(domain);
    if let Some(acct) = account_hint {
        c.arg(acct);
    }
    let out = c
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| AuthError::Browser {
            driver: "email_otp".into(),
            message: format!("email_exec_cmd spawn failed: {e}"),
        })?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let rows: Vec<ExecEmailRow> =
        serde_json::from_slice(&out.stdout).unwrap_or_default();
    Ok(rows
        .into_iter()
        .map(|r| RawEmailSnippet {
            from_header: r.from,
            subject: r.subject,
            received_at: r.received_at,
            body_text: r.body,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn verifies_sender_domain_and_blocks_spoofing() {
        let gh = VerifiedOrigin::parse("https://github.com/sessions/two-factor", false).unwrap();
        let aliases = HashMap::new();
        assert!(sender_matches_origin("GitHub <noreply@github.com>", &gh, &aliases));
        assert!(sender_matches_origin("noreply@mail.github.com", &gh, &aliases));
        assert!(!sender_matches_origin("GitHub <noreply@evil-github.com>", &gh, &aliases));
        assert!(!sender_matches_origin("phish@attacker.com", &gh, &aliases));
    }

    #[test]
    fn extracts_otp_codes_and_ignores_hex_colors_and_dates() {
        let origin = VerifiedOrigin::parse("https://github.com/login", false).unwrap();
        let body = r#"
          <div style="color:#123456">Date: 20261212</div>
          <p>Your GitHub verification code is: <strong>849201</strong></p>
        "#;
        match extract_verification_from_email("Verification code", body, &origin, false) {
            Some(EmailVerification::OtpCode(code)) => assert_eq!(code.expose_secret(), "849201"),
            _ => panic!("expected OTP code 849201"),
        }

        // Split 3+3 code format
        match extract_verification_from_email("Sign in", "Use security code 512 908 to continue.", &origin, false) {
            Some(EmailVerification::OtpCode(code)) => assert_eq!(code.expose_secret(), "512908"),
            _ => panic!("expected split OTP code 512908"),
        }
    }

    #[test]
    fn extracts_origin_pinned_magic_link_and_rejects_foreign_links() {
        let linear = VerifiedOrigin::parse("https://linear.app/login", false).unwrap();
        let phish_body = "Click here to sign in: https://evil.com/auth/magic?token=abc123";
        assert!(extract_verification_from_email("Sign in", phish_body, &linear, false).is_none());

        let legit_body = r#"
          <a href="https://linear.app/unsubscribe">Unsubscribe</a>
          <a href="https://auth.linear.app/magic-login?token=real_secret_tok">Sign in to Linear</a>
        "#;
        match extract_verification_from_email("Magic link", legit_body, &linear, false) {
            Some(EmailVerification::MagicLink(link)) => {
                assert_eq!(
                    link.expose_secret(),
                    "https://auth.linear.app/magic-login?token=real_secret_tok"
                );
            }
            _ => panic!("expected origin-pinned magic link"),
        }
    }
}
