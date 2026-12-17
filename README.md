# BlindAuth

[![CI](https://github.com/Aternix12/BlindAuth/actions/workflows/ci.yml/badge.svg)](https://github.com/Aternix12/BlindAuth/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Protocol: MCP](https://img.shields.io/badge/Protocol-MCP%20%2B%20CLI-00C2A8.svg)](https://modelcontextprotocol.io/)
[![M8ven Score](https://m8ven.ai/badge/mcp/aternix12-blindauth-pf3ggw?v=e7c948c4f7fd8a8b0f9dcf4f81b06842)](https://m8ven.ai/mcp/aternix12-blindauth-pf3ggw?s=readme)

**`ssh-agent` for AI browser logins.**

BlindAuth is a local-first, zero-knowledge authentication broker written in Rust that lets any AI agent sign into web accounts inside your real, signed-in browser **without a single byte of any password, TOTP seed, OTP code, or magic link ever entering the LLM context window**.

It is completely vendor-agnostic:
- **Any Agent Harness:** Antigravity, Claude Cowork, Claude Code, Cursor, Codex, Playwright, OpenClaw, or any CLI/MCP client.
- **Any Password Manager:** Dashlane (`dcli`), 1Password (`op`), Bitwarden / Vaultwarden (`bw`), KeePassXC (`keepassxc-cli`), or any custom script plugin.
- **Any Browser:** Brave, Chrome, Edge, Arc, Vivaldi, Chromium (via Direct CDP or universal MV3 WebExtension) and Firefox (via MV3 WebExtension).

---

## Why BlindAuth Exists

When an AI browser agent hits a login screen, session expiry, or 2FA prompt, existing workarounds all force a bad tradeoff:

| Approach | Secrets stay out of LLM? | Works with local signed-in browser? | Password-manager agnostic? | Zero-HITL capable? | Handles Email-OTP & Magic Links? |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Paste credentials into prompt / `.env` | No | Yes | Yes | Yes | No |
| Standard Vault MCP (e.g. raw `bw` / `op` read) | No | N/A | Single vendor | Yes | No |
| `browser-use` `sensitive_data` | Redacted, hardcoded in Python | Headless / Playwright | No (dict) | Yes | No |
| 1Password Agentic Autofill | Yes | Cloud-first (Browserbase) | 1Password only | No (per-login prompt) | TOTP only |
| **BlindAuth** | **Yes (zeroized RAM)** | **Yes (Brave, Chrome, Edge, Arc, Firefox)** | **Yes (Dashlane, 1P, BW, KP, Exec)** | **Yes (deterministic guards)** | **Yes (IMAPS / Gmail / Exec)** |

---

## How It Works

```mermaid
flowchart TB
    subgraph Harnesses["Any Agent Harness (Untrusted with Secrets)"]
        MCP["Antigravity / Claude Cowork / Claude Code / Cursor (MCP)"]
        CLI["Playwright / OpenClaw / Scripts (blind-auth CLI)"]
    end

    subgraph Broker["BlindAuth Single Rust Binary (blind-auth)"]
        Core["Security Engine (PSL Origin Pin, Frame Check, Circuit Breaker, Burst Brake)"]
        Mem["Zeroized Secret Transaction (secrecy + zeroize)"]
        Vaults["Pluggable VaultProvider Trait"]
        Email["Blind Email-OTP & Magic-Link Engine (IMAPS TLS / Gmail API / Exec)"]
        Drivers["Pluggable BrowserDriver Trait"]
        Core --> Mem
        Mem --> Vaults
        Mem --> Email
        Mem --> Drivers
    end

    subgraph PassMgrs["Any Local Password Manager"]
        Dash["Dashlane (dcli + OS Keychain)"]
        OneP["1Password (op CLI)"]
        BW["Bitwarden / Vaultwarden (bw CLI)"]
        KP["KeePassXC (keepassxc-cli)"]
    end

    subgraph Browsers["Your Live Signed-In Browser"]
        Ext["Universal MV3 WebExtension (Brave, Chrome, Edge, Arc, Firefox)"]
        CDP["Direct CDP Driver (DevToolsActivePort / --browser-url)"]
    end

    MCP -->|"Opaque handle only (acc_7f2a109c)"| Core
    CLI -->|"Origin-verified intent"| Core
    Vaults --> Dash
    Vaults --> OneP
    Vaults --> BW
    Vaults --> KP
    Drivers --> Ext
    Drivers --> CDP
```

### Zero-Knowledge Login Flow

1. Your agent hits a login screen and calls `auth_list_accounts`.
2. BlindAuth reads the **real browser tab URL directly from the browser** (never trusting a URL supplied by the agent), verifies HTTPS and PSL registrable domain (`eTLD+1`), and returns **only** matching accounts with random per-session opaque handles (`acc_8f31a2c9`). Unrelated vault entries are never enumerated.
3. The agent calls `auth_sign_in({ handle: "acc_8f31a2c9", auto_otp: true })`.
4. BlindAuth runs deterministic guards (denylist, OAuth `continue`/`redirect_uri` check, wrong-password circuit breaker, burst anomaly brake), fetches the password just-in-time into a `secrecy::SecretString` (`zeroize` on drop), and injects it directly into the verified top-frame `<input type="password">` using native Chromium `DOM.focus` + `Input.insertText` (never passing secret bytes through JS `Runtime.evaluate`).
5. BlindAuth submits atomically, handles multi-step flows, switches off Passkey/WebAuthn screens to TOTP or Email-OTP when available, chains TOTP (with a 4-second expiry window guard) or Blind Email-OTP / origin-pinned magic links, ticks *"Remember this device"*, zeroizes all secret buffers, writes a redacted line to `audit.jsonl`, and returns only `{ status: "authenticated", landed_url: "..." }`.

---

## Capabilities Built In

- **Modern Login Flow Coverage:** Single-step (`email + password`), multi-step (`email -> Next -> password` like Google/Microsoft/AWS), password-only re-auth screens, hidden `"Log in with email"` toggles (Netlify, Linear, Notion, Figma), and account choosers.
- **Smart 2FA Method Switcher:** Accurately detects `/two-factor/webauthn`, security key, and device push screens. When TOTP or Email-OTP is available, automatically clicks `"Use authenticator app"`, `"More options"`, `"Try another way"`, or `"Email me a code"` to complete 2FA cleanly.
- **Vault TOTP with Expiry Guard:** Waits automatically if fewer than 4 seconds remain in the 30-second TOTP window so it never submits an expiring code; supports both single inputs and split 6-to-8 box digit inputs.
- **Zero-Knowledge Blind Email-OTP & Magic Links:** Built-in pure-Rust **IMAPS (TLS 993)**, **Gmail REST API (`gmail.readonly`)**, and custom `exec` email readers poll read-only (`EXAMINE` / `BODY.PEEK`, never marking your emails as read) for fresh messages whose sender domain matches the verified login origin. Extracts 6-to-8 digit codes or origin-pinned magic links strictly in memory.
- **Auto "Remember This Device":** Ticks `"Remember this browser / Trust this device"` checkboxes on login and 2FA screens so your live browser cookies stay authenticated for weeks.
- **Two Browser Drivers (Auto-Selected):**
  1. **Universal MV3 WebExtension (`extension/`):** Works in Brave, Chrome, Edge, Arc, Vivaldi, and Firefox with **zero** `--remote-debugging` flags and zero conflict with extensions like Claude in Chrome / Claude Cowork.
  2. **Direct CDP Driver:** Auto-discovers `DevToolsActivePort` across Brave, Chrome, Edge, Vivaldi, and Chromium (or connects to `--browser-url http://127.0.0.1:9222`), reusing a single persistent WebSocket per session.

---

## Security Model

| Defense | How BlindAuth Enforces It |
| :--- | :--- |
| **Zero Secret Context** | Passwords, TOTP seeds, OTP codes, email bodies, and magic links never appear in MCP tool responses, CLI stdout, errors, or `audit.jsonl`. |
| **Zero Vault Enumeration** | `auth_list_accounts` strictly filters against the real active browser tab's verified domain. An injected prompt cannot dump your vault. |
| **PSL Anti-Phishing Origin Pinning** | Uses the Public Suffix List (`psl`) to match registrable domains safely (`attacker.netlify.app` never matches `myapp.netlify.app`; `evil-google.com` never matches `google.com`). Re-verifies origin before every step transition and right before filling password bytes. |
| **Top-Frame & Masked-Input Guard** | Rejects non-HTTPS pages, cross-origin/opaque iframes, and revealed `"Show password"` text fields. |
| **Wrong-Password Circuit Breaker** | 1 failed credential attempt on `(origin, account)` opens a cooldown breaker (default 15 min) so a confused agent can never lock out an account. |
| **Anomaly Burst Brake** | Hard-stops runaway prompt-injection sprees (default max 4 distinct origins inside 120s and 25 logins/hour). Optional `deny_origins` wildcard list blocks sensitive sites outright. |
| **Fail-Closed on CAPTCHAs** | Detects reCAPTCHA, hCaptcha, and Cloudflare Turnstile and returns `needs_human_challenge` cleanly without attempting to bypass anti-bot controls. |

---

## Quickstart

### 1. Build from Source (Windows, macOS, or Linux)

Requires Rust 1.80+ (`cargo`).

```bash
git clone https://github.com/Aternix12/BlindAuth.git
cd BlindAuth
cargo build --release
```

Place `target/release/blind-auth` (or `blind-auth.exe` on Windows, e.g. `%LOCALAPPDATA%\blind-auth\blind-auth.exe`) on your `PATH`.

### 2. Connect Your Password Manager

BlindAuth automatically detects installed password manager CLIs on your `PATH`:

<details>
<summary><strong>Dashlane (<code>dcli</code>)</strong></summary>

1. Download the official release binary from [Dashlane CLI Releases](https://github.com/Dashlane/dashlane-cli/releases) and place it on your `PATH` as `dcli` / `dcli.exe`.
   *(Note: Upstream `v6.2649.1` has a known `pkg` bundling issue: [Dashlane/dashlane-cli#467](https://github.com/Dashlane/dashlane-cli/issues/467). Use `v6.2642.0` or newer fixed releases.)*
2. Run a one-time sync in your desktop terminal:
   ```bash
   dcli sync
   ```
   By default (`dcli configure save-master-password true`), Dashlane registers your machine as a trusted device and stores the local unlock key encrypted inside your OS keychain (Windows Credential Manager / macOS Keychain / Linux `libsecret`), enabling full-vault 0-HITL with zero plaintext master passwords on disk. Non-interactive `DASHLANE_SERVICE_DEVICE_KEYS` is also supported.

</details>

<details>
<summary><strong>1Password (<code>op</code>)</strong></summary>

Install the [1Password CLI](https://developer.1password.com/docs/cli/) and enable 1Password Desktop App integration (biometric unlock once per OS session) or export `OP_SERVICE_ACCOUNT_TOKEN`.

</details>

<details>
<summary><strong>Bitwarden / Vaultwarden (<code>bw</code>)</strong></summary>

Install the [Bitwarden CLI](https://bitwarden.com/help/cli/), configure your server (`bw config server ...` for Vaultwarden), log in, and export `BW_SESSION` in the broker environment.

</details>

<details>
<summary><strong>KeePassXC (<code>keepassxc-cli</code>) or Custom Plugin</strong></summary>

Set `keepassxc_db` (or `exec_provider_cmd` for any custom script speaking `list` / `password <id>` / `totp <id>` on stdout) in your `config.toml`. See [config.example.toml](config.example.toml).

</details>

Verify detection:

```bash
blind-auth status
```

### 3. Connect Your Browser

- **Option A: Direct CDP (zero extension install, works with Brave/Chrome/Edge/Vivaldi/Playwright):**
  Open `brave://inspect/#remote-debugging` (or `chrome://inspect/#remote-debugging`) and enable **"Allow remote debugging for this browser instance"**. On first connection, click **Allow** once in the browser prompt.
- **Option B: Universal MV3 WebExtension (Brave, Chrome, Edge, Arc, Firefox; no remote-debugging flags needed, ideal for Claude Cowork):**
  1. Open `brave://extensions` (or `chrome://extensions`), enable **Developer mode**, click **Load unpacked**, and select `extension/`. Copy the Extension ID.
  2. Register the Native Messaging host:
     ```bash
     blind-auth install-extension --extension-id <YOUR_EXTENSION_ID>
     ```
  3. Reload the extension. It automatically spawns `blind-auth daemon` and registers your live browser over an authenticated local IPC channel.

### 4. Plug Into Your Agent Harness

#### Antigravity (including WSL2 -> Windows Brave)
```bash
# Linux / macOS
agy mcp add blind-auth -- blind-auth mcp

# WSL2 driving native Windows binary + Windows Brave/Dashlane
agy mcp add blind-auth -- /mnt/c/Users/<USER>/AppData/Local/blind-auth/blind-auth.exe mcp
```

#### Claude Cowork / Claude Desktop / Claude Code / Cursor (`mcpServers`)
```json
{
  "mcpServers": {
    "blind-auth": {
      "command": "blind-auth",
      "args": ["mcp"]
    }
  }
}
```
*(On Windows, use `"C:\\Users\\<USER>\\AppData\\Local\\blind-auth\\blind-auth.exe"`.)*

#### Portable Agent Skill
Copy [skills/blind-auth/SKILL.md](skills/blind-auth/SKILL.md) into your harness skills directory (e.g., `~/.gemini/config/skills/blind-auth/SKILL.md` or `~/.claude/skills/blind-auth/SKILL.md`) so agents automatically use BlindAuth whenever they hit a login or 2FA wall.

#### CLI Usage (Playwright / Scripts / OpenClaw)
```bash
blind-auth status
blind-auth list --origin github.com
blind-auth sign-in --origin github.com --account you@example.com
blind-auth fill-otp --handle acc_8f31a2c9
blind-auth fill-email-otp --origin linear.app --account you@example.com
```

---

## MCP Tools Exposed

| Tool | Purpose | Secrets Returned |
| :--- | :--- | :---: |
| `auth_list_accounts` | Verifies active tab origin and returns matching opaque account handles (`acc_...`) | **None** |
| `auth_sign_in` | Atomic login (single/multi-step, chooser, Passkey->TOTP/Email switch, auto TOTP, auto Email-OTP/magic link) | **None** |
| `auth_fill_otp` | Standalone Vault TOTP fill with 4s window guard (single & split 6-digit boxes) | **None** |
| `auth_fill_email_otp` | Standalone Blind Email-OTP / origin-pinned magic-link completion | **None** |
| `auth_status` | Connected drivers, vaults, Email-OTP sources, active circuit breakers, redacted audit log tail | **None** |

---

## Configuration & Blind Email-OTP

Generate a starter config at `%LOCALAPPDATA%\blind-auth\config.toml` (Windows) or `~/.config/blind-auth/config.toml` (Linux/macOS):

```bash
blind-auth init-config
```

See [config.example.toml](config.example.toml) for full IMAPS (`imap.gmail.com:993`, Fastmail, Proton Bridge, Outlook), Gmail REST API (`gmail.readonly`), `sender_aliases`, and `deny_origins` examples. You can even store your IMAP App Password inside Dashlane (`dashlane_secret_id`) so zero email passwords sit in config files or `.env`.

---

## Repository Structure

```text
BlindAuth/
├── src/
│   ├── broker.rs          # Zero-knowledge transaction orchestrator & auto-2FA pipeline
│   ├── security.rs        # PSL origin pinning, frame checks, IdP redirect guard, TOTP TTL
│   ├── policy.rs          # Config loader, denylist, circuit breaker, burst anomaly brake
│   ├── email_otp.rs       # Pure-Rust IMAPS TLS, Gmail OAuth API & exec blind email reader
│   ├── mcp.rs             # Spec-compliant MCP JSON-RPC 2.0 stdio server
│   ├── daemon.rs          # Authenticated local IPC hub, Native Messaging host & installer
│   ├── audit.rs           # Append-only redacted JSONL audit log
│   ├── vault/             # VaultProvider trait: Dashlane, 1Password, Bitwarden, KeePassXC, Exec
│   └── driver/            # BrowserDriver trait: Direct CDP + MV3 Extension IPC Bridge
├── extension/             # Zero-dependency universal MV3 WebExtension (Chromium + Firefox)
├── skills/blind-auth/     # Drop-in SKILL.md for Claude Cowork, Antigravity, Claude Code, Cursor
├── tests/                 # End-to-end integration tests (zero-secret leakage, anti-phishing, IPC)
└── config.example.toml
```

---

## License

MIT License. See [LICENSE](LICENSE). Built by [Aternix](https://www.aternix.com/software/blind-auth) ([custom software & AI automation](https://www.aternix.com/software)).
