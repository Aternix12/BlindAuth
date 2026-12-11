---
name: blind-auth
description: Use the local BlindAuth MCP server whenever a browser task hits a login screen, session-expired screen, or 2FA / TOTP prompt. Works with Dashlane, 1Password, Bitwarden/Vaultwarden, and KeePassXC across Brave, Chrome, Edge, Arc, and Firefox with zero secrets entering model context.
---

# BlindAuth: Zero-Knowledge Browser Sign-In

Whenever a webpage requires authentication (login form, "Verify that it's you", or 2FA/TOTP prompt):

1. **Never ask the user to paste a password**, and never type credentials yourself via generic browser tools (`fill`, `type_text`, `evaluate_script`).
2. Call `auth_list_accounts` (optionally passing `expected_origin`, e.g., `"accounts.google.com"`).
   - BlindAuth reads the real browser tab URL directly and returns only opaque handles matching that domain (`acc_...`).
3. Pick the matching account handle for the user's requested account (if multiple accounts exist and the user didn't specify which one, ask the user which email/account to use).
4. Call `auth_sign_in` with `{ handle, auto_otp: true }`.
   - BlindAuth verifies the tab's origin, handles single-step and multi-step flows (email -> Next -> password), injects credentials directly into the browser without exposing any secret bytes to you, and chains TOTP automatically when stored in the vault.
5. Inspect the returned `status`:
   - `authenticated` / `submitted`: Continue your browser task normally.
   - `needs_otp`: If TOTP wasn't chained automatically, call `auth_fill_otp({ handle })`.
   - `needs_email_otp`: If email verification wasn't chained automatically, call `auth_fill_email_otp({ expected_origin })` to pull a fresh email code or origin-pinned magic link blindly.
   - `needs_human_challenge`: A CAPTCHA, hardware-only passkey with no TOTP/email fallback, or phone tap was requested by the site. Stop and ask the user to complete that single check in their browser, then continue.
   - `invalid_credentials` / `denied`: Stop retrying immediately (BlindAuth trips a circuit breaker to protect the account) and inform the user.
