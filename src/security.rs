use crate::error::{AuthError, AuthResult};
use chrono::Utc;
use std::time::Duration;
use url::Url;

/// Canonical verified origin derived directly from browser state (never trusted from LLM args).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VerifiedOrigin {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub registrable_domain: Option<String>,
    pub canonical: String,
}

impl VerifiedOrigin {
    /// Parse and validate a raw browser URL into a strict VerifiedOrigin.
    pub fn parse(raw_url: &str, allow_localhost_http: bool) -> AuthResult<Self> {
        let parsed = Url::parse(raw_url)
            .map_err(|e| AuthError::OriginMismatch(format!("invalid url: {e}")))?;

        let scheme = parsed.scheme().to_ascii_lowercase();
        let host = parsed
            .host_str()
            .ok_or_else(|| AuthError::OriginMismatch("url has no host".into()))?
            .to_ascii_lowercase();

        let is_localhost = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");

        if scheme != "https" && !(allow_localhost_http && scheme == "http" && is_localhost) {
            return Err(AuthError::OriginMismatch(format!(
                "refusing non-HTTPS origin ({scheme}://{host})"
            )));
        }

        let port = parsed.port();
        let registrable_domain = registrable_domain_for_host(&host);
        let canonical = match port {
            Some(p) => format!("{scheme}://{host}:{p}"),
            None => format!("{scheme}://{host}"),
        };

        Ok(Self {
            scheme,
            host,
            port,
            registrable_domain,
            canonical,
        })
    }

    /// Check whether a candidate vault item URL / domain matches this verified browser origin.
    ///
    /// Rules:
    /// - Exact host match always passes (e.g. `accounts.google.com` == `accounts.google.com`).
    /// - Registrable domain (eTLD+1) match passes ONLY when the vault item stores the apex/registrable domain
    ///   (e.g., vault has `google.com` or `https://google.com`, tab is `accounts.google.com`) OR shares the same
    ///   verified registrable domain (e.g., vault has `https://mail.google.com`, tab is `accounts.google.com`),
    ///   while preventing suffix spoofing (`evil-google.com` != `google.com`, `google.com.evil.net` != `google.com`).
    /// - Public suffixes (like `com.au`, `co.uk`, `github.io`, `netlify.app`) are NEVER treated as shared owners:
    ///   `evil.netlify.app` will NEVER match `aternix.netlify.app` because `psl::domain` includes the full tenant label!
    pub fn matches_vault_domain(&self, raw_entry: &str) -> bool {
        let entry_host = match extract_host(raw_entry) {
            Some(h) => h,
            None => return false,
        };

        if self.host == entry_host {
            return true;
        }

        // Never allow cross-host matching on IP literals or localhost
        if is_ip_or_localhost(&self.host) || is_ip_or_localhost(&entry_host) {
            return false;
        }

        let Some(ref active_reg) = self.registrable_domain else {
            return false;
        };
        let Some(entry_reg) = registrable_domain_for_host(&entry_host) else {
            return false;
        };

        // Both must resolve to the exact same PSL registrable domain (eTLD+1).
        // Because `psl` knows multi-tenant public suffixes (github.io, netlify.app, pages.dev,
        // appspot.com, com.au, co.uk), `attacker.netlify.app` has registrable domain
        // `attacker.netlify.app` != `aternix.netlify.app`.
        active_reg == &entry_reg
    }

    /// Verify that a specific frame origin owning an `<input>` element is permitted on this page.
    /// By default only exact top-frame origin matches are allowed (blocks cross-origin iframe traps).
    pub fn verify_frame_origin(
        &self,
        frame_url: &str,
        allow_localhost_http: bool,
    ) -> AuthResult<()> {
        if frame_url.starts_with("about:") || frame_url.starts_with("data:") || frame_url.starts_with("blob:") {
            return Err(AuthError::OriginMismatch(format!(
                "refusing opaque/sandboxed frame url: {frame_url}"
            )));
        }
        let frame_origin = Self::parse(frame_url, allow_localhost_http)?;
        if frame_origin.canonical != self.canonical {
            return Err(AuthError::OriginMismatch(format!(
                "cross-origin iframe rejected: input frame {} != top frame {}",
                frame_origin.canonical, self.canonical
            )));
        }
        Ok(())
    }

    /// Verify that an embedded login iframe (e.g. `https://idmsa.apple.com` inside
    /// `https://businessconnect.apple.com`) is strictly HTTPS and shares the exact same
    /// PSL-verified registrable domain (eTLD+1) as the top frame.
    ///
    /// Opaque frames (`about:`, `data:`, `blob:`), insecure `http://` frames, IP/localhost mismatches,
    /// third-party domains, and multi-tenant public-suffix siblings (`attacker.netlify.app` vs
    /// `aternix.netlify.app`) are always rejected.
    pub fn verify_same_site_frame_origin(
        &self,
        frame_url: &str,
        allow_localhost_http: bool,
    ) -> AuthResult<Self> {
        if frame_url.starts_with("about:")
            || frame_url.starts_with("data:")
            || frame_url.starts_with("blob:")
            || frame_url.starts_with("javascript:")
            || frame_url.starts_with("chrome-extension:")
        {
            return Err(AuthError::OriginMismatch(format!(
                "refusing opaque/sandboxed iframe url: {frame_url}"
            )));
        }
        let frame_origin = Self::parse(frame_url, allow_localhost_http)?;
        if frame_origin.canonical == self.canonical || self.matches_vault_domain(&frame_origin.host)
        {
            Ok(frame_origin)
        } else {
            Err(AuthError::OriginMismatch(format!(
                "cross-site iframe rejected: iframe {} != top frame {}",
                frame_origin.canonical, self.canonical
            )))
        }
    }

    /// Match against a policy wildcard pattern like `https://*.commbank.com.au` or `*.evil.com` or `https://app.dashlane.com`.
    pub fn matches_pattern(&self, pattern: &str) -> bool {
        let pat = pattern.trim().to_ascii_lowercase();
        if pat.is_empty() {
            return false;
        }

        // Optional scheme check
        let (pat_scheme, rest) = if let Some((s, r)) = pat.split_once("://") {
            (Some(s), r)
        } else {
            (None, pat.as_str())
        };

        if let Some(s) = pat_scheme {
            if s != "*" && s != self.scheme {
                return false;
            }
        }

        // Strip optional path
        let pat_host_port = rest.split('/').next().unwrap_or("");
        let pat_host = pat_host_port.split(':').next().unwrap_or("");

        if let Some(suffix) = pat_host.strip_prefix("*.") {
            self.host == suffix || self.host.ends_with(&format!(".{suffix}"))
        } else if pat_host.contains('*') {
            wildcard_match(pat_host, &self.host)
        } else {
            self.host == pat_host
        }
    }
}

/// Inspect OAuth / Identity Provider redirect parameters (`continue`, `redirect_uri`, `return_to`, `next`)
/// to detect obvious phishing redirect traps where an attacker sends the user to real `accounts.google.com`
/// with `?continue=https://evil-phish.com/steal`.
///
/// Returns `Ok(Some(redirect_host))` if an external redirect URL was found, or `Err` if malformed / non-HTTPS.
pub fn inspect_idp_redirect_target(
    raw_url: &str,
    denied_patterns: &[String],
    allow_localhost_http: bool,
) -> AuthResult<Option<String>> {
    let parsed = Url::parse(raw_url)
        .map_err(|e| AuthError::OriginMismatch(format!("invalid url: {e}")))?;

    const REDIRECT_PARAMS: &[&str] = &[
        "continue",
        "redirect_uri",
        "redirect_url",
        "return_to",
        "returnurl",
        "next",
        "r",
    ];

    for (k, v) in parsed.query_pairs() {
        let key = k.to_ascii_lowercase();
        if !REDIRECT_PARAMS.contains(&key.as_str()) {
            continue;
        }
        let val = v.trim();
        if !val.starts_with("http://") && !val.starts_with("https://") {
            continue;
        }
        let target = VerifiedOrigin::parse(val, allow_localhost_http).map_err(|_| {
            AuthError::OriginMismatch(format!(
                "IdP redirect parameter '{key}' points to insecure or invalid target"
            ))
        })?;
        for pat in denied_patterns {
            if target.matches_pattern(pat) {
                return Err(AuthError::PolicyDenied(format!(
                    "IdP redirect target {} matches denied pattern '{pat}'",
                    target.canonical
                )));
            }
        }
        return Ok(Some(target.host));
    }

    Ok(None)
}

/// Extract normalized lowercase hostname from a URL or bare domain stored in a password manager.
pub fn extract_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(u) = Url::parse(trimmed) {
        return u.host_str().map(|h| h.to_ascii_lowercase());
    }
    // Try prepending https:// for bare domains like "github.com" or "portal.example.com/login"
    let candidate = format!("https://{trimmed}");
    Url::parse(&candidate)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
}

/// Resolve the PSL registrable domain (eTLD+1) for a hostname.
pub fn registrable_domain_for_host(host: &str) -> Option<String> {
    if is_ip_or_localhost(host) {
        return None;
    }
    let clean = host.trim_end_matches('.');
    let domain = psl::domain(clean.as_bytes())?;
    std::str::from_utf8(domain.as_bytes())
        .ok()
        .map(|s| s.to_ascii_lowercase())
}

fn is_ip_or_localhost(host: &str) -> bool {
    host == "localhost"
        || host.parse::<std::net::IpAddr>().is_ok()
        || (host.starts_with('[') && host.ends_with(']'))
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Compute how long to wait before fetching a 30-second TOTP code so we never submit an expiring token.
pub fn totp_wait_duration(min_remaining_secs: u64) -> Option<Duration> {
    let now = Utc::now().timestamp().max(0) as u64;
    let remaining = 30 - (now % 30);
    if remaining < min_remaining_secs {
        // Wait until 1 second into the fresh 30-second window
        Some(Duration::from_secs(remaining + 1))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_https_and_allows_optional_localhost() {
        assert!(VerifiedOrigin::parse("http://example.com/login", false).is_err());
        assert!(VerifiedOrigin::parse("http://127.0.0.1:8080/login", false).is_err());
        assert!(VerifiedOrigin::parse("http://127.0.0.1:8080/login", true).is_ok());
        assert!(VerifiedOrigin::parse("https://accounts.google.com/v3/signin", false).is_ok());
    }

    #[test]
    fn blocks_phishing_and_multi_tenant_public_suffix_spoofing() {
        let google = VerifiedOrigin::parse("https://accounts.google.com/v3/signin", false).unwrap();
        assert!(google.matches_vault_domain("https://google.com"));
        assert!(google.matches_vault_domain("accounts.google.com"));
        assert!(google.matches_vault_domain("https://mail.google.com"));
        assert!(!google.matches_vault_domain("https://evil-google.com"));
        assert!(!google.matches_vault_domain("https://google.com.evil.net"));

        // Multi-tenant hosting public suffix (PSL prevents cross-tenant matching)
        let tenant_a = VerifiedOrigin::parse("https://aternix.netlify.app/admin", false).unwrap();
        assert!(tenant_a.matches_vault_domain("https://aternix.netlify.app"));
        assert!(!tenant_a.matches_vault_domain("https://attacker.netlify.app"));

        let au_site = VerifiedOrigin::parse("https://portal.aternix.com.au/login", false).unwrap();
        assert!(au_site.matches_vault_domain("aternix.com.au"));
        assert!(!au_site.matches_vault_domain("other.com.au"));

        // Verified same-site iframe auth (e.g. Apple Business -> idmsa.apple.com)
        let apple_biz =
            VerifiedOrigin::parse("https://businessconnect.apple.com/signin", false).unwrap();
        assert!(apple_biz
            .verify_same_site_frame_origin(
                "https://idmsa.apple.com/appleauth/auth/authorize/signin",
                false
            )
            .is_ok());
        assert!(apple_biz
            .verify_same_site_frame_origin("https://apple.com.evil.net/signin", false)
            .is_err());
        assert!(apple_biz
            .verify_same_site_frame_origin("http://idmsa.apple.com/signin", false)
            .is_err());
        assert!(apple_biz
            .verify_same_site_frame_origin("about:blank", false)
            .is_err());
        assert!(tenant_a
            .verify_same_site_frame_origin("https://attacker.netlify.app/login", false)
            .is_err());
    }

    #[test]
    fn blocks_cross_origin_and_opaque_iframes() {
        let top = VerifiedOrigin::parse("https://portal.example.com/login", false).unwrap();
        assert!(top
            .verify_frame_origin("https://portal.example.com/iframe", false)
            .is_ok());
        assert!(top
            .verify_frame_origin("https://evil.com/phish", false)
            .is_err());
        assert!(top.verify_frame_origin("about:blank", false).is_err());
        assert!(top
            .verify_frame_origin("data:text/html,<input type=password>", false)
            .is_err());
    }

    #[test]
    fn wildcard_patterns_work_for_denylist() {
        let bank = VerifiedOrigin::parse("https://www.netbank.commbank.com.au/login", false).unwrap();
        assert!(bank.matches_pattern("https://*.commbank.com.au"));
        assert!(bank.matches_pattern("*.commbank.com.au"));
        assert!(!bank.matches_pattern("https://*.nab.com.au"));
    }

    #[test]
    fn inspects_idp_redirect_params() {
        let url = "https://accounts.google.com/v3/signin?continue=https%3A%2F%2Fsearch.google.com%2Fsearch-console";
        let res = inspect_idp_redirect_target(url, &["*.evil.com".into()], false).unwrap();
        assert_eq!(res.as_deref(), Some("search.google.com"));

        let bad_url = "https://accounts.google.com/v3/signin?continue=https%3A%2F%2Fphish.evil.com%2Fsteal";
        assert!(inspect_idp_redirect_target(bad_url, &["*.evil.com".into()], false).is_err());
    }
}
