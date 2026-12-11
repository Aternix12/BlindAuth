use thiserror::Error;

/// Typed broker errors. Never interpolate passwords, TOTP codes, or vault keys into error messages.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("policy denied: {0}")]
    PolicyDenied(String),

    #[error("origin verification failed: {0}")]
    OriginMismatch(String),

    #[error("circuit breaker open for account on {origin} (retry after {retry_after_secs}s)")]
    CircuitBreakerOpen {
        origin: String,
        retry_after_secs: u64,
    },

    #[error("anomaly burst brake triggered: {0}")]
    AnomalyBrake(String),

    #[error("account handle not found or expired: {0}")]
    HandleNotFound(String),

    #[error("vault provider error ({provider}): {message}")]
    Vault { provider: String, message: String },

    #[error("browser driver error ({driver}): {message}")]
    Browser { driver: String, message: String },

    #[error("no browser driver connected")]
    NoBrowserConnected,

    #[error("no vault provider available")]
    NoVaultProvider,

    #[error("invalid configuration: {0}")]
    Config(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type AuthResult<T> = Result<T, AuthError>;
