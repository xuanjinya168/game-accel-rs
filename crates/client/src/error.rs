use std::fmt;

/// Failures of a client session that the caller must tell apart.
/// The text is for display only; retry policy matches the variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectError {
    /// The server rejected the token. Retrying cannot succeed.
    AuthRejected { detail: String },
    /// The local proxy port is already taken. Retrying cannot succeed.
    PortInUse { detail: String },
    /// Authorization or local network setup failed and requires a user action.
    NetworkControl { detail: String },
    /// Tearing down OS routes or system proxy failed when a session ended.
    NetworkCleanup { detail: String },
    /// Handshake, network, or tunnel failure. Retrying may succeed.
    Other(String),
    /// An established primary tunnel disconnected without a user stop request
    /// (e.g. socket reset / idle timeout before the route watcher confirmed a NIC change).
    TunnelLost { detail: String },
    /// The local network changed (NIC switch / new address / wake from sleep) and the session
    /// was torn down proactively. Retry immediately with a fresh backoff budget.
    NetworkChanged { detail: String },
}

impl ConnectError {
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Other(_) | Self::TunnelLost { .. } | Self::NetworkChanged { .. }
        )
    }

    pub fn is_tunnel_lost(&self) -> bool {
        matches!(self, Self::TunnelLost { .. })
    }

    pub fn is_network_change(&self) -> bool {
        matches!(self, Self::NetworkChanged { .. })
    }

    pub fn is_network_cleanup(&self) -> bool {
        matches!(self, Self::NetworkCleanup { .. })
    }

    pub fn message(&self) -> &str {
        match self {
            Self::AuthRejected { detail }
            | Self::PortInUse { detail }
            | Self::NetworkControl { detail }
            | Self::NetworkCleanup { detail }
            | Self::Other(detail)
            | Self::TunnelLost { detail }
            | Self::NetworkChanged { detail } => detail,
        }
    }
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ConnectError {}

/// Recover a [`ConnectError`] from an `anyhow` chain. Unknown failures stay retryable.
pub fn classify(err: &anyhow::Error) -> ConnectError {
    for cause in err.chain() {
        if let Some(found) = cause.downcast_ref::<ConnectError>() {
            return found.clone();
        }
    }
    ConnectError::Other(format!("{err:#}"))
}
