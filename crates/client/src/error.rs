use std::fmt;

/// 客户端会话的失败，调用方必须能区分开。
/// 文本只用于显示；重试策略跟变体走。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectError {
    /// 服务端拒绝了令牌。重试不会成功。
    AuthRejected { detail: String },
    /// 本地代理端口已经被占用。重试不会成功。
    PortInUse { detail: String },
    /// 授权或本地网络设置失败，需要用户操作。
    NetworkControl { detail: String },
    /// 会话结束时，拆掉操作系统路由或系统代理失败了。
    NetworkCleanup { detail: String },
    /// 握手、网络或隧道失败。重试可能成功。
    Other(String),
    /// 已建立的主隧道在没有用户停止请求的情况下断开了
    /// （例如路由监视确认网卡变化之前，套接字重置或空闲超时）。
    TunnelLost { detail: String },
    /// 本地网络变了（网卡切换、新地址、从休眠唤醒），会话被主动拆掉。
    /// 用新的退避预算立刻重试。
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

/// 从 `anyhow` 链里还原 [`ConnectError`]。未知失败保持可重试。
pub fn classify(err: &anyhow::Error) -> ConnectError {
    for cause in err.chain() {
        if let Some(found) = cause.downcast_ref::<ConnectError>() {
            return found.clone();
        }
    }
    ConnectError::Other(format!("{err:#}"))
}
