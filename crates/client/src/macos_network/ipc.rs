//! 带帧的 Unix 套接字协议、对端凭据校验，以及 GUI/客户端和特权 macOS 网络助手之间
//! 用 `SCM_RIGHTS` 传递文件描述符。

use anyhow::{Result, ensure};
use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
use serde::{Deserialize, Serialize};
use std::ffi::CStr;
use std::fs;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

#[derive(Debug, Serialize, Deserialize)]
pub(super) enum Request {
    Tun {
        servers: Vec<IpAddr>,
        mtu: u16,
    },
    SystemProxy {
        listen: SocketAddr,
        #[serde(default)]
        guard: bool,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Network {
    pub(super) name: String,
    pub(super) ipv4: u32,
    pub(super) ipv6: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) enum Reply {
    Restored,
    Proxy,
    Tun(Network),
    Error(String),
}

pub(super) struct SocketDirectory(pub(super) PathBuf);

impl SocketDirectory {
    pub(super) fn create() -> io::Result<Self> {
        let mut template = *b"/tmp/gameaccel.XXXXXX\0";
        let path = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        if path.is_null() {
            return Err(io::Error::last_os_error());
        }
        let directory = PathBuf::from(std::ffi::OsStr::from_bytes(
            unsafe { CStr::from_ptr(path) }.to_bytes(),
        ));
        tracing::debug!(path = %directory.display(), "macOS 网络助手：已创建临时套接字目录");
        Ok(Self(directory))
    }
}

impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("control"));
        let _ = fs::remove_dir(&self.0);
    }
}

pub(super) fn peer_uid(socket: &impl AsRawFd) -> io::Result<u32> {
    let (mut uid, mut gid) = (0, 0);
    if unsafe { libc::getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

pub(super) fn check_peer(
    socket: &impl AsRawFd,
    expected_uid: u32,
    expected_pid: Option<i32>,
) -> Result<()> {
    let uid = peer_uid(socket)?;
    let fd = socket.as_raw_fd();
    tracing::debug!(uid, expected_uid, expected_pid = ?expected_pid, "macOS 网络助手：校验对端身份");
    if uid != expected_uid {
        tracing::warn!(uid, expected_uid, "macOS 网络助手：连接身份不匹配");
    }
    ensure!(uid == expected_uid, "本地网络助手连接身份不匹配");
    if let Some(expected_pid) = expected_pid {
        let mut pid: libc::pid_t = 0;
        let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut len,
            )
        };
        if ret != 0 || pid != expected_pid {
            tracing::warn!(ret, pid, expected_pid, "macOS 网络助手：发起进程身份不匹配");
        }
        ensure!(
            ret == 0 && pid == expected_pid,
            "网络助手发起进程身份不匹配"
        );
    }
    Ok(())
}

pub(super) fn send_frame(socket: &mut UnixStream, body: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(body)?;
    ensure!(bytes.len() <= 16_384, "网络助手消息过大");
    tracing::trace!(bytes = bytes.len(), "macOS 网络助手：发送消息");
    socket.write_all(&(bytes.len() as u32).to_be_bytes())?;
    socket.write_all(&bytes)?;
    Ok(())
}

pub(super) fn read_frame<T: for<'de> Deserialize<'de>>(socket: &mut UnixStream) -> Result<T> {
    let mut len = [0; 4];
    socket.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    ensure!(len <= 16_384, "网络助手消息过大");
    tracing::trace!(bytes = len, "macOS 网络助手：接收消息");
    let mut bytes = vec![0; len];
    socket.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub(super) fn send_device(socket: &UnixStream, device: &impl AsRawFd) -> Result<()> {
    let fds = [device.as_raw_fd()];
    tracing::debug!(fd = fds[0], "macOS 网络助手：发送 TUN 文件描述符");
    let written = sendmsg::<()>(
        socket.as_raw_fd(),
        &[IoSlice::new(b"T")],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::empty(),
        None,
    )?;
    if written != 1 {
        tracing::warn!(written, "macOS 网络助手：TUN 文件描述符未完整发送");
    }
    ensure!(written == 1, "无法发送 TUN 文件描述符");
    Ok(())
}

pub(super) fn receive_device(socket: &UnixStream) -> Result<OwnedFd> {
    let mut payload = [0];
    let mut slices = [IoSliceMut::new(&mut payload)];
    let mut ancillary = nix::cmsg_space!([libc::c_int; 1]);
    let message = recvmsg::<()>(
        socket.as_raw_fd(),
        &mut slices,
        Some(&mut ancillary),
        MsgFlags::empty(),
    )?;
    let mut devices = Vec::new();
    for control in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = control {
            for fd in fds {
                devices.push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }
    tracing::debug!(
        bytes = message.bytes,
        devices = devices.len(),
        "macOS 网络助手：收到 TUN 文件描述符消息"
    );
    if message.bytes != 1 || devices.len() != 1 {
        tracing::warn!(
            bytes = message.bytes,
            devices = devices.len(),
            "macOS 网络助手：TUN 文件描述符消息不完整"
        );
    }
    ensure!(
        message.bytes == 1 && devices.len() == 1,
        "未收到 TUN 文件描述符"
    );
    let device = devices.pop().unwrap();
    tracing::debug!(
        fd = device.as_raw_fd(),
        "macOS 网络助手：已接收 TUN 文件描述符"
    );
    if unsafe { libc::fcntl(device.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(device)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn handshake_preserves_frames_and_passes_owned_device() {
        let (mut send, mut receive) = UnixStream::pair().unwrap();
        let (mut data_peer, data) = UnixStream::pair().unwrap();
        send_frame(
            &mut send,
            &Reply::Tun(Network {
                name: "utun8".into(),
                ipv4: 4,
                ipv6: None,
            }),
        )
        .unwrap();
        let identity = File::from(OwnedFd::from(data.try_clone().unwrap()))
            .metadata()
            .unwrap();
        send_device(&send, &data).unwrap();
        drop(data);

        let Reply::Tun(device) = read_frame(&mut receive).unwrap() else {
            panic!("missing TUN response")
        };
        assert_eq!(device.name, "utun8");
        let fd = receive_device(&receive).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        data_peer.write_all(b"test device").unwrap();
        let mut data = File::from(fd);
        let received = data.metadata().unwrap();
        assert_eq!(
            (received.mode(), received.ino(), received.dev()),
            (identity.mode(), identity.ino(), identity.dev()),
            "transferred descriptor identity"
        );
        let mut bytes = [0; 11];
        data.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"test device");
    }
}
