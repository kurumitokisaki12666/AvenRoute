#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs::File;
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::net::UdpSocket;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::fd::{FromRawFd, RawFd};
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll, ready};

use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;

use super::run_data_plane;
use super::tcp::TcpLayer;
use crate::config::TunConfig;
use crate::route::Router;

pub struct PreparedTun {
    fd: File,
    mtu: usize,
    label: String,
}

/// Synchronously open or receive the TUN file descriptor (via `SCM_RIGHTS` on Android)
/// so callers (including `POST /tun/attach`) can verify handoff success BEFORE returning.
pub async fn prepare_tun(cfg: &TunConfig) -> io::Result<PreparedTun> {
    let env_sock = std::env::var("AVENROUTE_TUN_FD_SOCK")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let device_sock = cfg
        .device
        .as_deref()
        .and_then(|d| d.strip_prefix("fd-sock:"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    // Prefer explicit `tun.device = fd-sock:<unique_sock>` over stale env var.
    let (fd, mtu, label) = if let Some(sock_spec) = device_sock.or(env_sock) {
        let mtu = usize::from(cfg.mtu.unwrap_or(1500)).clamp(576, 65_535);
        let file = tokio::task::spawn_blocking(move || receive_tun_fd_from_unix_socket(&sock_spec))
            .await
            .map_err(|e| io::Error::other(format!("TUN fd handoff task failed: {e}")))??;
        (file, mtu, "android-vpn".to_owned())
    } else {
        #[cfg(target_os = "linux")]
        {
            let name = cfg.device.as_deref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "Linux TUN requires tun.device")
            })?;
            if cfg.auto_route {
                eprintln!(
                    "[warn] Linux TUN ignores auto-route; configure routing and core egress externally"
                );
            }
            let (file, mtu) = attach(name)
                .map_err(|err| io::Error::new(err.kind(), format!("Linux TUN `{name}`: {err}")))?;
            if let Some(configured) = cfg.mtu
                && usize::from(configured) != mtu
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Linux TUN `{name}` MTU is {mtu}, but tun.mtu is {configured}"),
                ));
            }
            (file, mtu, name.to_owned())
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Android TUN requires AVENROUTE_TUN_FD_SOCK or tun.device=fd-sock:<socket>",
            ));
        }
    };
    Ok(PreparedTun { fd, mtu, label })
}

pub async fn run_prepared_tun(
    prepared: PreparedTun,
    cfg: TunConfig,
    router: Arc<RwLock<Arc<Router>>>,
    tracker: Arc<crate::inbound::ConnectionTracker>,
) -> io::Result<()> {
    let PreparedTun { fd, mtu, label } = prepared;
    // SAFETY: `fd` is an owned File whose descriptor remains valid until deregistration;
    // read/write paths only borrow the file by shared reference.
    let fd = unsafe { AsyncFd::register(fd) }?;
    // AnyIP uses this internal address as its next hop; kept in 198.19.254.0/30
    // completely outside the 198.18.0.0/16 Fake-IP pool and RFC1918 LAN blocks.
    // Also attach the Android VPN IPv6 gateway so dual-stack games/apps never blackhole IPv6.
    let tun_v6 = Ipv6Addr::new(0xfd00, 0xa7e0, 0x726f, 0, 0, 0, 0, 1);
    let tcp = TcpLayer::new(Ipv4Addr::new(198, 19, 254, 1), cfg.ipv6.then_some(tun_v6), mtu);
    let ipv4_only = !cfg.ipv6;
    let (tx, mut outgoing) = mpsc::channel::<Vec<u8>>((4 * 1024 * 1024 / mtu.max(1)).clamp(64, 2048));
    // Leave room to detect and discard oversize packets without parsing a truncated frame.
    let mut buffer = vec![0; mtu + 1];
    {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "TUN {label}")?;
        stdout.flush()?;
    }

    tokio::select! {
        result = run_data_plane(
            cfg,
            router,
            tracker,
            tcp,
            mtu,
            ipv4_only,
            |cx| receive(&fd, cx, &mut buffer),
            move |raw| {
                // Bound the queue. TCP can retransmit; UDP is best-effort.
                if tx.try_send(raw).is_err() { super::udp_flow::dropped(); }
            },
        ) => result,
        result = async {
            let mut batch: Vec<Vec<u8>> = Vec::with_capacity(64);
            while let Some(first) = outgoing.recv().await {
                batch.clear();
                batch.push(first);
                while batch.len() < 64 {
                    match outgoing.try_recv() {
                        Ok(pkt) => batch.push(pkt),
                        Err(_) => break,
                    }
                }
                tokio::task::yield_now().await;
                for packet in &batch {
                    match tokio::time::timeout(std::time::Duration::from_millis(25), transmit(&fd, packet)).await {
                        Ok(Ok(())) => {}
                        Err(_) => { super::udp_flow::dropped(); break; }
                        Ok(Err(e)) if matches!(e.kind(), io::ErrorKind::WriteZero | io::ErrorKind::InvalidInput)
                            || matches!(e.raw_os_error(), Some(libc::EMSGSIZE | libc::ENOBUFS)) => super::udp_flow::dropped(),
                        Ok(Err(e)) => return Err(e),
                    }
                }
            }
            Ok(())
        } => result,
    }
}

pub async fn start_tun(
    cfg: TunConfig,
    router: Arc<RwLock<Arc<Router>>>,
    tracker: Arc<crate::inbound::ConnectionTracker>,
) -> io::Result<()> {
    let prepared = prepare_tun(&cfg).await?;
    run_prepared_tun(prepared, cfg, router, tracker).await
}

/// Connect to a Unix domain socket (filesystem path or `@abstract` name) and receive a TUN
/// `RawFd` passed via `SCM_RIGHTS` (used by Android `VpnService` -> `LocalServerSocket`).
fn receive_tun_fd_from_unix_socket(sock_spec: &str) -> io::Result<File> {
    let sock_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if sock_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    struct Guard(RawFd);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }
    let _guard = Guard(sock_fd);

    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let max_len = addr.sun_path.len();
    let addr_len: libc::socklen_t = if let Some(abstract_name) = sock_spec.strip_prefix('@') {
        let bytes = abstract_name.as_bytes();
        if bytes.is_empty() || 1 + bytes.len() > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid abstract Unix socket name",
            ));
        }
        addr.sun_path[0] = 0;
        for (i, &b) in bytes.iter().enumerate() {
            addr.sun_path[1 + i] = b as libc::c_char;
        }
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + bytes.len()) as libc::socklen_t
    } else {
        let bytes = sock_spec.as_bytes();
        if bytes.is_empty() || bytes.len() >= max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Unix socket path",
            ));
        }
        for (i, &b) in bytes.iter().enumerate() {
            addr.sun_path[i] = b as libc::c_char;
        }
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t
    };

    let mut connected = false;
    let mut last_err = io::Error::new(io::ErrorKind::NotConnected, "failed to connect TUN fd socket");
    for _ in 0..30 {
        let rc = unsafe {
            libc::connect(
                sock_fd,
                (&raw const addr).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc == 0 {
            connected = true;
            break;
        }
        last_err = io::Error::last_os_error();
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if !connected {
        return Err(io::Error::new(
            last_err.kind(),
            format!("connect TUN fd socket `{sock_spec}` failed: {last_err}"),
        ));
    }

    let mut data_byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: data_byte.as_mut_ptr().cast(),
        iov_len: data_byte.len(),
    };
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_space as _;

    let n = unsafe { libc::recvmsg(sock_fd, &raw mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut received_fd: Option<RawFd> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let mut fd: RawFd = -1;
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    (&raw mut fd).cast::<u8>(),
                    std::mem::size_of::<RawFd>(),
                );
                if fd >= 0 {
                    received_fd = Some(fd);
                    break;
                }
            }
            cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
        }
    }

    let raw_fd = received_fd.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "TUN fd socket did not deliver an SCM_RIGHTS file descriptor",
        )
    })?;

    unsafe {
        let flags = libc::fcntl(raw_fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            let err = io::Error::last_os_error();
            libc::close(raw_fd);
            return Err(err);
        }
        Ok(File::from_raw_fd(raw_fd))
    }
}

#[cfg(target_os = "linux")]
fn attach(name: &str) -> io::Result<(File, usize)> {
    if name.is_empty()
        || name.len() >= libc::IFNAMSIZ
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid interface name",
        ));
    }
    let c_name = CString::new(name).expect("validated interface name contains no NUL");
    // SAFETY: c_name points to a NUL-terminated name valid for the duration of the call.
    if unsafe { libc::if_nametoindex(c_name.as_ptr()) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "interface is not prepared",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")?;
    // SAFETY: ifreq is an integer/byte-array/union C POD. The ioctls below
    // receive a pointer to a full ifreq with a NUL-terminated ifr_name.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (field, byte) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *field = byte as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: file is a live /dev/net/tun descriptor; req is a writable ifreq.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &raw mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the ioctls write the flags/MTU union member on success.
    unsafe {
        if libc::ioctl(file.as_raw_fd(), libc::TUNGETIFF, &raw mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        if i32::from(req.ifr_ifru.ifru_flags) & libc::IFF_PERSIST == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a persistent TUN",
            ));
        }
        // Raw IP frames must arrive with complete checksums and no GSO segments.
        // This fd ioctl is permitted after the kernel authorizes attachment.
        if libc::ioctl(file.as_raw_fd(), libc::TUNSETOFFLOAD, 0 as libc::c_ulong) < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS as _, &raw mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        if i32::from(req.ifr_ifru.ifru_flags) & libc::IFF_UP == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface must be up",
            ));
        }
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFMTU as _, &raw mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        let mtu = req.ifr_ifru.ifru_mtu;
        if !(576..=65_535).contains(&mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported IPv4 MTU",
            ));
        }
        Ok((file, mtu as usize))
    }
}

fn receive(
    fd: &AsyncFd<File>,
    cx: &mut Context<'_>,
    buffer: &mut [u8],
) -> Poll<io::Result<Option<Vec<u8>>>> {
    // A readable TUN can stay ready indefinitely; let the writer and control
    // tasks get scheduled even if ingress never drains.
    let budget = ready!(tokio::task::coop::poll_proceed(cx));
    loop {
        let mut guard = ready!(fd.poll_read_ready(cx))?;
        match guard.try_io(|inner| inner.get_ref().read(buffer)) {
            Ok(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
            Ok(Ok(len)) => {
                budget.made_progress();
                return Poll::Ready(Ok(Some(buffer[..len].to_vec())));
            }
            Ok(Err(err)) if err.kind() != io::ErrorKind::Interrupted => {
                return Poll::Ready(Err(err));
            }
            _ => continue,
        }
    }
}

async fn transmit(fd: &AsyncFd<File>, packet: &[u8]) -> io::Result<()> {
    // A write is one full IP packet; never retry just the unwritten suffix.
    loop {
        match fd
            .async_io(tokio::io::Interest::WRITABLE, |mut file| file.write(packet))
            .await
        {
            Ok(len) if len == packet.len() => return Ok(()),
            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn receives_tun_fd_over_unix_scm_rights() {
        let dir = std::env::temp_dir().join(format!(
            "avenroute-tun-fd-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("tun.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let mut pipe_fds = [0 as RawFd; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let read_end = pipe_fds[0];
        let mut write_end = unsafe { File::from_raw_fd(pipe_fds[1]) };

        let sender = std::thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            let byte = [0x42u8; 1];
            let mut iov = libc::iovec {
                iov_base: byte.as_ptr() as *mut _,
                iov_len: 1,
            };
            let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
            let mut cbuf = vec![0u8; space];
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
                std::ptr::copy_nonoverlapping(
                    (&raw const read_end).cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    std::mem::size_of::<RawFd>(),
                );
                assert!(libc::sendmsg(conn.as_raw_fd(), &raw const msg, 0) >= 0);
                libc::close(read_end);
            }
        });

        let mut received = receive_tun_fd_from_unix_socket(sock_path.to_str().unwrap()).unwrap();
        sender.join().unwrap();

        write_end.write_all(b"l3-tun-ok").unwrap();
        let mut buf = [0u8; 9];
        received.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"l3-tun-ok");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
