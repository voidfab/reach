//! The same-host path. A local client (a native app through the relay, a
//! Client Core, a script) reaches the gateway's helper through the SAME reach protocol as a remote client, carried over
//! a Unix datagram socket instead of UDP or a relay: iroh's custom-transport path (`unstable-custom-transports`,
//! a feature of the pinned crate, no new package). Everything above the datagrams is unchanged: QUIC and TLS prove the
//! client's key, the ALPNs and their frames are the remote path's, [`crate::helper::Gate`] checks the key's role and
//! grants before
//! a byte, and pairing is the `vulpine/pair/1` exchange. Local and remote share one protocol, one pairing model and one
//! set of frames.
//!
//! - **The helper's socket** is `local.sock` in its 0700 reach folder ([`helper_socket`]), served only under
//!   `[reach] enabled = true` and `same_host = true`. Only the folder's owner can reach it (the folder is the first
//!   gate; the paired key is the authority).
//! - **A local client's key** lives in its own folder, `<state root>/reach-local/` ([`LOCAL_CLIENT_DIR`]): one key per
//!   role, never the helper's. Each client process binds its own socket there ([`client_socket`]) so the
//!   helper can answer it, and removes it when the endpoint closes.
//! - **First local pairing needs no network.** The host's `local pair --label NAME` mints a one-use `client`
//!   invitation in the helper's own store (the OS user who owns that folder is the trust anchor, as for `invite`) and
//!   redeems it over the socket at once; `local pair INVITATION` redeems one minted by `invite`. The row is an ordinary
//!   paired row: listed, revoked and rotated like any other.
//! - **Datagram loss is QUIC's to handle.** A send that fails for any reason but "would block" is reported as sent (a
//!   lost datagram), as iroh's own UDP sender does: returning an error would stop iroh's endpoint driver.
//!
//! Sizes: macOS caps a Unix datagram at the sender's `SO_SNDBUF` (2048 bytes by default) and queues 4096 bytes per
//! receiver, so both buffers are raised at bind ([`SEND_BUFFER`], [`RECV_BUFFER`]). A socket path is at most 104 bytes
//! on macOS; production roots are short absolute paths, tests use a short relative root.

use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use iroh::endpoint::transports::{
    CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit,
};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey, TransportAddr};
use iroh_base::CustomAddr;
use tokio::net::UnixDatagram;

use crate::pairing::Store;
use crate::OpenError;

/// The custom-transport id our socket addresses carry (unregistered: interop with other iroh apps is not a goal).
pub const LOCAL_TRANSPORT_ID: u64 = 0x7675_6c70; // "vulp"

/// The helper's socket, in its reach folder.
pub const LOCAL_SOCKET: &str = "local.sock";

/// A same-host client's own key folder under the state root (one key per role, never the helper's).
pub const LOCAL_CLIENT_DIR: &str = "reach-local";

/// The path word a same-host connection reports (the route report's `via`).
pub const VIA: &str = reach_core::path::via::LOCAL;

/// The send buffer each socket asks for: on macOS also the largest datagram it may send.
pub const SEND_BUFFER: usize = 64 * 1024;
/// The receive buffer each socket asks for: room for a burst of full QUIC packets.
pub const RECV_BUFFER: usize = 1024 * 1024;

/// The longest socket path macOS accepts (`sun_path`, less the terminator).
const MAX_SOCKET_PATH: usize = 103;

/// The helper's socket in `store` (the helper's reach folder).
pub fn helper_socket(store: &Store) -> PathBuf {
    store.dir().join(LOCAL_SOCKET)
}

/// The helper's socket under a state root, without creating anything (what a same-host client dials).
pub fn helper_socket_in(state_root: &Path) -> PathBuf {
    state_root
        .join(crate::pairing::REACH_DIR)
        .join(LOCAL_SOCKET)
}

/// This process's own socket in a local client's folder (`store` is `<state root>/reach-local/`).
pub fn client_socket(store: &Store) -> PathBuf {
    store.dir().join(format!("c{}.sock", std::process::id()))
}

/// The custom address naming the socket at `path`.
pub fn local_addr(path: &Path) -> CustomAddr {
    CustomAddr::from_parts(LOCAL_TRANSPORT_ID, path.as_os_str().as_bytes())
}

fn path_of(addr: &CustomAddr) -> Option<&Path> {
    (addr.id() == LOCAL_TRANSPORT_ID && !addr.data().is_empty())
        .then(|| Path::new(std::ffi::OsStr::from_bytes(addr.data())))
}

/// True when `addr` is a same-host socket address.
pub fn is_local(addr: &TransportAddr) -> bool {
    matches!(addr, TransportAddr::Custom(custom) if custom.id() == LOCAL_TRANSPORT_ID)
}

/// What a same-host client dials: the gateway's key and the helper's socket, nothing else.
pub fn local_gateway(gateway: EndpointId, helper_socket: &Path) -> EndpointAddr {
    EndpointAddr::from_parts(gateway, [TransportAddr::Custom(local_addr(helper_socket))])
}

/// Bind a same-host client endpoint with `key` on its own socket at `socket`: no relay, no IP transport, no address
/// lookup. It can dial only a [`local_gateway`].
pub async fn bind_local_client(key: SecretKey, socket: PathBuf) -> Result<Endpoint, OpenError> {
    crate::bind_on_carrier(key, UnixTransport::new(socket)).await
}

/// The Unix-datagram custom transport: binds one socket at its path when the endpoint binds.
#[derive(Debug)]
pub struct UnixTransport {
    path: PathBuf,
}

impl UnixTransport {
    pub fn new(path: PathBuf) -> Arc<Self> {
        Arc::new(Self { path })
    }
}

/// Removes the socket file when the last holder (the endpoint or a sender) goes.
#[derive(Debug)]
struct Bound {
    socket: UnixDatagram,
    path: PathBuf,
}

impl Drop for Bound {
    fn drop(&mut self) {
        let _gone = std::fs::remove_file(&self.path);
    }
}

/// Make room for the socket at `path`: a file a live socket answers at is in use (never stolen); one nobody answers
/// at is a dead process's and is removed.
fn clear_stale(path: &Path) -> io::Result<()> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    let probe = std::os::unix::net::UnixDatagram::unbound()?;
    match probe.connect(path) {
        Ok(()) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("{} is in use by a running endpoint", path.display()),
        )),
        Err(_) => std::fs::remove_file(path),
    }
}

impl CustomTransport for UnixTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        if self.path.as_os_str().len() > MAX_SOCKET_PATH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the same-host socket path is longer than 103 bytes",
            ));
        }
        clear_stale(&self.path)?;
        let std_socket = std::os::unix::net::UnixDatagram::bind(&self.path)?;
        let bound = (|| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))?;
            let sock = socket2::SockRef::from(&std_socket);
            sock.set_send_buffer_size(SEND_BUFFER)?;
            sock.set_recv_buffer_size(RECV_BUFFER)?;
            std_socket.set_nonblocking(true)?;
            UnixDatagram::from_std(std_socket)
        })();
        let socket = match bound {
            Ok(socket) => socket,
            Err(err) => {
                let _gone = std::fs::remove_file(&self.path);
                return Err(err);
            }
        };
        let local = local_addr(&self.path);
        Ok(Box::new(UnixEndpoint {
            bound: Arc::new(Bound {
                socket,
                path: self.path.clone(),
            }),
            addrs: n0_watcher::Watchable::new(vec![local.clone()]),
            own: local,
        }))
    }
}

#[derive(Debug)]
struct UnixEndpoint {
    bound: Arc<Bound>,
    addrs: n0_watcher::Watchable<Vec<CustomAddr>>,
    own: CustomAddr,
}

impl CustomEndpoint for UnixEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.addrs.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(UnixSender {
            bound: Arc::clone(&self.bound),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        let slots = bufs.len().min(metas.len()).min(recv_infos.len());
        let socket = &self.bound.socket;
        let mut filled = 0;
        while filled < slots {
            let (len, from) = match socket.try_recv_from(&mut bufs[filled]) {
                Ok(got) => got,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if filled > 0 {
                        break;
                    }
                    // Nothing yet: wait for readiness (registers the waker), then read again.
                    ready!(socket.poll_recv_ready(cx))?;
                    continue;
                }
                // Hand over what was read; the error comes back on the next poll if it persists.
                Err(_) if filled > 0 => break,
                Err(err) => return Poll::Ready(Err(err)),
            };
            // A sender with no bound path cannot be answered: drop its datagram.
            let Some(path) = from.as_pathname() else {
                continue;
            };
            metas[filled].len = len;
            metas[filled].stride = len;
            recv_infos[filled] = RecvInfo::new(local_addr(path), Some(self.own.clone()));
            filled += 1;
        }
        Poll::Ready(Ok(filled))
    }
}

#[derive(Debug)]
struct UnixSender {
    bound: Arc<Bound>,
}

impl CustomSender for UnixSender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        path_of(addr).is_some()
    }

    fn poll_send(
        &self,
        cx: &mut Context,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(path) = path_of(dst) else {
            return Poll::Ready(Ok(()));
        };
        let segment = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let mut chunks = transmit.contents.chunks(segment);
        let Some(first) = chunks.next() else {
            return Poll::Ready(Ok(()));
        };
        let socket = &self.bound.socket;
        loop {
            ready!(socket.poll_send_ready(cx))?;
            match socket.try_send_to(first, path) {
                Ok(_) => break,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                // Lost (the peer's queue is full, the peer is gone): QUIC resends; an error would stop the endpoint.
                Err(_) => return Poll::Ready(Ok(())),
            }
        }
        for chunk in chunks {
            // Best effort after the first: a segment that would block is a lost datagram.
            let _sent = socket.try_send_to(chunk, path);
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_address_round_trips_its_path() {
        let addr = local_addr(Path::new(".t/x/reach/local.sock"));
        assert_eq!(addr.id(), LOCAL_TRANSPORT_ID);
        assert_eq!(path_of(&addr), Some(Path::new(".t/x/reach/local.sock")));
        assert!(is_local(&TransportAddr::Custom(addr)));
        assert_eq!(path_of(&CustomAddr::from_parts(0x20, b"x")), None);
        assert_eq!(
            path_of(&CustomAddr::from_parts(LOCAL_TRANSPORT_ID, b"")),
            None
        );
    }

    #[test]
    fn a_gateway_is_its_key_and_the_socket_alone() {
        let id = SecretKey::generate().public();
        let addr = local_gateway(id, Path::new("s.sock"));
        assert_eq!(addr.id, id);
        assert!(addr.relay_urls().next().is_none());
        assert_eq!(addr.addrs.len(), 1);
        assert!(addr.addrs.iter().all(is_local));
    }

    #[test]
    fn a_path_over_macos_limit_is_refused_at_bind() {
        let long = PathBuf::from("x".repeat(MAX_SOCKET_PATH + 1));
        let err = UnixTransport::new(long).bind().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
