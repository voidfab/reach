//! Which paired row a loopback connection came through.
//!
//! The helper admits a key and then opens a loopback socket to the gateway for it: the `vulpine/ws/1` bridge
//! splices the client's bytes into one, and the voice bridge opens a WebSocket session on one. To the gateway each
//! is a connection from this machine and nothing more. A hello's own word for where it came from is the client's
//! claim, so it cannot be the name another client's messages are addressed to.
//!
//! [`Came`] is the helper's note of those sockets: for each one it has open, both of its addresses and the key
//! the accept rule admitted. The gateway asks with the two addresses of a connection it accepted (the control
//! socket's `came`, [`crate::helper::poke_came`]) and is told the row's label, or nothing.
//!
//! - **Both addresses, exactly.** A socket is found by its local and its remote address together, so another local
//!   process cannot be mistaken for the helper by holding the same port number toward another of the gateway's
//!   ports.
//! - **Only while the socket is open.** [`Named`] takes the note back when it is dropped, with the socket.
//! - **The label is read when asked**, from the paired list: a key whose row is gone gets no answer.
//! - **Nothing is written into the client's bytes**, and nothing here is logged.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use reach_core::PeerId;
use tokio::net::TcpStream;

/// A socket by its two ends: the helper's own address, then the address it connected to.
type Ends = (SocketAddr, SocketAddr);

/// The helper's note of the loopback sockets it has open toward the gateway, and whose each is. Cloning shares
/// one note.
#[derive(Clone, Default)]
pub struct Came(Arc<Mutex<HashMap<Ends, PeerId>>>);

impl fmt::Debug for Came {
    /// A count only: never an address or a key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Came({} open)", self.len())
    }
}

impl Came {
    pub fn new() -> Self {
        Self::default()
    }

    fn held(&self) -> MutexGuard<'_, HashMap<Ends, PeerId>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Note that `tcp`, a socket the helper just connected, carries the admitted key `peer`. Call it before the
    /// first byte is written, so the note is there by the time the far end can ask. None when the socket has no
    /// addresses to go by (it is already gone).
    pub fn name(&self, tcp: &TcpStream, peer: PeerId) -> Option<Named> {
        let ends = (tcp.local_addr().ok()?, tcp.peer_addr().ok()?);
        self.held().insert(ends, peer);
        Some(Named {
            came: self.clone(),
            ends,
        })
    }

    /// The key whose socket runs from `from` (the helper's end) to `to` (the gateway's), if the helper has that
    /// socket open.
    pub fn who(&self, from: SocketAddr, to: SocketAddr) -> Option<PeerId> {
        self.held().get(&(from, to)).copied()
    }

    /// How many sockets are noted.
    pub fn len(&self) -> usize {
        self.held().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// One noted socket. Keep it for as long as the socket is open: dropping it takes the note back.
pub struct Named {
    came: Came,
    ends: Ends,
}

impl Drop for Named {
    fn drop(&mut self) {
        self.came.held().remove(&self.ends);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dialed = TcpStream::connect(addr).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        (dialed, accepted)
    }

    #[tokio::test]
    async fn a_noted_socket_is_found_by_both_its_addresses_and_only_while_it_is_kept() {
        let came = Came::new();
        let (ours, theirs) = socket_pair().await;
        let peer = PeerId::from_bytes([7; 32]);
        let named = came.name(&ours, peer).expect("an open socket");
        // The far end sees the same two addresses, the other way round.
        let (from, to) = (theirs.peer_addr().unwrap(), theirs.local_addr().unwrap());
        assert_eq!(came.who(from, to), Some(peer));
        assert_eq!(came.len(), 1);
        // The same port toward another port, or the two swapped, is another socket.
        let elsewhere = SocketAddr::new(to.ip(), to.port().wrapping_add(1));
        assert_eq!(came.who(from, elsewhere), None);
        assert_eq!(came.who(to, from), None);
        drop(named);
        assert_eq!(came.who(from, to), None);
        assert!(came.is_empty());
    }

    #[tokio::test]
    async fn two_sockets_keep_their_own_keys_and_debug_prints_a_count() {
        let came = Came::new();
        let (a, a_far) = socket_pair().await;
        let (b, b_far) = socket_pair().await;
        let (one, two) = (PeerId::from_bytes([1; 32]), PeerId::from_bytes([2; 32]));
        let _a = came.name(&a, one);
        let b_named = came.name(&b, two);
        let ends = |far: &TcpStream| (far.peer_addr().unwrap(), far.local_addr().unwrap());
        let ((a_from, a_to), (b_from, b_to)) = (ends(&a_far), ends(&b_far));
        assert_eq!(came.who(a_from, a_to), Some(one));
        assert_eq!(came.who(b_from, b_to), Some(two));
        let printed = format!("{came:?}");
        assert_eq!(printed, "Came(2 open)");
        assert!(!printed.contains("127.0.0.1"), "{printed}");
        drop(b_named);
        assert_eq!(came.who(b_from, b_to), None);
        assert_eq!(came.who(a_from, a_to), Some(one));
    }
}
