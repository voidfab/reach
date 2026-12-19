//! The in-memory carrier passes the kit, and the kit catches a carrier that breaks a rule.

use std::thread;
use std::time::Duration;

use reach_core::alpn::VOICE_ALPN;
use reach_core::close;
use reach_core::session::{BoxFuture, Bytes, DatagramError, Ended, Session};
use reach_core::PeerId;
use reach_kit::mem::{block_on, pair, MemCarrier};
use reach_kit::{check, Carrier, Client};

#[test]
fn the_in_memory_carrier_passes_every_rule_with_and_without_datagrams() {
    block_on(check(&MemCarrier::new(Some(1200)))).expect("with datagrams");
    block_on(check(&MemCarrier::new(None))).expect("streams only");
}

/// A carrier that pairs every key it is asked for an unpaired client: its listener admits a stranger.
struct AdmitsStrangers(MemCarrier);

impl Carrier for AdmitsStrangers {
    fn name(&self) -> &'static str {
        "admits-strangers"
    }
    fn paired_client(&self) -> BoxFuture<'_, Client> {
        self.0.paired_client()
    }
    fn unpaired_client(&self) -> BoxFuture<'_, Client> {
        self.0.paired_client()
    }
    fn served(&self) -> BoxFuture<'_, Result<Box<dyn Session>, Ended>> {
        self.0.served()
    }
    fn revoke(&self, peer: PeerId) -> BoxFuture<'_, ()> {
        self.0.revoke(peer)
    }
    fn admitted(&self) -> u64 {
        self.0.admitted()
    }
    fn settle(&self) -> BoxFuture<'_, ()> {
        self.0.settle()
    }
}

/// A carrier whose revoke leaves the row and ends the live session as if it had finished: the wrong code.
struct RevokesWrongly(MemCarrier);

impl Carrier for RevokesWrongly {
    fn name(&self) -> &'static str {
        "revokes-wrongly"
    }
    fn paired_client(&self) -> BoxFuture<'_, Client> {
        self.0.paired_client()
    }
    fn unpaired_client(&self) -> BoxFuture<'_, Client> {
        self.0.unpaired_client()
    }
    fn served(&self) -> BoxFuture<'_, Result<Box<dyn Session>, Ended>> {
        self.0.served()
    }
    fn revoke(&self, peer: PeerId) -> BoxFuture<'_, ()> {
        self.0.close_sessions(peer, close::DONE, b"served");
        Box::pin(std::future::ready(()))
    }
    fn admitted(&self) -> u64 {
        self.0.admitted()
    }
    fn settle(&self) -> BoxFuture<'_, ()> {
        self.0.settle()
    }
}

#[test]
fn a_carrier_that_admits_an_unpaired_key_fails_the_unpaired_rule() {
    let carrier = AdmitsStrangers(MemCarrier::new(Some(1200)));
    let failure = block_on(reach_kit::unpaired(&carrier)).expect_err("a stranger was admitted");
    assert_eq!(
        (failure.rule, failure.carrier),
        ("unpaired", "admits-strangers")
    );
    assert_eq!(failure.detail, "the session stayed open");
    assert_eq!(
        failure.to_string(),
        "admits-strangers fails the unpaired rule: the session stayed open"
    );
    block_on(check(&carrier)).expect_err("and so does the whole kit");
}

#[test]
fn a_carrier_that_ends_a_revoked_session_with_another_code_fails_the_revoke_rule() {
    let carrier = RevokesWrongly(MemCarrier::new(Some(1200)));
    let failure = block_on(reach_kit::revoke(&carrier)).expect_err("the wrong code");
    assert_eq!(
        (failure.rule, failure.carrier),
        ("revoke", "revokes-wrongly")
    );
    assert!(failure.detail.contains("not REVOKED"), "{failure}");
    // The other rules do not depend on revoke, and still hold.
    block_on(reach_kit::echo(&carrier)).expect("echo");
    block_on(reach_kit::role(&carrier)).expect("role");
}

#[test]
fn a_pair_waits_for_the_other_end_across_threads() {
    let (dialer, listener) = pair(
        PeerId::from_bytes([1; 32]),
        PeerId::from_bytes([9; 32]),
        VOICE_ALPN,
        Some(8),
    );
    let answering = thread::spawn(move || {
        block_on(async {
            let mut pipe = listener.accept_bi().await.expect("a stream");
            let mut buf = [0u8; 4];
            let n = pipe
                .recv
                .read(&mut buf)
                .await
                .expect("read")
                .expect("bytes");
            pipe.send.write_all(&buf[..n]).await.expect("write");
            let frame = listener.recv_datagram().await.expect("a datagram");
            listener.send_datagram(frame).expect("send");
            listener.closed().await
        })
    });
    block_on(async {
        thread::sleep(Duration::from_millis(20));
        let mut pipe = dialer.open_bi().await.expect("open");
        pipe.send.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        assert_eq!(pipe.recv.read(&mut buf).await.expect("read"), Some(4));
        assert_eq!(&buf, b"ping");
        dialer
            .send_datagram(Bytes::from_static(b"frame"))
            .expect("send");
        assert_eq!(dialer.recv_datagram().await.expect("datagram"), "frame");
        assert_eq!(
            dialer.send_datagram(Bytes::from(vec![0u8; 9])),
            Err(DatagramError::TooLarge)
        );
        drop(pipe);
        dialer.close(close::DONE, b"done");
    });
    let ended = answering.join().expect("the listener's thread");
    assert_eq!(ended.code, Some(close::DONE));
}
