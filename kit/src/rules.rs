//! The rules, one function each.

use reach_core::alpn::{TCP_ALPN, VOICE_ALPN};
use reach_core::close;
use reach_core::path::OpenError;
use std::future::poll_fn;
use std::task::Poll;

use reach_core::session::{Bytes, DatagramError, Ended, RecvPipe, Session};
use reach_core::PeerId;

use crate::{Carrier, Failure};

/// The protocol a paired client's default row grants.
pub const GRANTED: &[u8] = VOICE_ALPN;
/// A protocol a paired client's default row does not grant.
pub const UNGRANTED: &[u8] = TCP_ALPN;

/// How many of the carrier's settles a session that must close is given to do it.
const SETTLES: usize = 40;

struct Rule<'a> {
    name: &'static str,
    carrier: &'a dyn Carrier,
}

impl Rule<'_> {
    fn fail(&self, detail: impl Into<String>) -> Failure {
        Failure {
            rule: self.name,
            carrier: self.carrier.name(),
            detail: detail.into(),
        }
    }

    fn ensure(&self, holds: bool, detail: impl FnOnce() -> String) -> Result<(), Failure> {
        if holds {
            Ok(())
        } else {
            Err(self.fail(detail()))
        }
    }

    fn opened<T>(&self, what: &str, result: Result<T, OpenError>) -> Result<T, Failure> {
        result.map_err(|err| self.fail(format!("{what}: {err}")))
    }

    fn lived<T>(&self, what: &str, result: Result<T, Ended>) -> Result<T, Failure> {
        result.map_err(|err| self.fail(format!("{what}: {err}")))
    }

    /// A refusal's words never carry a key.
    fn no_key(&self, words: &str, peers: &[PeerId]) -> Result<(), Failure> {
        let lower = words.to_ascii_lowercase();
        self.ensure(
            !peers.iter().any(|peer| lower.contains(&peer.to_string())),
            || "a refusal's words carry a key".to_string(),
        )
    }

    /// Wait for `session` to end, for as long as [`SETTLES`] of the carrier's settles take. A session that is still
    /// open then was not closed by the carrier, which is the failure: the kit names it and does not wait for ever.
    async fn closes(&self, session: &dyn Session) -> Result<Ended, Failure> {
        let mut closed = session.closed();
        for _ in 0..SETTLES {
            let mut settle = self.carrier.settle();
            let first = poll_fn(|cx| {
                if let Poll::Ready(ended) = closed.as_mut().poll(cx) {
                    return Poll::Ready(Some(ended));
                }
                settle.as_mut().poll(cx).map(|()| None)
            })
            .await;
            if let Some(ended) = first {
                return Ok(ended);
            }
        }
        Err(self.fail("the session stayed open"))
    }

    /// A dial that must be refused with `code`: either the carrier refuses the dial itself, or the session it
    /// returns ends with that code. Either way the listener hands nothing to the protocol.
    async fn refused(&self, client: &crate::Client, alpn: &[u8], code: u32) -> Result<(), Failure> {
        let before = self.carrier.admitted();
        match client.route.connect(alpn).await {
            Ok(session) => {
                let ended = self.closes(session.as_ref()).await?;
                self.ensure(ended.code == Some(code), || {
                    format!("closed with {:?}, not code {code}", ended.code)
                })?;
                self.no_key(&ended.reason, &[client.peer])?;
            }
            Err(err) => self.no_key(&err.to_string(), &[client.peer])?,
        }
        self.carrier.settle().await;
        self.ensure(self.carrier.admitted() == before, || {
            "the refused session reached the protocol".to_string()
        })
    }
}

async fn read_exact(recv: &mut dyn RecvPipe, want: usize) -> Result<Vec<u8>, Ended> {
    let mut out = vec![0u8; want];
    let mut filled = 0;
    while filled < want {
        match recv.read(&mut out[filled..]).await? {
            Some(n) => filled += n,
            None => {
                return Err(Ended {
                    code: None,
                    reason: format!("the stream ended after {filled} of {want} bytes"),
                })
            }
        }
    }
    Ok(out)
}

/// Run every rule in order; the first one broken is the failure.
pub async fn check(carrier: &dyn Carrier) -> Result<(), Failure> {
    echo(carrier).await?;
    unpaired(carrier).await?;
    role(carrier).await?;
    revoke(carrier).await?;
    datagram_cap(carrier).await
}

/// A paired key's session carries a stream both ways and, where the carrier has datagrams, a datagram both ways.
pub async fn echo(carrier: &dyn Carrier) -> Result<(), Failure> {
    let rule = Rule {
        name: "echo",
        carrier,
    };
    let client = carrier.paired_client().await;
    let session = rule.opened("dial", client.route.connect(GRANTED).await)?;
    rule.ensure(session.alpn() == GRANTED, || {
        "the dialer's session names another protocol".into()
    })?;

    let ask = b"reach-kit: a stream up";
    let answer = b"reach-kit: and one back";
    let mut up = rule.opened("open a stream", session.open_bi().await)?;
    rule.lived("write", up.send.write_all(ask).await)?;

    let served = rule.lived("the listener's session", carrier.served().await)?;
    rule.ensure(served.peer() == client.peer, || {
        "the listener's session names another key".to_string()
    })?;
    rule.ensure(served.alpn() == GRANTED, || {
        "the listener's session names another protocol".to_string()
    })?;
    let mut down = rule.lived("accept the stream", served.accept_bi().await)?;
    let got = rule.lived("read", read_exact(down.recv.as_mut(), ask.len()).await)?;
    rule.ensure(got == ask, || {
        "the stream's bytes changed on the way up".to_string()
    })?;
    rule.lived("write back", down.send.write_all(answer).await)?;
    rule.lived("finish", down.send.finish())?;
    let got = rule.lived(
        "read back",
        read_exact(up.recv.as_mut(), answer.len()).await,
    )?;
    rule.ensure(got == answer, || {
        "the stream's bytes changed on the way back".to_string()
    })?;
    rule.lived("finish", up.send.finish())?;

    // A one-way stream each way.
    let note = b"reach-kit: one way";
    let mut one_way = rule.opened("open a one-way stream", session.open_uni().await)?;
    rule.lived("write", one_way.write_all(note).await)?;
    rule.lived("finish", one_way.finish())?;
    let mut arrived = rule.lived("accept the one-way stream", served.accept_uni().await)?;
    let got = rule.lived("read", read_exact(arrived.as_mut(), note.len()).await)?;
    rule.ensure(got == note, || {
        "the one-way stream's bytes changed".to_string()
    })?;
    let mut back = rule.opened("open a one-way stream back", served.open_uni().await)?;
    rule.lived("write", back.write_all(note).await)?;
    rule.lived("finish", back.finish())?;
    let mut arrived = rule.lived("accept the one-way stream back", session.accept_uni().await)?;
    let got = rule.lived("read", read_exact(arrived.as_mut(), note.len()).await)?;
    rule.ensure(got == note, || {
        "the one-way stream's bytes changed on the way back".to_string()
    })?;

    match session.caps().datagram_max {
        Some(_) => {
            rule.ensure(served.caps().datagram_max.is_some(), || {
                "one end has datagrams and the other has none".to_string()
            })?;
            let sent = |result: Result<(), DatagramError>| {
                result.map_err(|err| rule.fail(format!("send a datagram: {err}")))
            };
            sent(session.send_datagram(Bytes::from_static(b"up")))?;
            let got = rule.lived("a datagram up", served.recv_datagram().await)?;
            rule.ensure(got == "up", || {
                "the datagram changed on the way up".to_string()
            })?;
            sent(served.send_datagram(Bytes::from_static(b"back")))?;
            let got = rule.lived("a datagram back", session.recv_datagram().await)?;
            rule.ensure(got == "back", || {
                "the datagram changed on the way back".to_string()
            })?;
        }
        None => rule.ensure(
            session.send_datagram(Bytes::from_static(b"x")) == Err(DatagramError::Unsupported),
            || "a carrier with no datagrams took one".to_string(),
        )?,
    }
    session.close(close::DONE, b"done");
    Ok(())
}

/// A key that is not paired is closed with `UNPAIRED`, and its session never reaches the protocol.
pub async fn unpaired(carrier: &dyn Carrier) -> Result<(), Failure> {
    let rule = Rule {
        name: "unpaired",
        carrier,
    };
    let client = carrier.unpaired_client().await;
    rule.refused(&client, GRANTED, close::UNPAIRED).await
}

/// A paired key asking for a protocol its row lacks is closed with `ROLE`, and never reaches the protocol.
pub async fn role(carrier: &dyn Carrier) -> Result<(), Failure> {
    let rule = Rule {
        name: "role",
        carrier,
    };
    let client = carrier.paired_client().await;
    rule.refused(&client, UNGRANTED, close::ROLE).await
}

/// Revoking a key closes its live session with `REVOKED`, and its next dial is refused as unpaired.
pub async fn revoke(carrier: &dyn Carrier) -> Result<(), Failure> {
    let rule = Rule {
        name: "revoke",
        carrier,
    };
    let client = carrier.paired_client().await;
    let session = rule.opened("dial", client.route.connect(GRANTED).await)?;
    let served = rule.lived("the listener's session", carrier.served().await)?;
    carrier.revoke(client.peer).await;
    let ended = rule.closes(session.as_ref()).await?;
    rule.ensure(ended.code == Some(close::REVOKED), || {
        format!("the live session closed with {:?}, not REVOKED", ended.code)
    })?;
    rule.no_key(&ended.reason, &[client.peer])?;
    rule.ensure(session.ended().is_some(), || {
        "a closed session still reports itself open".to_string()
    })?;
    // The listener's end is over too; how it reads its own close is the carrier's business.
    rule.closes(served.as_ref()).await?;
    rule.refused(&client, GRANTED, close::UNPAIRED).await
}

/// A datagram over the carrier's cap is refused whole; a stream-only carrier says it has none.
pub async fn datagram_cap(carrier: &dyn Carrier) -> Result<(), Failure> {
    let rule = Rule {
        name: "datagram-cap",
        carrier,
    };
    let client = carrier.paired_client().await;
    let session = rule.opened("dial", client.route.connect(GRANTED).await)?;
    let served = rule.lived("the listener's session", carrier.served().await)?;
    match session.caps().datagram_max {
        Some(max) => {
            let over = session.send_datagram(Bytes::from(vec![0u8; max + 1]));
            rule.ensure(over == Err(DatagramError::TooLarge), || {
                format!("a datagram one byte over the cap of {max}: {over:?}")
            })?;
            // Nothing of the refused datagram arrives: the next one received is the marker sent after it.
            let marker = Bytes::from_static(b"after the refused one");
            let sent = session.send_datagram(marker.clone());
            rule.ensure(sent.is_ok(), || format!("a small datagram: {sent:?}"))?;
            let got = rule.lived("a datagram", served.recv_datagram().await)?;
            rule.ensure(got == marker, || {
                format!("{} bytes of a refused datagram arrived", got.len())
            })?;
        }
        None => {
            let sent = session.send_datagram(Bytes::from_static(b"x"));
            rule.ensure(sent == Err(DatagramError::Unsupported), || {
                format!("a carrier with no datagrams answered {sent:?}")
            })?;
        }
    }
    session.close(close::DONE, b"done");
    Ok(())
}
