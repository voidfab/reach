//! The gateway's side of `vulpine/hop/1`: the helper's handler for a forwarder's session.
//!
//! The accept rule ran first ([`crate::helper::Gate`]): the key is paired, its row grants `vulpine/hop/1`, and it is
//! attested. Here the forwarder asks, flow by flow, whether it may carry a key; the answer is
//! [`reach_core::hop::may_carry`] over the paired list, and a yes opens the flow on the helper's own carrier, so the
//! carried client's packets reach the helper's endpoint and its connection meets the accept rule under its own key.

use iroh::endpoint::{Connection, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::EndpointId;
use reach_core::close::REFUSED;
use reach_core::hop::{may_carry, Frame, Verdict, FLOWS_MAX};
use reach_core::PeerId;

use super::{Heard, HopCarrier, Leg, LegReader};
use crate::helper::Gate;

/// The helper's handler for `vulpine/hop/1`.
#[derive(Debug, Clone)]
pub struct HopServer {
    gate: Gate,
    carrier: HopCarrier,
}

impl HopServer {
    pub fn new(gate: Gate, carrier: HopCarrier) -> Self {
        HopServer { gate, carrier }
    }

    /// The answer for one ask, from the paired list as it is now. A store that cannot be read says no.
    fn verdict(
        &self,
        forwarder: EndpointId,
        key: &PeerId,
        open: usize,
    ) -> (Verdict, Option<EndpointId>) {
        let store = self.gate.store();
        let asked = crate::session::endpoint_id(key);
        // A row the gate would refuse under today's pins is no row here either.
        let policy = self.gate.policy();
        let admitted =
            |row: Option<crate::pairing::Paired>| row.filter(|r| r.admissible_under(policy));
        let client = admitted(asked.and_then(|id| store.row_of(id).ok().flatten()));
        let forwarder = admitted(store.row_of(forwarder).ok().flatten());
        match may_carry(forwarder.as_ref(), client.as_ref(), policy.mode) {
            Verdict::Yes if open >= FLOWS_MAX => (Verdict::Busy, None),
            verdict => (verdict, asked),
        }
    }
}

impl ProtocolHandler for HopServer {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let forwarder = conn.remote_id();
        let refuse = |conn: &Connection| conn.close(VarInt::from_u32(REFUSED), b"hop");
        // A stream is announced by its first bytes, and a forwarder's first frame is its first ask, which may be
        // hours away: this waits as long as the session lives.
        let Ok((send, recv)) = conn.accept_bi().await else {
            return Ok(());
        };
        let leg = Leg::new(conn.clone(), send);
        let mut reader = LegReader::new(conn.clone(), recv);
        let (mut link, mut leaving) = self.carrier.link();
        // A flow number is never used twice: each ask names a larger one.
        let mut last: Option<u32> = None;
        loop {
            tokio::select! {
                heard = reader.next() => match heard {
                    Some(Heard::Packet { flow, whole }) => link.deliver(flow, whole),
                    Some(Heard::Frame(Frame::Ask { flow, key })) => {
                        if last.is_some_and(|last| flow <= last) {
                            refuse(&conn);
                            break;
                        }
                        last = Some(flow);
                        let (verdict, asked) = self.verdict(forwarder, &key, link.flows());
                        if verdict == Verdict::Yes {
                            link.open(flow, asked);
                        }
                        if !leg.frame(&Frame::Answer { flow, verdict }).await {
                            break;
                        }
                    }
                    Some(Heard::Frame(Frame::Gone { flow })) => link.close(flow),
                    // `open`, `ready` and `answer` are not a forwarder's to send.
                    Some(Heard::Frame(_)) => {
                        refuse(&conn);
                        break;
                    }
                    None => break,
                },
                Some(whole) = leaving.recv() => leg.carry(whole).await,
            }
        }
        // Dropping the link closes its flows: nothing more is carried for this forwarder.
        drop(link);
        Ok(())
    }
}
