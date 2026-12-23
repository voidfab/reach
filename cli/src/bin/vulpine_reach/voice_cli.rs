//! `vulpine-reach voice relay`, the client machine's
//! media leg for ONE loopback WebSocket session. The relay (`vulpine-relay`, `[reach] voice_command`) runs it per
//! connection to the gateway's ws port, with that connection's bytes on stdin and stdout.
//!
//! It dials `vulpine/voice/1` first. Accepted: one `voice_ready carrier=voice media=<datagram|stream>` line on stderr,
//! then the session runs through `reach_helper::voice::client::relay` (Opus both ways, the downlink jitter buffer, the
//! media-stream fallback), and its `media_mode` and `voice_media` rows go to stderr. Refused, or the dial failed: it
//! falls back inside the same dial to `vulpine/ws/1` (the WebSocket bytes over one stream, as today) with one
//! `voice_ready carrier=ws` line. Neither: exit 1 with no ready line, and the relay carries the connection over its own
//! route (the ssh hop). `[reach] voice = false`, or a build without the `voice` feature, asks for ws/1 only (the
//! rollback). Only labels, words and counts are written: never a key, an address or audio.

use std::process::ExitCode;
use std::time::Duration;

use iroh::endpoint::Endpoint;
use reach_helper::forward::carry;
use reach_helper::pairing::Store;
use reach_helper::{IrohRoute, Proto};

use super::{client_endpoint, fail, settings};

/// `vulpine-reach voice relay`.
pub(crate) async fn voice_relay(store: &Store) -> ExitCode {
    let (voice, hold) = match settings() {
        Ok(settings) => (settings.voice, settings.hold),
        Err(err) => return fail(2, err),
    };
    // With `[reach] hold = true` the folder's holder runs the session on its endpoint and
    // this process binds none. With no holder to be had it goes on below, as it did before.
    if hold {
        if let Some(code) = super::hold_cli::voice_held(store, voice).await {
            std::process::exit(code);
        }
    }
    let (endpoint, gateway) = match client_endpoint(store).await {
        Ok(pair) => pair,
        Err(err) => return fail(2, err),
    };
    #[cfg(feature = "voice")]
    if voice {
        match voice_session(&endpoint, gateway.clone()).await {
            Ok(code) => return finish(&endpoint, code).await,
            Err(why) => eprintln!("vulpine-reach: voice: {why}; falling back to vulpine/ws/1"),
        }
    }
    #[cfg(not(feature = "voice"))]
    if voice {
        eprintln!(
            "vulpine-reach: voice: this build has no voice codec; falling back to vulpine/ws/1"
        );
    }
    let route = IrohRoute::new(endpoint.clone(), gateway);
    let pipe = match route.open(Proto::Ws).await {
        Ok(pipe) => pipe,
        Err(err) => {
            eprintln!("vulpine-reach: voice relay: no ws/1 either: {err}");
            return finish(&endpoint, 1).await;
        }
    };
    eprintln!("voice_ready carrier=ws");
    let code = match carry(pipe, tokio::io::stdin(), tokio::io::stdout()).await {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("vulpine-reach: voice relay: {err}");
            1
        }
    };
    finish(&endpoint, code).await
}

async fn finish(endpoint: &Endpoint, code: u8) -> ExitCode {
    let _closed = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    ExitCode::from(code)
}

/// The voice/1 session, or why there is none (the caller falls back to ws/1).
#[cfg(feature = "voice")]
async fn voice_session(endpoint: &Endpoint, gateway: iroh::EndpointAddr) -> Result<u8, String> {
    use reach_helper::voice::client::{relay, Inject, RelayOptions};
    use reach_helper::voice::jitter::Depths;
    use reach_helper::voice::{Hello, Media, VoiceSession};

    let session = VoiceSession::dial(endpoint, gateway, &Hello::default())
        .await
        .map_err(|err| err.to_string())?;
    let path = session.path();
    let media = match session.accept().media {
        Media::Datagram => "datagram",
        Media::Stream => "stream",
    };
    eprintln!("voice_ready carrier=voice media={media}");
    let options = RelayOptions {
        depths: Depths::for_via(path.via),
        inject: Inject::default(),
    };
    let io = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    match relay(io, session, path.via, options, |row| eprintln!("{row}")).await {
        Ok(report) => {
            eprintln!("{}", report.voice_media_row());
            Ok(0)
        }
        Err(err) => {
            // The session was accepted and the loopback bytes are consumed: no fallback from here (lost).
            eprintln!("vulpine-reach: voice relay: {err}");
            eprintln!(
                "voice_media route=iroh via={} mode=lost",
                path.via.unwrap_or("none")
            );
            Ok(1)
        }
    }
}
