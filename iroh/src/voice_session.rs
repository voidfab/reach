//! The client's side of one `vulpine/voice/1` session: [`VoiceSession`], its dial over iroh and its start on any
//! reach session. A child of [`super`] (`voice.rs`), split out to keep that file under the length cap.

use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use iroh::endpoint::{ConnectOptions, Connection};
use iroh::{Endpoint, EndpointAddr};
use reach_core::session::{RecvPipe, SendPipe, Session};
use tokio::sync::Mutex;

use super::{
    hello_wait, read_control, recv_frame, send_frame, write_control, Accept, Answer, Header, Hello,
    VoiceError, DONE, HELLO_TIMEOUT, VOICE_ALPN,
};

/// A control stream's two halves.
pub type ControlHalves = (Box<dyn SendPipe>, Box<dyn RecvPipe>);

struct Control {
    send: Mutex<Box<dyn SendPipe>>,
    recv: Mutex<Box<dyn RecvPipe>>,
}

/// The client's side of one `vulpine/voice/1` session: the reach session it rides (any carrier's), its
/// control stream and the helper's accept. Cloning shares the session (one task may receive frames while another
/// sends).
#[derive(Clone)]
pub struct VoiceSession {
    conn: Arc<dyn Session>,
    control: Arc<Control>,
    accept: Accept,
    /// The iroh connection under `conn` when this session dialed one (the phone reads the address its hello
    /// was answered from); None on another carrier.
    iroh: Option<Connection>,
}

impl fmt::Debug for VoiceSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VoiceSession")
            .field("accept", &self.accept)
            .finish_non_exhaustive()
    }
}

impl VoiceSession {
    /// Dial `addr` on `vulpine/voice/1`, open the control stream, send `hello` (with this connection's datagram limit)
    /// and read the answer. A refusal closes the connection and returns [`VoiceError::Refused`].
    pub async fn dial(
        endpoint: &Endpoint,
        addr: EndpointAddr,
        hello: &Hello,
    ) -> Result<Self, VoiceError> {
        Self::dial_with(endpoint, addr, hello, ConnectOptions::new()).await
    }

    /// [`VoiceSession::dial`] with the connection's own options (a test dials with datagrams off, the stream start).
    pub async fn dial_with(
        endpoint: &Endpoint,
        addr: EndpointAddr,
        hello: &Hello,
        options: ConnectOptions,
    ) -> Result<Self, VoiceError> {
        Self::dial_inner(endpoint, addr, hello, options, &|_| {}).await
    }

    /// [`VoiceSession::dial`] that tells `mark` each step it passes: `connected` once the QUIC
    /// connection is up, `hello_sent` once the hello is written and the helper's answer is awaited. A caller whose
    /// own deadline cuts the dial then knows whether the transport or the helper held it. Closed words only.
    pub async fn dial_marked(
        endpoint: &Endpoint,
        addr: EndpointAddr,
        hello: &Hello,
        mark: &(dyn Fn(&'static str) + Sync),
    ) -> Result<Self, VoiceError> {
        Self::dial_inner(endpoint, addr, hello, ConnectOptions::new(), mark).await
    }

    async fn dial_inner(
        endpoint: &Endpoint,
        addr: EndpointAddr,
        hello: &Hello,
        options: ConnectOptions,
        mark: &(dyn Fn(&'static str) + Sync),
    ) -> Result<Self, VoiceError> {
        let conn = endpoint
            .connect_with_opts(addr, VOICE_ALPN, options)
            .await
            .map_err(|err| VoiceError::Connect(format!("connect: {err}")))?
            .await
            .map_err(|err| VoiceError::Connect(format!("connect: {err}")))?;
        mark("connected");
        tracing::info!(target: "reach::voice", "dial connected {}", crate::conn_note::conn_note(&conn));
        let session: Arc<dyn Session> = Arc::new(crate::session::IrohSession::new(conn));
        Self::start(session, hello, mark).await
    }

    /// Start a voice session on `conn`, a reach session for `vulpine/voice/1` on any carrier: open the control
    /// stream, send `hello` (with the session's datagram limit, 0 for a carrier with none) and read the answer. A
    /// refusal closes the session and returns [`VoiceError::Refused`].
    pub async fn open(conn: Arc<dyn Session>, hello: &Hello) -> Result<Self, VoiceError> {
        Self::start(conn, hello, &|_| {}).await
    }

    /// [`VoiceSession::open`] that tells `mark` when the hello is written and the helper's answer is awaited
    /// (`hello_sent`).
    pub async fn open_marked(
        conn: Arc<dyn Session>,
        hello: &Hello,
        mark: &(dyn Fn(&'static str) + Sync),
    ) -> Result<Self, VoiceError> {
        Self::start(conn, hello, mark).await
    }

    /// The hello exchange on `conn`. When `conn` is this adapter's session, the iroh connection under it is watched:
    /// its counters let the wait give a deaf dial up early ([`hello_wait`]), however the session was opened
    /// (a client opens it through `reach_client::connect`). A session on another carrier waits the
    /// whole [`HELLO_TIMEOUT`].
    async fn start(
        conn: Arc<dyn Session>,
        hello: &Hello,
        mark: &(dyn Fn(&'static str) + Sync),
    ) -> Result<Self, VoiceError> {
        let watched = crate::client::connection_of(conn.as_ref()).cloned();
        let watched = watched.as_ref();
        let pipe = conn
            .open_bi()
            .await
            .map_err(|err| VoiceError::Connect(format!("control stream: {}", err.detail)))?;
        let (mut send, mut recv) = (pipe.send, pipe.recv);
        let mut hello = hello.clone();
        hello.max_datagram = conn
            .caps()
            .datagram_max
            .map_or(0, |max| u32::try_from(max).unwrap_or(u32::MAX));
        let hello = serde_json::to_vec(&hello).map_err(|_| VoiceError::Protocol("hello"))?;
        write_control(&mut *send, &hello).await?;
        mark("hello_sent");
        let answered = match watched {
            Some(raw) => hello_wait::answer(raw, &mut *recv).await,
            None => match tokio::time::timeout(HELLO_TIMEOUT, read_control(&mut *recv)).await {
                Ok(Ok(Some(answer))) => Ok(answer),
                Ok(Err(err)) => Err(err),
                Ok(Ok(None)) | Err(_) => Err(VoiceError::Protocol("no answer to the hello")),
            },
        };
        let answer = match answered {
            Ok(answer) => answer,
            Err(err) => {
                // A session given up at the hello is closed here, so the helper's half ends with it.
                conn.close(DONE, b"hello");
                return Err(err);
            }
        };
        match Answer::parse(&answer)? {
            Answer::Accept(accept) => Ok(VoiceSession {
                conn,
                control: Arc::new(Control {
                    send: Mutex::new(send),
                    recv: Mutex::new(recv),
                }),
                accept,
                iroh: watched.cloned(),
            }),
            Answer::Refuse(word) => {
                conn.close(DONE, b"refused");
                Err(VoiceError::Refused(word))
            }
        }
    }

    pub fn accept(&self) -> &Accept {
        &self.accept
    }

    /// The reach session this voice session rides.
    pub fn session(&self) -> &Arc<dyn Session> {
        &self.conn
    }

    /// The iroh connection this session dialed, when it rides one (its kept answering address).
    pub fn connection(&self) -> Option<&Connection> {
        self.iroh.as_ref()
    }

    /// The path the session is on now.
    pub fn path(&self) -> crate::PathReport {
        self.conn.path()
    }

    /// Split the session into its reach session and its control stream's halves (the client relay owns them directly).
    pub fn into_parts(self) -> (Arc<dyn Session>, Accept, Option<ControlHalves>) {
        let VoiceSession {
            conn,
            control,
            accept,
            iroh: _,
        } = self;
        let halves = Arc::try_unwrap(control)
            .ok()
            .map(|c| (c.send.into_inner(), c.recv.into_inner()));
        (conn, accept, halves)
    }

    /// Send one frame as a datagram.
    pub fn send(&self, header: &Header, packet: &[u8]) -> Result<(), VoiceError> {
        send_frame(self.conn.as_ref(), header, packet)
    }

    /// The next frame from the helper (unfenced: the caller's [`super::Fence`] decides).
    pub async fn recv(&self) -> Result<(Header, Bytes), VoiceError> {
        recv_frame(self.conn.as_ref()).await
    }

    /// Write one protocol v5 JSON frame on the control stream.
    pub async fn write_control(&self, frame: &[u8]) -> Result<(), VoiceError> {
        write_control(&mut **self.control.send.lock().await, frame).await
    }

    /// Read the next control frame; None once the helper finished the stream.
    pub async fn read_control(&self) -> Result<Option<Vec<u8>>, VoiceError> {
        read_control(&mut **self.control.recv.lock().await).await
    }

    /// End the session.
    pub fn close(&self) {
        self.conn.close(DONE, b"done");
    }
}
