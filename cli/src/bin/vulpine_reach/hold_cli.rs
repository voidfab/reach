//! `vulpine-reach hold` and the held half of `open`.
//!
//! `hold` is the holder: one process owns this folder's key and its endpoint, and serves streams to the other
//! `vulpine-reach` processes over the folder's socket (`reach_helper::hold`). It ends after a minute with no stream,
//! and when the pairing changes. With `[reach] hold = true`, `open` asks the holder for its stream and binds no
//! endpoint; the first `open` starts the holder. With no holder to be had, `open` goes on as it did before.
//! `proxy` is `open` on `tcp:SERVICE`, and `forward` hands each local connection to the holder.
//! `probe` is one `ws` stream asked of the holder and ended at once.
//! `voice relay`, `beacon` and `blobs fetch` ask the holder to run their work on its endpoint.

use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use reach_helper::hold::{self, HoldError, Report, Riders, IDLE_END};
use reach_helper::pairing::Store;
use reach_helper::presence::{GatewayLink, BEAT_INTERVAL};
use tokio::net::TcpListener;

use super::fail;

/// How long a starting holder waits for one that is ending to let the folder go.
const CLAIM_WAIT: Duration = Duration::from_secs(1);
/// How long `open` waits for the holder it started to answer.
const START_WAIT: Duration = Duration::from_secs(3);

/// `hold`: serve this folder's key until idle. Exit 0 when another holder already runs, or when this one ended
/// idle or because the pairing changed; exit 2 when this machine is not paired.
pub(crate) async fn hold(store: &Store) -> ExitCode {
    let began = Instant::now();
    let held = loop {
        match hold::claim(store.dir()) {
            Ok(Some(held)) => break held,
            Ok(None) if began.elapsed() < CLAIM_WAIT => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(None) => return ExitCode::SUCCESS,
            Err(err) => return fail(2, format!("hold: {err}")),
        }
    };
    let (endpoint, link) = match holder_endpoint(store).await {
        Ok(pair) => pair,
        Err(err) => return fail(2, err),
    };
    let riders = Riders {
        link: Some(link),
        beat: BEAT_INTERVAL,
    };
    let record = store.clone();
    let paired = move || {
        record
            .gateway()
            .ok()
            .flatten()
            .map(|(_label, gateway)| gateway)
    };
    let serving = hold::serve_riders(
        store.dir(),
        held,
        endpoint.clone(),
        riders,
        paired,
        IDLE_END,
    );
    let served = serving.await;
    let _closed = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    match served {
        Ok(_ended) => ExitCode::SUCCESS,
        Err(err) => fail(1, format!("hold: {err}")),
    }
}

/// The holder's endpoint: this folder's key and the saved gateway's relay, bound with the hooks a beat reports
/// its path through.
async fn holder_endpoint(store: &Store) -> Result<(iroh::Endpoint, GatewayLink), String> {
    let Some((_label, gateway)) = store.gateway().map_err(|err| err.to_string())? else {
        return Err("not paired with a gateway: run `vulpine-reach pair -` first".to_string());
    };
    let plan = super::client_cli::client_plan(&gateway)
        .map_err(|_| "the saved gateway names no relay; pair again")?;
    let key = store.secret_key().map_err(|err| err.to_string())?;
    reach_helper::presence::bind_client(plan, key, gateway.id)
        .await
        .map_err(|err| err.to_string())
}

/// Start a holder for `store`'s folder, in a process group of its own so it outlives this `open`, and wait for
/// its socket to answer.
async fn start(store: &Store) -> bool {
    let (Ok(exe), Some(root)) = (std::env::current_exe(), store.dir().parent()) else {
        return false;
    };
    let spawned = Command::new(exe)
        .arg("--state")
        .arg(root)
        .arg("hold")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn();
    let Ok(mut child) = spawned else {
        return false;
    };
    // Reaped here if it ends while this `open` still runs; otherwise it is the system's.
    std::thread::spawn(move || {
        let _waited = child.wait();
    });
    let socket = store.dir().join(hold::SOCKET);
    let began = Instant::now();
    while began.elapsed() < START_WAIT {
        if tokio::net::UnixStream::connect(&socket).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

/// Whether a holder serves this folder now, starting one when none answers. False when this machine is not paired
/// or no holder could be started.
pub(crate) async fn ready(store: &Store) -> bool {
    if !matches!(store.gateway(), Ok(Some(_))) {
        return false;
    }
    let socket = store.dir().join(hold::SOCKET);
    tokio::net::UnixStream::connect(&socket).await.is_ok() || start(store).await
}

/// `forward` through the holder: each connection `listener` accepts gets a `tcp:SERVICE` stream of its own from
/// the holder. A holder that has ended idle is started again by the next connection. This process binds no
/// endpoint: a connection that finds no holder is closed, and its error goes to stderr.
pub(crate) async fn serve_held(
    store: &Store,
    service: &str,
    listener: TcpListener,
) -> std::io::Result<()> {
    let target: Arc<str> = format!("tcp:{service}").into();
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let (store, target) = (store.clone(), Arc::clone(&target));
        tokio::spawn(async move {
            let _nodelay = tcp.set_nodelay(true);
            let (mut read, mut write) = tcp.into_split();
            let quiet: Report = Arc::new(|_line| {});
            let dir = store.dir();
            let mut carried =
                hold::open(dir, &target, &mut read, &mut write, Arc::clone(&quiet)).await;
            if matches!(carried, Err(HoldError::NoHolder)) && start(&store).await {
                carried = hold::open(dir, &target, &mut read, &mut write, quiet).await;
            }
            if let Err(err) = carried {
                eprintln!("vulpine-reach: forward {target}: {err}");
            }
        });
    }
}

/// One stream on `target` through the holder, between stdin and stdout: the exit code, or None when there is no
/// holder to be had and the caller opens its own stream (nothing has been read from stdin). `said` names the
/// command in an error line (`open ws`, `proxy ssh`).
pub(crate) async fn open_held(store: &Store, target: &str, said: &str) -> Option<i32> {
    // Not paired: the caller says so, with the exit code it always had.
    if !matches!(store.gateway(), Ok(Some(_))) {
        return None;
    }
    let report: Report = Arc::new(|line| eprintln!("{line}"));
    let mut input = tokio::io::stdin();
    let mut output = tokio::io::stdout();
    let mut started = false;
    loop {
        let carried = hold::open(
            store.dir(),
            target,
            &mut input,
            &mut output,
            Arc::clone(&report),
        )
        .await;
        match carried {
            Ok(()) => return Some(0),
            Err(HoldError::NoHolder) if !started => {
                started = true;
                if !start(store).await {
                    return None;
                }
            }
            Err(HoldError::NoHolder) => return None,
            Err(err) => {
                eprintln!("vulpine-reach: {said}: {err}");
                return Some(1);
            }
        }
    }
}

/// How long a probe may take in all.
const PROBE_WAIT: Duration = Duration::from_secs(10);

/// `probe [--json]`: one `ws` stream asked of this folder's holder and ended at once, with
/// nothing sent. It binds no endpoint, so it takes the relay link from no other endpoint of the same key. One line on
/// stdout: `reach_probe ok ms=<n> via=<relay|direct> rtt_ms=<n>`, or `reach_probe failed
/// step=<holder|open|stream|timeout> ms=<n>` with the reason on stderr. `ok` means the holder answered, the gateway's
/// helper admitted this key, and the gateway's port took a connection. Exit 0 ok, 1 failed, 2 when
/// `[reach] hold` is off or this machine is not paired.
pub(crate) async fn probe(store: &Store, json: bool) -> ExitCode {
    match super::settings() {
        Ok(settings) if settings.hold => {}
        Ok(_) => {
            return fail(
                2,
                "probe asks this folder's holder: set hold = true under [reach] first",
            )
        }
        Err(err) => return fail(2, err),
    }
    if !matches!(store.gateway(), Ok(Some(_))) {
        return fail(
            2,
            "not paired with a gateway: run `vulpine-reach pair -` first",
        );
    }
    let path = Arc::new(Mutex::new(None::<String>));
    let seen = Arc::clone(&path);
    let report: Report = Arc::new(move |line| {
        *seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(line.to_string());
    });
    let began = Instant::now();
    let asking = async {
        let mut started = false;
        loop {
            let (mut none, mut sink) = (tokio::io::empty(), tokio::io::sink());
            let opened =
                hold::open(store.dir(), "ws", &mut none, &mut sink, Arc::clone(&report)).await;
            match opened {
                Ok(()) => return Ok(()),
                Err(HoldError::NoHolder) if !started => {
                    started = true;
                    if !start(store).await {
                        return Err(("holder", "no holder could be started".to_string()));
                    }
                }
                Err(HoldError::NoHolder) => {
                    return Err(("holder", "the holder did not answer".to_string()))
                }
                Err(HoldError::Open(why)) => return Err(("open", why)),
                Err(err) => return Err(("stream", err.to_string())),
            }
        }
    };
    let outcome = match tokio::time::timeout(PROBE_WAIT, asking).await {
        Ok(outcome) => outcome,
        Err(_) => Err((
            "timeout",
            format!("no answer in {} s", PROBE_WAIT.as_secs()),
        )),
    };
    let ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
    // The stream's path as the holder told it: `reach_path via=<word> rtt_ms=<n> ...`.
    let told = path.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let fields: Vec<(String, String)> = told
        .as_deref()
        .and_then(|line| line.strip_prefix("reach_path "))
        .map(|rest| {
            rest.split(' ')
                .filter_map(|pair| pair.split_once('='))
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let step = outcome.as_ref().err().map(|(step, _why)| *step);
    if json {
        let mut line = serde_json::Map::new();
        line.insert("ok".into(), step.is_none().into());
        if let Some(step) = step {
            line.insert("step".into(), step.into());
        }
        line.insert("ms".into(), ms.into());
        if step.is_none() {
            for (key, value) in &fields {
                let value = value
                    .parse::<u64>()
                    .map_or_else(|_| value.as_str().into(), serde_json::Value::from);
                line.insert(key.clone(), value);
            }
        }
        println!("{}", serde_json::Value::Object(line));
    } else if let Some(step) = step {
        println!("reach_probe failed step={step} ms={ms}");
    } else {
        let rest: String = fields
            .iter()
            .map(|(key, value)| format!(" {key}={value}"))
            .collect();
        println!("reach_probe ok ms={ms}{rest}");
    }
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err((_step, why)) => fail(1, format!("probe: {why}")),
    }
}

/// `voice relay` through the holder: the exit code, or None when there is no holder to be
/// had and the caller binds its own endpoint (nothing has been read from stdin). The holder dials
/// `vulpine/voice/1` and runs the session; with no voice session to be had, the connection is carried on a `ws`
/// stream the holder opens. The `voice_ready` line and the session's rows go to stderr as they always did.
pub(crate) async fn voice_held(store: &Store, voice: bool) -> Option<i32> {
    if !ready(store).await {
        return None;
    }
    let mut input = tokio::io::stdin();
    let mut output = tokio::io::stdout();
    if voice && cfg!(feature = "voice") {
        let rows: Report = Arc::new(|row| eprintln!("{row}"));
        let said = |words: &str| eprintln!("voice_ready {words}");
        match hold::voice(store.dir(), &mut input, &mut output, said, rows).await {
            Ok(()) => return Some(0),
            Err(HoldError::NoHolder) => return None,
            Err(HoldError::Open(why)) => {
                eprintln!("vulpine-reach: voice: {why}; falling back to vulpine/ws/1");
            }
            Err(err) => {
                eprintln!("vulpine-reach: voice relay: {err}");
                return Some(1);
            }
        }
    } else if voice {
        eprintln!(
            "vulpine-reach: voice: this build has no voice codec; falling back to vulpine/ws/1"
        );
    }
    let quiet: Report = Arc::new(|_line| {});
    let said = || eprintln!("voice_ready carrier=ws");
    match hold::open_then(store.dir(), "ws", &mut input, &mut output, said, quiet).await {
        Ok(()) => Some(0),
        Err(HoldError::NoHolder) => None,
        Err(HoldError::Open(why)) => {
            eprintln!("vulpine-reach: voice relay: no ws/1 either: {why}");
            Some(1)
        }
        Err(err) => {
            eprintln!("vulpine-reach: voice relay: {err}");
            Some(1)
        }
    }
}

/// Ctrl-c, or a terminate signal.
async fn stop_signal() {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _stop = tokio::signal::ctrl_c() => {}
                _term = term.recv() => {}
            }
        }
        Err(_) => {
            let _stop = tokio::signal::ctrl_c().await;
        }
    }
}

/// `beacon` through the holder: the holder beats as `label` until this process is stopped.
/// None when there is no holder to be had, and the caller binds its own endpoint. A holder that goes away under
/// the beacon (the pairing changed) ends it with exit 1.
pub(crate) async fn beat_held(store: &Store, label: &str) -> Option<ExitCode> {
    if !ready(store).await {
        return None;
    }
    let (name, secs) = (label.to_string(), BEAT_INTERVAL.as_secs());
    let started = move || {
        eprintln!(
            "vulpine-reach: beating as {name} every {secs} s through this folder's holder; ctrl-c stops"
        );
    };
    match hold::beat(store.dir(), label, started, stop_signal()).await {
        Ok(sent) => {
            eprintln!("vulpine-reach: stopped after {sent} beat(s)");
            Some(ExitCode::SUCCESS)
        }
        Err(HoldError::NoHolder) => None,
        Err(err) => Some(fail(1, format!("beacon: {err}"))),
    }
}
