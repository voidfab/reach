//! Which relay the helper homes on: OUR relay (`[reach] helper_relay_url`, the
//! operator's own relay server), and iroh's public relays when ours does not answer at start
//! (`helper_relay_fallback = "public"`, which a gateway app's Reach step can write; `"none"`, the default, keeps
//! today's behavior). A relay only ever carries
//! ciphertext: a pairing's QUIC session is end to end between the two keys, whichever relay forwards its packets.
//!
//! - [`pick`] probes ours with the helper's own key (our relay admits only listed keys, so "answers" means "serves this
//!   helper"), and returns the endpoint plan with the relay that serves and a [`Serving`] word.
//! - [`write_serving`] leaves that word in `<state>/reach/serving.json` (0600, a word and a time: never a URL or a key)
//!   so the gateway's doctor says in plain words which relay serves (`reach:relay`).
//! - While the helper serves on the public relays, [`watch_ours`] re-probes ours every [`RECHECK`] and returns once ours
//!   answers again; `serve` then exits [`EX_TEMPFAIL`] and launchd starts it again on ours (KeepAlive restarts a failed
//!   exit). Devices paired during the outage keep their direct paths; their relay path needs a new pairing.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::{RelayMap, RelayUrl, SecretKey};

use crate::EndpointPlan;

/// How long ours has to answer at start before the helper homes on the public relays.
pub const PROBE_WAIT: Duration = Duration::from_secs(8);
/// How often a helper on the public relays asks whether ours answers again.
pub const RECHECK: Duration = Duration::from_secs(120);
/// `serve`'s exit when ours answers again (sysexits EX_TEMPFAIL): launchd restarts it, and it homes on ours.
pub const EX_TEMPFAIL: u8 = 75;
/// The status file beside the helper's store.
pub const SERVING_FILE: &str = "serving.json";

/// Which relay serves the helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Serving {
    /// Our relay (`helper_relay_url`).
    Ours,
    /// iroh's public relays: ours did not answer at start.
    Public,
    /// No relay at all: `same_host` with no `helper_relay_url` (this Mac's own clients only).
    ThisMac,
}

impl Serving {
    pub fn word(self) -> &'static str {
        match self {
            Serving::Ours => "ours",
            Serving::Public => "public",
            Serving::ThisMac => "this-mac",
        }
    }

    pub fn from_word(word: &str) -> Option<Self> {
        [Serving::Ours, Serving::Public, Serving::ThisMac]
            .into_iter()
            .find(|s| s.word() == word)
    }
}

/// The plan the helper binds with and the relay it names.
pub struct Pick {
    pub plan: EndpointPlan,
    pub serving: Serving,
}

/// The relays the helper may fall back on: iroh's public ones (n0's four regions).
pub fn public_relays() -> RelayMap {
    iroh::defaults::prod::default_relay_map()
}

fn plan(relays: RelayMap, ca: CaTlsConfig, relay_only: bool) -> EndpointPlan {
    EndpointPlan {
        relays,
        ca,
        relay_only,
        alpns: Vec::new(),
    }
}

/// Whether `relay` accepts `key` within `wait`: a relay-only endpoint with that key, closed after.
pub async fn relay_answers(
    relay: &RelayUrl,
    ca: &CaTlsConfig,
    key: &SecretKey,
    wait: Duration,
) -> bool {
    let probe = plan(RelayMap::from_iter([relay.clone()]), ca.clone(), true);
    let Ok(endpoint) = crate::bind_with_key(probe, key.clone()).await else {
        return false;
    };
    let answered = tokio::time::timeout(wait, endpoint.online()).await.is_ok();
    let _closed = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    answered
}

/// The helper's plan: ours when it answers within `wait`; else `fallback` (iroh's public relays in `serve`; a test's
/// loopback relay) when there is one; else ours anyway (`helper_relay_fallback = "none"`: today's behavior). With no
/// relay named, `same_host` serves this Mac alone and anything else is refused.
pub async fn pick(
    ours: Option<RelayUrl>,
    fallback: Option<RelayMap>,
    same_host: bool,
    ca: CaTlsConfig,
    key: &SecretKey,
    wait: Duration,
) -> Result<Pick, &'static str> {
    let Some(ours) = ours else {
        if same_host {
            return Ok(Pick {
                plan: plan(RelayMap::empty(), ca, true),
                serving: Serving::ThisMac,
            });
        }
        return Err("[reach] helper_relay_url is not set; not serving");
    };
    if let Some(public) = fallback {
        if !relay_answers(&ours, &ca, key, wait).await {
            return Ok(Pick {
                plan: plan(public, ca, false),
                serving: Serving::Public,
            });
        }
    }
    Ok(Pick {
        plan: plan(RelayMap::from_iter([ours]), ca, false),
        serving: Serving::Ours,
    })
}

/// Returns once `ours` answers `key` again, asking every `every`.
pub async fn watch_ours(ours: RelayUrl, ca: CaTlsConfig, key: SecretKey, every: Duration) {
    loop {
        tokio::time::sleep(every).await;
        if relay_answers(&ours, &ca, &key, PROBE_WAIT).await {
            return;
        }
    }
}

/// The public relay the helper homes on, once its endpoint is online (iroh picks the nearest of the four).
pub async fn public_home(endpoint: &iroh::Endpoint, wait: Duration) -> Option<RelayUrl> {
    use n0_watcher::Watcher;
    let _online = tokio::time::timeout(wait, endpoint.online()).await;
    let statuses = endpoint.home_relay_status().get();
    statuses
        .iter()
        .find(|status| status.is_connected())
        .map(|status| status.url().clone())
}

/// Write `serving` (and the time) to `<dir>/serving.json`, 0600, replacing the old file. `home` is the public relay the
/// helper homes on while it serves there, so `invite` names that relay; ours is never written (it is the config's).
pub fn write_serving(
    dir: &Path,
    serving: Serving,
    home: Option<&RelayUrl>,
    now_secs: u64,
) -> std::io::Result<()> {
    let path = dir.join(SERVING_FILE);
    let next = dir.join(format!("{SERVING_FILE}.next"));
    let _gone = std::fs::remove_file(&next);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&next)?;
    let mut value = serde_json::json!({ "relay": serving.word(), "since": now_secs });
    if let (Serving::Public, Some(home)) = (serving, home) {
        value["home"] = serde_json::Value::String(home.to_string());
    }
    file.write_all(format!("{value}\n").as_bytes())?;
    file.sync_all()?;
    std::fs::rename(next, path)
}

fn serving_json(dir: &Path) -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(dir.join(SERVING_FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

/// The word `serving.json` holds, when the file is there and readable.
pub fn read_serving(dir: &Path) -> Option<Serving> {
    Serving::from_word(serving_json(dir)?.get("relay")?.as_str()?)
}

/// The relay an invitation names: the public home relay while the helper serves there, else the config's (ours).
pub fn invitation_relay(dir: &Path, configured: Option<RelayUrl>) -> Option<RelayUrl> {
    let value = serving_json(dir);
    let public = value
        .as_ref()
        .filter(|v| v.get("relay").and_then(|r| r.as_str()) == Some(Serving::Public.word()))
        .and_then(|v| v.get("home")?.as_str()?.parse().ok());
    public.or(configured)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_round_trip_and_ours_is_never_written() {
        for serving in [Serving::Ours, Serving::Public, Serving::ThisMac] {
            assert_eq!(Serving::from_word(serving.word()), Some(serving));
        }
        let dir = std::path::PathBuf::from(".t").join(format!("serving-{}", std::process::id()));
        let _gone = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ours: RelayUrl = "https://ours.example".parse().unwrap();
        let public: RelayUrl = "https://public.example".parse().unwrap();
        assert_eq!(read_serving(&dir), None);
        assert_eq!(
            invitation_relay(&dir, Some(ours.clone())),
            Some(ours.clone())
        );
        write_serving(&dir, Serving::Ours, Some(&ours), 8).unwrap();
        assert_eq!(read_serving(&dir), Some(Serving::Ours));
        let text = std::fs::read_to_string(dir.join(SERVING_FILE)).unwrap();
        assert!(!text.contains("http"), "{text}");
        write_serving(&dir, Serving::Public, Some(&public), 9).unwrap();
        assert_eq!(read_serving(&dir), Some(Serving::Public));
        assert_eq!(invitation_relay(&dir, Some(ours.clone())), Some(public));
        write_serving(&dir, Serving::Ours, None, 10).unwrap();
        assert_eq!(invitation_relay(&dir, Some(ours.clone())), Some(ours));
        let _gone = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_public_relays_are_irohs_own_list() {
        assert_eq!(public_relays().len(), 4);
    }
}
