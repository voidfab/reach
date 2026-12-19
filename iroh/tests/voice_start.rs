//! `[reach] voice = true` on a build or a config that cannot carry it fails the helper's start
//! instead of serving a dead `vulpine/voice/1`. The check runs before anything binds, so no relay or network is used.

use std::path::PathBuf;

use iroh::tls::CaTlsConfig;
use iroh::RelayMap;
use reach_iroh::helper::{Helper, HelperOptions, Targets};
use reach_iroh::pairing::Store;
use reach_iroh::EndpointPlan;

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("vs{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn start(name: &str, ws: Option<std::net::SocketAddr>) -> String {
    let store = Store::open(&scratch(name)).unwrap();
    let key = store.secret_key().unwrap();
    let plan = EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns: Vec::new(),
    };
    let options = HelperOptions {
        targets: Targets {
            ws,
            ..Targets::default()
        },
        voice: true,
        ..HelperOptions::default()
    };
    match Helper::spawn_opts(store, key, plan, options).await {
        Ok(helper) => {
            helper.shutdown().await;
            panic!("voice = true started");
        }
        Err(err) => err.to_string(),
    }
}

/// With the codec built in, voice still needs the gateway's loopback ws port to bridge to.
#[cfg(feature = "voice")]
#[tokio::test]
async fn voice_without_helper_ws_refuses_to_start() {
    let err = start("nows", None).await;
    assert!(err.contains("set helper_ws"), "{err}");
}

/// A build without the `voice` feature has no codec, so it refuses `voice = true` whatever the config says.
#[cfg(not(feature = "voice"))]
#[tokio::test]
async fn voice_on_a_build_without_the_voice_feature_refuses_to_start() {
    let err = start("nocodec", Some(([127, 0, 0, 1], 9).into())).await;
    assert!(err.contains("--features voice"), "{err}");
}
