//! `vulpine-reach serve` (the helper) and `beacon` (client side): the
//! two long-running modes that wait for ctrl-c or launchd's SIGTERM.

use std::process::ExitCode;

use iroh::tls::CaTlsConfig;
use iroh::RelayMap;
use reach_helper::custody::{sealer_for, CustodyError, EX_CONFIG};
use reach_helper::helper::{Helper, HelperOptions};
use reach_helper::local;
use reach_helper::pairing::{now_secs, Role, Store};
use reach_helper::presence::{self, Beacon, BeaconPlan, BEAT_INTERVAL};
use reach_helper::relay_pick::{self, Pick, Serving};
use reach_helper::settings::KeyCustody;
use reach_helper::EndpointPlan;

use super::{allowlist_cli, fail, settings};

pub(crate) async fn serve(store: Store) -> ExitCode {
    let mut settings = match settings() {
        Ok(settings) => settings,
        Err(err) => return fail(2, err),
    };
    settings.resolve_ws_target(store.dir(), None);
    if !settings.enabled {
        eprintln!("vulpine-reach: reach is off ([reach] enabled is not true); not serving");
        return ExitCode::SUCCESS;
    }
    if settings.relay_url.is_none() && !settings.same_host {
        return fail(2, "[reach] helper_relay_url is not set; not serving");
    }
    // The sealed key, unsealed once into memory; any failure is exit 78, never a plain-file fallback.
    let key = match settings.custody {
        KeyCustody::Sealed => {
            let sealer = sealer_for(settings.sealer, &settings, &store);
            match store.unseal(sealer.as_ref()) {
                Ok(key) => key,
                Err(err) => return fail(EX_CONFIG, err),
            }
        }
        KeyCustody::File => {
            eprintln!(
                "vulpine-reach: key_custody = \"file\": serving from a plain key (the rollback)"
            );
            // A sealed key with no plain file is refused (78), never replaced by a fresh one.
            match store.file_custody_key("key_custody") {
                Ok(key) => key,
                Err(err @ CustodyError::SealedUnderFile { .. }) => return fail(EX_CONFIG, err),
                Err(err) => return fail(2, err),
            }
        }
    };
    // Ours when it answers, else iroh's public relays (`helper_relay_fallback`); with
    // `same_host` and no relay, this host alone (no relay, no IP transport).
    let fallback = settings.relay_fallback.then(relay_pick::public_relays);
    let picked = relay_pick::pick(
        settings.relay_url.clone(),
        fallback,
        settings.same_host,
        CaTlsConfig::default(),
        &key,
        relay_pick::PROBE_WAIT,
    )
    .await;
    let Pick { plan, serving } = match picked {
        Ok(pick) => pick,
        Err(err) => return fail(2, err),
    };
    if serving == Serving::Public {
        eprintln!("vulpine-reach: our relay did not answer; serving through iroh's public relays");
    }
    let store_dir = store.dir().to_path_buf();
    // Back to ours once it answers again: exit 75, launchd starts the helper again (KeepAlive on a failed exit).
    let back_to_ours = match (serving, settings.relay_url.clone()) {
        (Serving::Public, Some(ours)) => Some(tokio::spawn(relay_pick::watch_ours(
            ours,
            CaTlsConfig::default(),
            key.clone(),
            relay_pick::RECHECK,
        ))),
        _ => None,
    };
    let served = 1
        + usize::from(settings.targets.ws.is_some() || settings.targets.ws_socket.is_some())
        + usize::from(settings.targets.relay.is_some() || settings.relay_command.is_some())
        + usize::from(!settings.targets.services.is_empty())
        + usize::from(settings.delegations.enabled)
        + usize::from(settings.voice)
        + 2 * usize::from(settings.hop)
        + usize::from(settings.door_relay)
        + usize::from(settings.mcp.enabled)
        + usize::from(settings.blobs.enabled);
    let same_host = settings.same_host.then(|| local::helper_socket(&store));
    let attest = settings.attest.clone();
    let mut options = HelperOptions {
        targets: settings.targets,
        policy: settings.attest,
        delegations: settings.delegations,
        presence: settings.presence,
        same_host,
        voice: settings.voice,
        relay_command: settings.relay_command,
        port: settings.port,
        hop: settings.hop,
        ..HelperOptions::default()
    };
    // Unserved (the default, the rollback), vulpine/door/1 is refused at the handshake.
    let door_hub = settings
        .door_relay
        .then(|| reach_helper::door_relay::serve(&mut options));
    let spawned = Helper::spawn_blobs(store, key, plan, options, settings.mcp, settings.blobs);
    let helper = match spawned.await {
        Ok(helper) => helper,
        Err(err) => return fail(2, err),
    };
    // The helper's DNS-SD record, only when `discovery` lists it. A refusal is said once and the helper
    // serves on: being found is a convenience, never a condition.
    let advertised = if settings.discovery.contains(&reach_helper::discover::DNSSD) {
        match reach_helper::discover::advertise(
            helper.endpoint(),
            reach_helper::discover::Interface::Any,
        ) {
            Ok(held) => Some(held),
            Err(err) => {
                eprintln!("vulpine-reach: discovery: not advertised: {err}");
                None
            }
        }
    } else {
        None
    };
    // The doors a browser dials, only those `doors` lists. A port that cannot be bound is said
    // once and the helper serves on with no door; a build that has no door cannot honour the key at all, and says so.
    #[cfg(feature = "door")]
    let door = if !settings.doors.is_empty() {
        let listen = reach_helper::door::Listen::every_interface(
            &settings.doors,
            settings.door_port,
            settings.door_rtc_port,
        );
        match reach_helper::door::Doors::start(&helper, door_hub.as_ref(), &listen) {
            Ok(door) => Some(door),
            Err(err) => {
                eprintln!("vulpine-reach: door: not served: {err}");
                None
            }
        }
    } else {
        None
    };
    // Without the doors the hub has nothing to tell; the relay door's handler keeps its own clone.
    #[cfg(not(feature = "door"))]
    drop(door_hub);
    #[cfg(feature = "door")]
    let door_pins = door.as_ref().map(reach_helper::door::Doors::control);
    #[cfg(not(feature = "door"))]
    let door_pins = if settings.doors.is_empty() {
        None
    } else {
        return fail(
            2,
            "[reach] doors: this vulpine-reach was built without the door (build it with --features door)",
        );
    };
    let control = match helper.serve_control_with(settings.wake_sign, door_pins) {
        Ok(control) => control,
        Err(err) => return fail(2, format!("control socket: {err}")),
    };
    // Which relay serves, for the doctor's words, and the public relay the helper homes on, for `invite`.
    let home = match serving {
        Serving::Public => relay_pick::public_home(helper.endpoint(), relay_pick::PROBE_WAIT).await,
        _ => None,
    };
    if let Err(err) = relay_pick::write_serving(&store_dir, serving, home.as_ref(), now_secs()) {
        eprintln!("vulpine-reach: {}: {err}", relay_pick::SERVING_FILE);
    }
    // The relay allow-list sync, only when `relay_allowlist` names a sink (off: the list is kept by hand).
    let allowlist = allowlist_cli::spawn_sync(
        helper.gate().store().clone(),
        helper.endpoint().id(),
        settings.relay_allowlist,
    );
    // The relay's access answerer, only when `relay_access_listen` and `relay_access_from` are set.
    let relay_access = match settings.relay_access {
        Some((listen, from)) => match tokio::net::TcpListener::bind(listen).await {
            Ok(listener) => {
                let answerer = reach_helper::relay_access::Answerer::new(
                    helper.gate().store().clone(),
                    attest,
                    helper.endpoint().id(),
                    from,
                );
                Some(tokio::spawn(answerer.serve(listener)))
            }
            Err(err) => return fail(2, format!("[reach] relay_access_listen: {err}")),
        },
        None => None,
    };
    // The brain link, only when `helper_brain` names its loopback port (unset: off, the gateway spawns pi locally).
    let brain_link = match settings.brain_link {
        Some(addr) => match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => Some(helper.serve_brain(listener)),
            Err(err) => return fail(2, format!("[reach] helper_brain: {err}")),
        },
        None => None,
    };
    eprintln!(
        "vulpine-reach: serving {served} protocol(s), pairing included{}{}{}{}",
        if settings.same_host {
            "; the same-host socket is on"
        } else {
            ""
        },
        if brain_link.is_some() {
            "; the brain link is on"
        } else {
            ""
        },
        if settings.presence {
            "; presence is on"
        } else {
            ""
        },
        if settings.voice { "; voice is on" } else { "" }
    );
    // Said once at start, by label. Those devices are refused until this build is rolled forward.
    if let Ok(skipped) = helper.gate().store().skipped() {
        if !skipped.is_empty() {
            eprintln!(
                "vulpine-reach: paired list: {} row(s) this build cannot read are skipped: {}",
                skipped.len(),
                skipped.join(", ")
            );
        }
    }
    if advertised.is_some() {
        eprintln!("vulpine-reach: discovery: advertised on the local network (dnssd)");
    }
    if settings.hop {
        eprintln!(
            "vulpine-reach: hop: serving (a paired forwarder may carry the clients its row names)"
        );
    }
    #[cfg(feature = "door")]
    if door.is_some() {
        eprintln!("vulpine-reach: door: serving {}", settings.doors.join(", "));
    }
    // Said with what it reaches, since a relay with no home door to hand packets to carries nothing.
    if settings.door_relay {
        #[cfg(feature = "door")]
        let reaches = door.is_some();
        #[cfg(not(feature = "door"))]
        let reaches = false;
        eprintln!(
            "vulpine-reach: door relay: serving (a paired relay may pass browsers to the doors){}",
            if reaches {
                ""
            } else {
                "; no door is served here, so nothing is carried"
            }
        );
    }
    // launchd stops the job with SIGTERM (bootout); both it and ctrl-c shut down cleanly with exit 0.
    // A helper on the public relays also stops when ours answers again, with exit 75 so launchd restarts it.
    let ours_again = async move {
        match back_to_ours {
            Some(watch) => watch.await.is_ok(),
            None => std::future::pending().await,
        }
    };
    let mut code = ExitCode::SUCCESS;
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _stop = tokio::signal::ctrl_c() => {}
                _term = term.recv() => {}
                back = ours_again => if back {
                    eprintln!("vulpine-reach: our relay answers again; restarting on it");
                    code = ExitCode::from(relay_pick::EX_TEMPFAIL);
                },
            }
        }
        Err(_) => {
            let _stop = tokio::signal::ctrl_c().await;
        }
    }
    drop(advertised);
    #[cfg(feature = "door")]
    if let Some(door) = door {
        door.shutdown();
    }
    control.abort();
    if let Some(access) = relay_access {
        access.abort();
    }
    if let Some(sync) = allowlist {
        sync.abort();
    }
    if let Some(link) = brain_link {
        link.abort();
    }
    helper.shutdown().await;
    eprintln!("vulpine-reach: stopped");
    code
}

/// Client side: beat to the paired gateway every 15 s until stopped. Only with `[reach] presence = true`.
pub(crate) async fn beacon(store: &Store) -> ExitCode {
    let settings = match settings() {
        Ok(settings) => settings,
        Err(err) => return fail(2, err),
    };
    if !settings.presence {
        eprintln!("vulpine-reach: presence is off ([reach] presence is not true); not beating");
        return ExitCode::SUCCESS;
    }
    let (label, gateway) = match store.gateway() {
        Ok(Some(paired)) => paired,
        Ok(None) => {
            return fail(
                2,
                "not paired with a gateway: run `vulpine-reach pair -` first",
            )
        }
        Err(err) => return fail(2, err),
    };
    let Some(relay) = gateway.relay_urls().next().cloned() else {
        return fail(2, "the saved gateway names no relay; pair again");
    };
    // With `[reach] hold = true` the folder's holder beats on its endpoint and this process
    // binds none. With no holder to be had it goes on below, as it did before.
    if settings.hold {
        if let Some(code) = super::hold_cli::beat_held(store, &label).await {
            return code;
        }
    }
    let key = match store.secret_key() {
        Ok(key) => key,
        Err(err) => return fail(2, err),
    };
    let plan = EndpointPlan {
        relays: RelayMap::from_iter([relay]),
        ca: CaTlsConfig::default(),
        relay_only: false,
        alpns: Vec::new(),
    };
    let (endpoint, link) = match presence::bind_client(plan, key, gateway.id).await {
        Ok(bound) => bound,
        Err(err) => return fail(2, err),
    };
    let plan = BeaconPlan {
        gateway,
        label: label.clone(),
        role: Role::Client,
        interval: BEAT_INTERVAL,
    };
    let beacon = match Beacon::spawn(&endpoint, link, plan) {
        Ok(beacon) => beacon,
        Err(err) => return fail(2, err),
    };
    eprintln!(
        "vulpine-reach: beating as {label} every {} s; ctrl-c stops",
        BEAT_INTERVAL.as_secs()
    );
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
    let sent = beacon.sent();
    beacon.shutdown().await;
    endpoint.close().await;
    eprintln!("vulpine-reach: stopped after {sent} beat(s)");
    ExitCode::SUCCESS
}
