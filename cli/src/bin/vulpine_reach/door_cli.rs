//! `vulpine-reach door`: what an operator hands a browser.
//!
//! - `door pins`: the running helper's signed door pins, one line of JSON. Public: the hashes of the certificates
//!   the door serves now and next, its port, and the gateway key's signature over them. No address is in it.
//! - `door invite --label NAME [--page URL]`: a link that pairs one browser. It is the page's address with the
//!   door's addresses, the signed pins and a one-use invitation in its fragment, which a browser never sends to
//!   the page's server. Printed once, never logged.
//! - `door link [--page URL]`: the same link without an invitation. It pairs nothing; a paired browser opens it to
//!   learn the door's new certificates or addresses.

use std::process::ExitCode;

use reach_core::door::PinsFile;
use reach_core::door_link::{Link, Relay};
use reach_helper::helper::{poke_door_pins, poke_door_rtc_port};
use reach_helper::pairing::{now_secs, Grants, Role, Store, INVITE_TTL_SECS};

use super::{fail, settings};

pub(crate) async fn pins(store: &Store) -> ExitCode {
    match poke_door_pins(store).await {
        Ok(Some(Ok(json))) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Ok(Some(Err(why))) => fail(1, format!("door pins: {why}")),
        Ok(None) => fail(1, "door pins: no_helper"),
        Err(_) => fail(1, "door pins: socket"),
    }
}

/// `door invite` (with `label`) and `door link` (without). `passkey` mints the invitation for a
/// passkey, whose row asks for user verification at each connect when the value is true.
pub(crate) async fn link(
    store: &Store,
    label: Option<&str>,
    page: Option<&str>,
    passkey: Option<bool>,
) -> ExitCode {
    let settings = match settings() {
        Ok(settings) => settings,
        Err(err) => return fail(2, err),
    };
    let Some(page) = page.map(str::to_string).or(settings.door_page.clone()) else {
        return fail(
            2,
            "door: no page: set [reach] door_page to the page a browser opens, or pass --page URL",
        );
    };
    if page.contains('#') {
        return fail(2, "door: --page is the page's address, without a fragment");
    }
    // A passkey is bound to the page's site, so the page must have one. Said before anything is
    // minted.
    let site = match passkey {
        Some(_) => match reach_core::passkey::Site::of_page(&page) {
            Some(site) => Some(site),
            None => return fail(
                2,
                "door: a passkey needs a page under a name: https://NAME/..., or http://localhost",
            ),
        },
        None => None,
    };
    // The running helper's pins: nothing is minted for a door that is not served.
    let file = match poke_door_pins(store).await {
        Ok(Some(Ok(json))) => match serde_json::from_str::<PinsFile>(&json) {
            Ok(file) => file,
            Err(_) => return fail(1, "door: the helper's pins are unreadable"),
        },
        Ok(Some(Err(why))) => return fail(1, format!("door: {why}")),
        Ok(None) => return fail(1, "door: no_helper"),
        Err(_) => return fail(1, "door: socket"),
    };
    let (Some(pins), Some(signature)) = (file.pins(), reach_core::hex::unhex(&file.signature))
    else {
        return fail(1, "door: the helper's pins are unreadable");
    };
    // Where a browser dials: this host's private LAN addresses as the helper answers on them, then this machine
    // itself, for a browser that runs here.
    let mut hosts: Vec<String> = match reach_helper::direct::poke_addrs(store).await {
        Ok(Some(addrs)) => addrs.iter().map(|addr| addr.ip().to_string()).collect(),
        _ => Vec::new(),
    };
    hosts.dedup();
    hosts.truncate(reach_core::door_link::HOSTS_MAX - 1);
    let lan = hosts.len();
    hosts.push("localhost".to_string());
    let token = match label {
        Some(label) => {
            let minted = match (&site, passkey) {
                (Some(site), Some(verify)) => store.mint_passkey(label, site, verify, now_secs()),
                _ => store.mint_with(
                    label,
                    Role::Client,
                    Grants::for_role(Role::Client),
                    settings.attest.mode,
                    now_secs(),
                ),
            };
            match minted {
                Ok(token) => Some(token.0),
                Err(err) => return fail(1, err),
            }
        }
        None => None,
    };
    // The WebRTC door's port, when the helper serves that door too: a browser with no WebTransport dials it.
    let rtc_port = poke_door_rtc_port(store).await.ok().flatten();
    let link = Link {
        pins,
        signature,
        hosts,
        rtc_port,
        token,
        passkey: passkey.filter(|_| label.is_some()),
        // The relay a browser dials when these hosts do not answer; its WebRTC port only when this
        // helper serves that door for it to pass to.
        relay: settings.door_relay_host.as_ref().map(|host| Relay {
            host: host.clone(),
            port: settings.door_relay_port,
            rtc_port: rtc_port.map(|_| settings.door_relay_rtc_port),
        }),
    };
    let relayed = link.relay.is_some();
    let Some(fragment) = link.fragment() else {
        return fail(1, "door: the link could not be written");
    };
    // Printed once, for the operator to hand over; never logged.
    println!("{page}#{fragment}");
    match label {
        Some(label) => eprintln!(
            "vulpine-reach: one-use door link for {label:?}{}, expires in {} minutes; {lan} LAN address(es) and this machine{}",
            match passkey {
                Some(true) => " (a passkey, verified at each connect)",
                Some(false) => " (a passkey)",
                None => "",
            },
            INVITE_TTL_SECS / 60,
            if relayed { ", and the relay" } else { "" }
        ),
        None => eprintln!(
            "vulpine-reach: door link with no invitation: it pairs nothing; {lan} LAN address(es) and this machine{}",
            if relayed { ", and the relay" } else { "" }
        ),
    }
    ExitCode::SUCCESS
}
