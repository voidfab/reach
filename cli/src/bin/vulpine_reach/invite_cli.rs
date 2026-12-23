//! `vulpine-reach invite`: a one-use invitation with its role, grants and delegations, and the running helper's
//! private LAN addresses in a version 2 invitation (`[reach] invite_direct`).

use std::process::ExitCode;

use reach_helper::pairing::{now_secs, Grants, Invitation, Role, Store, INVITE_TTL_SECS};
use reach_helper::settings::{HelperSettings, KeyCustody};

use super::{fail, settings, USAGE};

/// What `invite` was asked for.
pub(crate) struct InviteArgs<'a> {
    label: &'a str,
    role: Role,
    grants: Vec<&'a str>,
    /// What an agent-signer's delegations may open.
    may_delegate: Vec<&'a str>,
}

/// `--label NAME [--role ROLE] [--grant G]... [--may-delegate D]...`.
pub(crate) fn invite_args<'a>(args: &[&'a str]) -> Result<InviteArgs<'a>, String> {
    let mut label = None;
    let mut role = None;
    let mut grants = Vec::new();
    let mut may_delegate = Vec::new();
    let mut at = 0;
    while at < args.len() {
        let value = args.get(at + 1).copied().ok_or(USAGE)?;
        match args[at] {
            "--label" if label.is_none() => label = Some(value),
            "--role" if role.is_none() => role = Some(Role::from_word(value).ok_or(
                "--role is client, brain or agent-signer (a role is never chosen by the client)",
            )?),
            "--grant" => grants.push(value),
            "--may-delegate" => may_delegate.push(value),
            _ => return Err(USAGE.to_string()),
        }
        at += 2;
    }
    Ok(InviteArgs {
        label: label.ok_or(USAGE)?,
        role: role.unwrap_or_default(),
        grants,
        may_delegate,
    })
}

pub(crate) async fn invite(store: &Store, args: &InviteArgs<'_>) -> ExitCode {
    let (label, role) = (args.label, args.role);
    let grants = match Grants::from_words(role, &args.grants)
        .and_then(|grants| grants.delegating(role, &args.may_delegate))
    {
        Ok(grants) => grants,
        Err(err) => return fail(1, err),
    };
    let words = grants.words().join(",");
    let settings = match settings() {
        Ok(settings) => settings,
        Err(err) => return fail(2, err),
    };
    // With `same_host` on, an invitation with no relay is redeemable on this host only (`local pair`).
    if settings.relay_url.is_none() && !settings.same_host {
        return fail(
            2,
            "[reach] helper_relay_url is not set; an invitation must name the relay",
        );
    }
    let gateway_id = match helper_public_id(store, &settings) {
        Ok(id) => id,
        Err(err) => return fail(2, err),
    };
    let token = match store.mint_with(label, role, grants, settings.attest.mode, now_secs()) {
        Ok(token) => token,
        Err(err) => return fail(1, err),
    };
    let mut gateway = iroh::EndpointAddr::new(gateway_id);
    // The relay the running helper homes on (iroh's public one while ours is down), else the config's.
    if let Some(relay) = reach_helper::relay_pick::invitation_relay(store.dir(), settings.relay_url)
    {
        gateway = gateway.with_relay_url(relay);
    }
    // The running helper's private LAN addresses, so a client on this network pairs without the
    // relay (whose allow-list does not know its key yet). No helper answering: a relay-only invitation, as before.
    let mut direct = 0;
    if settings.invite_direct {
        if let Ok(Some(addrs)) = reach_helper::direct::poke_addrs(store).await {
            direct = addrs.len();
            for addr in addrs {
                gateway = gateway.with_ip_addr(addr.into());
            }
        }
    }
    let invitation = Invitation { token, gateway };
    // Printed once, for the operator to hand over; never logged.
    println!("{invitation}");
    eprintln!(
        "vulpine-reach: one-use invitation for {label:?} as {role} ({words}), expires in {} minutes; {direct} LAN address(es){}",
        INVITE_TTL_SECS / 60,
        if settings.enabled {
            ""
        } else {
            " (reach is off: the helper is not serving)"
        }
    );
    ExitCode::SUCCESS
}

/// The helper's public id: from the envelope when sealed (no hardware needed), else the plain key's. Under sealed
/// custody an unsealed store is refused: no plain key is made for an invitation to name.
pub(crate) fn helper_public_id(
    store: &Store,
    settings: &HelperSettings,
) -> Result<iroh::EndpointId, String> {
    match settings.custody {
        KeyCustody::Sealed => store.sealed_public_id().map_err(|err| err.to_string()),
        KeyCustody::File => store
            .file_custody_key("key_custody")
            .map(|key| key.public())
            .map_err(|err| err.to_string()),
    }
}
