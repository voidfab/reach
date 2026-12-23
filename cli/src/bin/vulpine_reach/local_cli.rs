//! `vulpine-reach local ...`, the same-host client's commands. A local client has its own key in
//! its own store (`<state>/reach-local/`), dials the helper's Unix socket with the same reach protocol, and pairs with
//! no network (see `reach_helper::local`).

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use reach_helper::forward::carry;
use reach_helper::helper::pair;
use reach_helper::local::{self, bind_local_client, local_gateway, LOCAL_CLIENT_DIR};
use reach_helper::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_helper::settings::HelperSettings;
use reach_helper::{IrohRoute, Proto};

use super::{fail, helper_public_id, settings};

/// The settings when the same-host route is on, else the refusal every `local` command gives.
fn same_host_settings() -> Result<HelperSettings, ExitCode> {
    let settings = settings().map_err(|err| fail(2, err))?;
    if !(settings.enabled && settings.same_host) {
        return Err(fail(
            2,
            "the same-host route is off ([reach] enabled and same_host are not both true)",
        ));
    }
    Ok(settings)
}

/// This host's local client store (`<state>/reach-local/`), its own key, never the helper's.
fn local_store(root: &Path) -> Result<Store, ExitCode> {
    Store::open_dir(root.join(LOCAL_CLIENT_DIR)).map_err(|err| fail(2, err))
}

/// The first local pairing, with no network. The OS user who owns the helper's 0700 folder mints a one-use
/// `client` invitation there (as `invite` would) and redeems it at once over the helper's socket, so the local key gets
/// an ordinary paired row (listed, revoked and rotated like any other). The helper must be serving.
pub(crate) async fn local_pair_here(root: &Path, label: &str) -> ExitCode {
    let settings = match same_host_settings() {
        Ok(settings) => settings,
        Err(code) => return code,
    };
    let helper = match Store::open(root) {
        Ok(store) => store,
        Err(err) => return fail(2, err),
    };
    let gateway_id = match helper_public_id(&helper, &settings) {
        Ok(id) => id,
        Err(err) => return fail(2, err),
    };
    let role = Role::Client;
    let token = match helper.mint_with(
        label,
        role,
        Grants::for_role(role),
        settings.attest.mode,
        now_secs(),
    ) {
        Ok(token) => token,
        Err(err) => return fail(1, err),
    };
    let invitation = Invitation {
        token,
        gateway: local_gateway(gateway_id, &local::helper_socket(&helper)),
    };
    local_redeem(root, &invitation).await
}

/// Redeem an `invite` invitation over the same-host socket (its relay, if any, is not used).
pub(crate) async fn local_pair(root: &Path, text: &str) -> ExitCode {
    if let Err(code) = same_host_settings() {
        return code;
    }
    let text = if text == "-" {
        match super::client_cli::invitation_stdin() {
            Ok(text) => text,
            Err(why) => return fail(2, why),
        }
    } else {
        text.to_string()
    };
    let parsed: Invitation = match text.parse() {
        Ok(invitation) => invitation,
        Err(err) => return fail(2, err),
    };
    let invitation = Invitation {
        token: parsed.token,
        gateway: local_gateway(parsed.gateway.id, &local::helper_socket_in(root)),
    };
    local_redeem(root, &invitation).await
}

async fn local_redeem(root: &Path, invitation: &Invitation) -> ExitCode {
    let store = match local_store(root) {
        Ok(store) => store,
        Err(code) => return code,
    };
    let key = match store.secret_key() {
        Ok(key) => key,
        Err(err) => return fail(2, err),
    };
    let endpoint = match bind_local_client(key, local::client_socket(&store)).await {
        Ok(endpoint) => endpoint,
        Err(err) => return fail(2, err),
    };
    let result = pair(&endpoint, &store, invitation).await;
    endpoint.close().await;
    match result {
        Ok(label) => {
            println!("paired as {label} on this host");
            ExitCode::SUCCESS
        }
        Err(err) => fail(1, err),
    }
}

/// One stream to the same-host helper, carrying stdin and stdout (a relay `command` route's pipe, or a script's).
/// Exits from here for the same reason as `proxy`.
pub(crate) async fn local_open(root: &Path, target: &str) -> ExitCode {
    if let Err(code) = same_host_settings() {
        return code;
    }
    let req = match reach_core::service::parse_client_request(target) {
        Ok(req) => req,
        Err(err) => return fail(2, err),
    };
    let (proto, name) = (req.proto, req.wire_service);
    let store = match local_store(root) {
        Ok(store) => store,
        Err(code) => return code,
    };
    let gateway = match store.gateway() {
        Ok(Some((_label, gateway))) => gateway,
        Ok(None) => {
            return fail(
                2,
                "this host's local client is not paired: run `vulpine-reach local pair --label NAME` first",
            )
        }
        Err(err) => return fail(2, err),
    };
    let key = match store.secret_key() {
        Ok(key) => key,
        Err(err) => return fail(2, err),
    };
    let endpoint = match bind_local_client(key, local::client_socket(&store)).await {
        Ok(endpoint) => endpoint,
        Err(err) => return fail(2, err),
    };
    let route = IrohRoute::new(
        endpoint.clone(),
        local_gateway(gateway.id, &local::helper_socket_in(root)),
    );
    let opened = match (&name, proto) {
        (Some(service), Proto::Quic | Proto::Tcp) => route.open_named(proto, service).await,
        _ => route.open(proto).await,
    };
    let carried = match opened {
        Ok(pipe) => carry(pipe, tokio::io::stdin(), tokio::io::stdout())
            .await
            .map_err(|err| err.to_string()),
        Err(err) => Err(err.to_string()),
    };
    let _closed = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    let code = match carried {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("vulpine-reach: local open {target}: {err}");
            1
        }
    };
    std::process::exit(code)
}
