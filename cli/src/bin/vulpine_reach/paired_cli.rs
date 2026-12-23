//! `vulpine-reach paired [--json|--downgrade [--yes]]`, `presence [--json]` and `revoke LABEL`: the helper's paired rows,
//! who is online and the revocation that closes a label's live connections. Labels only, never a key.

use std::process::ExitCode;

use reach_helper::helper::{poke_delegations, poke_refresh};
use reach_helper::pairing::{now_secs, Role, Store};
use reach_helper::presence::{self, PresenceRow};

use super::{fail, settings};

pub(crate) async fn paired(store: &Store, json: bool) -> ExitCode {
    // Each custody word is read against today's `[reach] attest_keys`, so a row the admit re-check would refuse
    // reads `unpinned` before its device is refused. An unreadable config keeps the sensitive default.
    let policy = settings().map(|s| s.attest).unwrap_or_default();
    let rows = match store.paired_rows_under(&policy) {
        Ok(rows) => rows,
        Err(err) => return fail(2, err),
    };
    // Rows a newer build wrote that this one cannot read. Their keys are not paired here.
    let skipped = match store.skipped() {
        Ok(skipped) => skipped,
        Err(err) => return fail(2, err),
    };
    // Each agent-signer row's outstanding delegations, from the running helper (absent when none runs).
    let counts = poke_delegations(store).await.ok().flatten();
    let delegations = |row: &reach_helper::pairing::PairedRow| {
        (row.role == Role::AgentSigner)
            .then(|| {
                counts
                    .as_ref()
                    .map(|c| c.get(&row.label).copied().unwrap_or(0))
            })
            .flatten()
    };
    if json {
        // The Admin's Paired devices card reads this through the gateway. `enabled` and `relay` say
        // whether the helper would serve and whether an invitation can name a relay (booleans: never the URL); an
        // unreadable config reads as off.
        let (enabled, relay, presence_on) = settings()
            .map(|s| (s.enabled, s.relay_url.is_some(), s.presence))
            .unwrap_or((false, false, false));
        let mut listed = match serde_json::to_value(&rows) {
            Ok(listed) => listed,
            Err(err) => return fail(2, err),
        };
        // With presence on, each row also carries what its last kept beat says (labels only, no key).
        let seen = if presence_on {
            presence::view(store, now_secs()).unwrap_or_default()
        } else {
            Vec::new()
        };
        if let Some(items) = listed.as_array_mut() {
            for (item, row) in items.iter_mut().zip(&rows) {
                if let (Some(object), Some(n)) = (item.as_object_mut(), delegations(row)) {
                    object.insert("delegations".to_string(), n.into());
                }
                if let (Some(object), Some(p)) = (
                    item.as_object_mut(),
                    seen.iter().find(|p| p.label == row.label),
                ) {
                    object.insert("presence".to_string(), presence_json(p));
                }
            }
        }
        let mut view = serde_json::json!({ "paired": listed, "enabled": enabled, "relay": relay });
        // Written only when there is one, so a list with none reads as it always did.
        if !skipped.is_empty() {
            view["skipped"] = skipped.into();
        }
        match serde_json::to_string(&view) {
            Ok(text) => println!("{text}"),
            Err(err) => return fail(2, err),
        }
    } else if rows.is_empty() && skipped.is_empty() {
        println!("no paired devices");
    } else {
        // Role and grants come after the first three columns, so a reader of the first three keeps working.
        for row in &rows {
            let live = delegations(row)
                .map(|n| format!("\tdelegations={n}"))
                .unwrap_or_default();
            println!(
                "{}\tpaired_at={}\tlast_seen={}\trole={}\tgrants={}\tcustody={}{live}",
                row.label,
                row.paired_at,
                row.last_seen,
                row.role,
                row.grants.join(","),
                row.custody
            );
        }
        for label in &skipped {
            println!("{label}\tskipped=unreadable");
        }
    }
    ExitCode::SUCCESS
}

/// One row's presence as `paired --json` carries it: online, seen_at, route and rtt_ms (absent when unknown).
fn presence_json(row: &PresenceRow) -> serde_json::Value {
    let mut out = serde_json::json!({ "online": row.online });
    if let Some(seen_at) = row.seen_at {
        out["seen_at"] = seen_at.into();
    }
    if let Some(route) = row.route {
        out["route"] = route.into();
    }
    if let Some(rtt_ms) = row.rtt_ms {
        out["rtt_ms"] = rtt_ms.into();
    }
    out
}

/// Who is online, from the beats the helper kept. Reads the files alone, so it answers while the helper is down
/// (everyone reads offline once their last beat is two intervals old).
pub(crate) fn presence_cli(store: &Store, json: bool) -> ExitCode {
    let rows = match presence::view(store, now_secs()) {
        Ok(rows) => rows,
        Err(err) => return fail(2, err),
    };
    let on = settings().map(|s| s.enabled && s.presence).unwrap_or(false);
    if json {
        let view = serde_json::json!({ "presence": rows, "on": on });
        match serde_json::to_string(&view) {
            Ok(text) => println!("{text}"),
            Err(err) => return fail(2, err),
        }
        return ExitCode::SUCCESS;
    }
    if !on {
        println!("presence is off ([reach] enabled and presence are not both true)");
    }
    if rows.is_empty() {
        println!("no paired devices");
    }
    for row in rows {
        println!(
            "{}\t{}\tseen_at={}\troute={}\trtt_ms={}\trole={}",
            row.label,
            if row.online { "online" } else { "offline" },
            row.seen_at
                .map_or_else(|| "-".to_string(), |t| t.to_string()),
            row.route.unwrap_or("-"),
            row.rtt_ms
                .map_or_else(|| "-".to_string(), |t| t.to_string()),
            row.role
        );
    }
    ExitCode::SUCCESS
}

/// `paired --downgrade [--yes]`: rewrite the paired list as version 1. It drops keys that only a new pairing brings
/// back, so without `--yes` it says which, changes nothing and exits 1.
pub(crate) fn downgrade(store: &Store, yes: bool) -> ExitCode {
    let done = if yes {
        store.downgrade()
    } else {
        store.downgrade_plan()
    };
    let done = match done {
        Ok(done) => done,
        Err(err) => return fail(2, err),
    };
    let (drops, changes) = if yes {
        ("dropped", "changed")
    } else {
        ("would drop", "would change")
    };
    for label in &done.dropped {
        println!("{drops} {label}");
    }
    for label in &done.regranted {
        println!("{changes} {label}: a version 1 client is granted ws, relay, quic and tcp");
    }
    if !yes {
        return fail(
            1,
            "nothing was changed; rerun with --yes to rewrite paired.json as version 1 (the list as it is stays beside it)",
        );
    }
    match done.kept.as_deref().and_then(|path| path.file_name()) {
        Some(kept) => println!(
            "paired.json is version 1; dropped {} row(s); the list as it was is {} beside it",
            done.dropped.len(),
            kept.to_string_lossy()
        ),
        None => println!("no paired list to rewrite"),
    }
    ExitCode::SUCCESS
}

pub(crate) async fn revoke(store: &Store, label: &str) -> ExitCode {
    match store.revoke(label) {
        Ok(Some(_)) => {}
        Ok(None) => return fail(1, format!("{label:?} is not paired")),
        Err(err) => return fail(2, err),
    }
    match poke_refresh(store).await {
        Ok(Some(closed)) => {
            println!("revoked {label}; closed {closed} live connection(s)")
        }
        Ok(None) => println!("revoked {label}; the helper is not running"),
        Err(err) => {
            println!("revoked {label}");
            return fail(
                1,
                format!("the helper did not confirm closing live connections: {err}"),
            );
        }
    }
    ExitCode::SUCCESS
}
