//! `vulpine-reach nearby`: browse the local network for reach helpers and list them. A row names the
//! instance, the key's public tag and how many addresses it resolved to, never an address. Being listed grants
//! nothing: pairing still decides.

use std::process::ExitCode;

use reach_core::session::Discovery;
use reach_helper::attest::peer_id;
use reach_helper::discover::DnsSd;
use reach_helper::pairing::Store;

pub(crate) async fn nearby(store: &Store, json: bool) -> ExitCode {
    // The gateway this machine is paired with, if any: its row is marked.
    let paired = match store.gateway() {
        Ok(Some((_, gateway))) => Some(peer_id(gateway.id).tag()),
        _ => None,
    };
    let mut browsing = DnsSd::default().browse();
    let mut rows = Vec::new();
    while let Some(found) = browsing.next().await {
        rows.push(found);
    }
    rows.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.tag.cmp(&b.tag)));
    if json {
        let list: Vec<serde_json::Value> = rows
            .iter()
            .map(|found| {
                serde_json::json!({
                    "label": found.label,
                    "tag": found.tag,
                    "addresses": found.hints.len(),
                    "paired": paired.as_deref() == Some(found.tag.as_str()),
                })
            })
            .collect();
        println!("{}", serde_json::json!({ "nearby": list }));
        return ExitCode::SUCCESS;
    }
    if rows.is_empty() {
        println!("no reach helper answered on the local network");
    }
    for found in &rows {
        println!(
            "{}  tag {}  {} address(es){}",
            found.label,
            found.tag,
            found.hints.len(),
            if paired.as_deref() == Some(found.tag.as_str()) {
                "  (paired)"
            } else {
                ""
            }
        );
    }
    ExitCode::SUCCESS
}
