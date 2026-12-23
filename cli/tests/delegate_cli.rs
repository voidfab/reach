//! The CLI around agent keys. `invite --role agent-signer --may-delegate D` bounds what a
//! signer's delegations may open; `paired --json` carries each agent-signer row's outstanding delegations from the
//! running helper (a count only, absent when no helper runs), which the gateway hands the Admin's Paired devices card;
//! `delegate` refuses a bad target and an unpaired signer plainly. Runs the built binary against scratch state under
//! the crate's short relative `.t` folder (never the system temp folder); the helper half binds iroh's local test relay
//! on loopback only.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use iroh::tls::CaTlsConfig;
use iroh::SecretKey;
use reach_helper::attest::AttestPolicy;
use reach_helper::helper::{Helper, Targets};
use reach_helper::pairing::{now_secs, Grants, Role, Store};
use reach_helper::EndpointPlan;

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("k{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(dir: &Path, extra: &str) -> PathBuf {
    let path = dir.join("reach.toml");
    std::fs::write(
        &path,
        format!(
            "[reach]\nenabled = true\nhelper_relay_url = \"https://relay.example\"\nkey_custody = \"file\"\n{extra}"
        ),
    )
    .unwrap();
    path
}

fn run(dir: &Path, config: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vulpine-reach"))
        .arg("--state")
        .arg(dir.join("state"))
        .env("HOME", dir.join("state"))
        .args(args)
        .env("VULPINE_CONFIG", config)
        .output()
        .unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn invite_bounds_what_an_agent_signer_may_delegate() {
    let dir = scratch("invite");
    let cfg = config(&dir, "");
    let ok = run(
        &dir,
        &cfg,
        &[
            "invite",
            "--label",
            "ci agents",
            "--role",
            "agent-signer",
            "--may-delegate",
            "ws",
            "--may-delegate",
            "tcp:ssh",
        ],
    );
    assert!(ok.status.success(), "{}", stderr(&ok));
    for (role, word) in [
        ("agent-signer", "brain"),
        ("agent-signer", "tcp"),
        ("client", "ws"),
    ] {
        let out = run(
            &dir,
            &cfg,
            &[
                "invite",
                "--label",
                "x",
                "--role",
                role,
                "--may-delegate",
                word,
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "{role} {word}: {}",
            stderr(&out)
        );
        assert!(stderr(&out).contains("delegate"), "{}", stderr(&out));
    }
    // The same rule holds for delegated ssh: with attestation off, a tcp delegation is not minted.
    let off = config(&dir, "attest = \"off\"\n");
    let out = run(
        &dir,
        &off,
        &[
            "invite",
            "--label",
            "y",
            "--role",
            "agent-signer",
            "--may-delegate",
            "tcp:ssh",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("ssh grants"), "{}", stderr(&out));
    let _gone = std::fs::remove_dir_all(&dir);
}

#[test]
fn delegate_refuses_a_bad_target_and_an_unpaired_signer_plainly() {
    let dir = scratch("delegate");
    let cfg = config(&dir, "");
    for target in ["tcp", "brain", "quic:a b"] {
        let out = run(&dir, &cfg, &["delegate", "--service", target]);
        assert_eq!(out.status.code(), Some(2), "{target}");
        assert!(stderr(&out).contains("delegation opens") || stderr(&out).contains("service"));
    }
    let out = run(
        &dir,
        &cfg,
        &["delegate", "--service", "tcp:ssh", "--ttl", "soon"],
    );
    assert_eq!(out.status.code(), Some(2));
    let out = run(&dir, &cfg, &["delegate", "--service", "tcp:ssh"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("signer pair"), "{}", stderr(&out));
    // The signer's store is its own folder, never the client's.
    assert!(dir.join("state").join("reach-signer").is_dir());
    assert!(!dir.join("state").join("reach").join("secret.key").exists());
    assert!(out.stdout.is_empty());
    let _gone = std::fs::remove_dir_all(&dir);
}

/// The Admin's count: an agent-signer row carries `delegations` (0 here) while the helper runs, and none when it does
/// not; a client row never does. No key or nonce appears.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paired_json_counts_an_agent_signers_delegations_from_the_running_helper() {
    let dir = scratch("count");
    let cfg = config(&dir, "");
    let store = Store::open(&dir.join("state")).unwrap();
    let signer = SecretKey::generate().public();
    let client = SecretKey::generate().public();
    for (label, role, key) in [
        ("ci agents", Role::AgentSigner, signer),
        ("laptop", Role::Client, client),
    ] {
        let token = store
            .mint_with(
                label,
                role,
                Grants::for_role(role),
                reach_helper::attest::AttestMode::Off,
                now_secs(),
            )
            .unwrap();
        store
            .redeem_with(&token, key, &[], None, &AttestPolicy::off(), now_secs())
            .unwrap();
    }
    let rows = |view: &serde_json::Value| -> BTreeMap<String, serde_json::Value> {
        view["paired"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| (row["label"].as_str().unwrap().to_string(), row.clone()))
            .collect()
    };
    let read = || {
        let out = run(&dir, &cfg, &["paired", "--json"]);
        assert!(out.status.success(), "{}", stderr(&out));
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let before = read();
    assert!(rows(&before)["ci agents"].get("delegations").is_none());

    let (relays, _url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let plan = EndpointPlan {
        relays,
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns: Vec::new(),
    };
    let key = store.file_key().unwrap();
    let helper = Helper::spawn_with(store, key, plan, Targets::default(), AttestPolicy::off())
        .await
        .unwrap();
    let control = helper.serve_control().unwrap();
    let during = tokio::task::block_in_place(read);
    let listed = rows(&during);
    assert_eq!(listed["ci agents"]["delegations"], 0);
    assert!(listed["laptop"].get("delegations").is_none());
    let text = during.to_string();
    assert!(!text.contains(&signer.to_string()) && !text.contains(&client.to_string()));
    control.abort();
    helper.shutdown().await;
    let _gone = std::fs::remove_dir_all(&dir);
}
