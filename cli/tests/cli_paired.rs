//! `vulpine-reach paired --json`, the read the gateway hands the Admin's Paired devices card. It says
//! whether the helper would serve (`enabled`) and whether an invitation can name a relay (`relay`), as booleans; the
//! relay URL, keys and EndpointIds never appear. Runs the built binary against a scratch state root under the crate's
//! short relative `.t` folder (never the system temp folder) and a scratch config; no network.

use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("c{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn paired_json(state: &Path, config: &Path) -> serde_json::Value {
    let out = Command::new(env!("CARGO_BIN_EXE_vulpine-reach"))
        .arg("--state")
        .arg(state)
        .env("HOME", state)
        .args(["paired", "--json"])
        .env("VULPINE_CONFIG", config)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn paired_json_says_whether_reach_is_on_without_naming_the_relay() {
    let dir = scratch("on");
    let config = dir.join("reach.toml");
    std::fs::write(
        &config,
        "[reach]\nenabled = true\nhelper_relay_url = \"https://relay.example\"\n",
    )
    .unwrap();
    let view = paired_json(&dir.join("state"), &config);
    assert_eq!(
        view,
        serde_json::json!({"paired": [], "enabled": true, "relay": true})
    );
    assert!(!view.to_string().contains("relay.example"));
    let _gone = std::fs::remove_dir_all(&dir);
}

#[test]
fn paired_json_reads_off_with_no_config() {
    let dir = scratch("off");
    let view = paired_json(&dir.join("state"), &dir.join("absent.toml"));
    assert_eq!(
        view,
        serde_json::json!({"paired": [], "enabled": false, "relay": false})
    );
    let _gone = std::fs::remove_dir_all(&dir);
}

fn invite(dir: &Path, config: &Path, grant: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_vulpine-reach"))
        .arg("--state")
        .arg(dir.join("state"))
        .env("HOME", dir.join("state"))
        .args(["invite", "--label", "laptop", "--grant", grant])
        .env("VULPINE_CONFIG", config)
        .output()
        .unwrap()
}

/// `invite --grant tcp:ssh` is minted (its redeem needs an attestation);
/// with `attest = "off"` it is refused with exit 1 and the plain reason, and a bare `tcp` (every service) never is.
#[test]
fn invite_mints_an_ssh_grant_only_while_attestation_is_on() {
    let dir = scratch("custody");
    let config = dir.join("reach.toml");
    let base = "[reach]\nenabled = true\nhelper_relay_url = \"https://relay.example\"\nkey_custody = \"file\"\n";
    std::fs::write(&config, format!("{base}attest = \"off\"\n")).unwrap();
    let out = invite(&dir, &config, "tcp:ssh");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "no invitation is printed");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ssh grants need an attested device"),
        "{stderr}"
    );
    for bare in ["tcp", "tcp:*"] {
        assert_eq!(invite(&dir, &config, bare).status.code(), Some(1));
    }

    std::fs::write(&config, base).unwrap();
    let out = invite(&dir, &config, "tcp:ssh");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("vulpine-reach:1:"));
    let _gone = std::fs::remove_dir_all(&dir);
}

/// Under the default `key_custody = "sealed"`, an unsealed store mints nothing and makes no plain key.
#[test]
fn invite_refuses_an_unsealed_store_under_sealed_custody() {
    let dir = scratch("unsealed");
    let config = dir.join("reach.toml");
    std::fs::write(
        &config,
        "[reach]\nenabled = true\nhelper_relay_url = \"https://relay.example\"\n",
    )
    .unwrap();
    let out = invite(&dir, &config, "ws");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not sealed"));
    assert!(!dir.join("state/reach/secret.key").exists());
    let _gone = std::fs::remove_dir_all(&dir);
}

/// A version 1 list reads with role and grants: today's grants, tcp included; labels and words only;
/// it reads `pre-custody` (the Admin's "re-pair needed").
#[test]
fn paired_json_shows_role_and_grants_for_a_version_1_list() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("v1");
    let reach = dir.join("state/reach");
    std::fs::create_dir_all(&reach).unwrap();
    let id = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";
    let file = reach.join("paired.json");
    std::fs::write(
        &file,
        format!(
            "{{\"version\":1,\"paired\":[{{\"label\":\"laptop\",\"endpoint_id\":\"{id}\",\"paired_at\":5,\"last_seen\":6}}]}}"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let view = paired_json(&dir.join("state"), &dir.join("absent.toml"));
    assert_eq!(
        view["paired"],
        serde_json::json!([{"label": "laptop", "role": "client", "grants": ["ws", "relay", "quic", "tcp"],
            "custody": "pre-custody", "paired_at": 5, "last_seen": 6}])
    );
    assert!(!view.to_string().contains(id));
    let _gone = std::fs::remove_dir_all(&dir);
}

/// A row a newer porter wrote, with a grant word this build does not know, is skipped and said
/// by its label. The other rows are listed as ever, and the skipped row's key appears nowhere.
#[test]
fn a_row_this_build_cannot_read_is_listed_as_skipped_by_its_label() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("skipped");
    let reach = dir.join("state/reach");
    std::fs::create_dir_all(&reach).unwrap();
    let (laptop, tablet) = (
        "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6",
        "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
    );
    let row = |label: &str, id: &str, alpns: &[&str]| {
        serde_json::json!({"label": label, "endpoint_id": id, "role": "client",
            "grants": {"alpns": alpns, "services": []}, "paired_at": 5, "last_seen": 6})
    };
    let list = serde_json::json!({"version": 3, "rows": [
        row("laptop", laptop, &["vulpine/ws/1"]),
        row("tablet", tablet, &["vulpine/ws/1", "vulpine/tomorrow/1"]),
    ]});
    let file = reach.join("paired.json");
    std::fs::write(&file, list.to_string()).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let view = paired_json(&dir.join("state"), &dir.join("absent.toml"));
    assert_eq!(view["paired"].as_array().unwrap().len(), 1);
    assert_eq!(view["paired"][0]["label"], "laptop");
    assert_eq!(view["skipped"], serde_json::json!(["tablet"]));
    assert!(!view.to_string().contains(tablet));
    let text = Command::new(env!("CARGO_BIN_EXE_vulpine-reach"))
        .arg("--state")
        .arg(dir.join("state"))
        .env("HOME", dir.join("state"))
        .arg("paired")
        .env("VULPINE_CONFIG", dir.join("absent.toml"))
        .output()
        .unwrap();
    assert!(text.status.success());
    let said = String::from_utf8_lossy(&text.stdout);
    assert!(
        said.lines().any(|line| line.starts_with("laptop\t")),
        "{said}"
    );
    assert!(
        said.lines()
            .any(|line| line == "tablet\tskipped=unreadable"),
        "{said}"
    );
    assert!(!said.contains(tablet));
    let _gone = std::fs::remove_dir_all(&dir);
}

/// The porter says the skipped rows once when it starts, by label and never by key, and serves the rest.
#[test]
fn the_porter_says_at_start_which_rows_it_skipped() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};
    let dir = scratch("skipped-serve");
    let reach = dir.join("state/reach");
    std::fs::create_dir_all(&reach).unwrap();
    let tablet = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29";
    let list = serde_json::json!({"version": 3, "rows": [
        {"label": "tablet", "endpoint_id": tablet, "role": "client",
         "grants": {"alpns": ["vulpine/tomorrow/1"], "services": []}, "paired_at": 5, "last_seen": 6},
    ]});
    let file = reach.join("paired.json");
    std::fs::write(&file, list.to_string()).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = dir.join("reach.toml");
    std::fs::write(
        &config,
        "[reach]\nenabled = true\nhelper_relay_url = \"https://127.0.0.1:9\"\nkey_custody = \"file\"\nattest = \"off\"\n",
    )
    .unwrap();
    let err = dir.join("serve.err");
    let mut serving = Command::new(env!("CARGO_BIN_EXE_vulpine-reach"))
        .arg("--state")
        .arg(dir.join("state"))
        .env("HOME", dir.join("state"))
        .arg("serve")
        .env("VULPINE_CONFIG", &config)
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&err).unwrap())
        .spawn()
        .unwrap();
    // Bounded: the line comes while the porter starts, or the test fails; it never waits on. An earlier line says
    // "serving from a plain key", so the word alone does not mean that it has started.
    let began = Instant::now();
    let mut said = String::new();
    while began.elapsed() < Duration::from_secs(30) && !said.contains("are skipped: ") {
        std::thread::sleep(Duration::from_millis(100));
        said = std::fs::read_to_string(&err).unwrap_or_default();
    }
    let _killed = serving.kill();
    let _waited = serving.wait();
    assert!(
        said.contains("paired list: 1 row(s) this build cannot read are skipped: tablet"),
        "{said}"
    );
    assert!(!said.contains(tablet));
    let _gone = std::fs::remove_dir_all(&dir);
}

/// A sensitive row attested by a key `[reach] attest_keys` does not pin reads `unpinned` in
/// `paired --json` and in the plain list, so the operator sees it before the admit re-check refuses it; a row attested
/// by a pinned key reads `attested`. Labels and words only.
#[test]
fn a_row_attested_by_an_unpinned_key_reads_unpinned() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("unpinned");
    let reach = dir.join("state/reach");
    std::fs::create_dir_all(&reach).unwrap();
    let (pinned, other) = ("a1".repeat(32), "b2".repeat(32));
    let row = |label: &str, id: &str, key: &str| {
        serde_json::json!({"label": label, "endpoint_id": id, "role": "brain",
            "grants": {"alpns": [], "services": []},
            "attestation": {"kind": "ed25519", "public_key": key, "signature": "00".repeat(64), "attested_at": 5},
            "paired_at": 5, "last_seen": 6})
    };
    let (host_a, host_b) = (
        "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6",
        "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
    );
    let list = serde_json::json!({"version": 3, "rows": [
        row("kept", host_a, &pinned),
        row("stranded", host_b, &other),
    ]});
    let file = reach.join("paired.json");
    std::fs::write(&file, list.to_string()).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = dir.join("reach.toml");
    std::fs::write(&config, format!("[reach]\nattest_keys = \"{pinned}\"\n")).unwrap();
    let view = paired_json(&dir.join("state"), &config);
    let custody = |label: &str| {
        view["paired"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["label"] == label)
            .map(|r| r["custody"].as_str().unwrap().to_string())
    };
    assert_eq!(custody("kept").as_deref(), Some("attested"));
    assert_eq!(custody("stranded").as_deref(), Some("unpinned"));
    assert!(!view.to_string().contains(host_b));
    assert!(!view.to_string().contains(&other));
    let text = Command::new(env!("CARGO_BIN_EXE_vulpine-reach"))
        .arg("--state")
        .arg(dir.join("state"))
        .env("HOME", dir.join("state"))
        .arg("paired")
        .env("VULPINE_CONFIG", &config)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&text.stdout);
    assert!(
        said.lines()
            .any(|l| l.starts_with("stranded\t") && l.ends_with("custody=unpinned")),
        "{said}"
    );
    assert!(
        said.lines()
            .any(|l| l.starts_with("kept\t") && l.ends_with("custody=attested")),
        "{said}"
    );
    let _gone = std::fs::remove_dir_all(&dir);
}

/// `paired --downgrade` drops keys, so without `--yes` it only says which. With it, the list as it was stays beside
/// the new one, for its owner alone.
#[test]
fn a_downgrade_says_what_it_would_drop_and_changes_nothing_until_told_yes() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("downgrade");
    let reach = dir.join("state/reach");
    std::fs::create_dir_all(&reach).unwrap();
    let ids = [
        "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6",
        "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
        "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
    ];
    let row = |label: &str, id: &str, role: &str, alpns: &[&str]| {
        serde_json::json!({"label": label, "endpoint_id": id, "role": role,
            "grants": {"alpns": alpns, "services": []}, "paired_at": 5, "last_seen": 6})
    };
    let list = serde_json::json!({"version": 3, "rows": [
        row("laptop", ids[0], "client", &["vulpine/ws/1"]),
        row("thinker", ids[1], "brain", &[]),
        row("tablet", ids[2], "client", &["vulpine/ws/1", "vulpine/tomorrow/1"]),
    ]})
    .to_string();
    let file = reach.join("paired.json");
    std::fs::write(&file, &list).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let downgrade = |more: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_vulpine-reach"))
            .arg("--state")
            .arg(dir.join("state"))
            .env("HOME", dir.join("state"))
            .args(["paired", "--downgrade"])
            .args(more)
            .env("VULPINE_CONFIG", dir.join("absent.toml"))
            .output()
            .unwrap()
    };
    let kept = || -> Vec<PathBuf> {
        std::fs::read_dir(&reach)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                name.starts_with("paired.json.")
            })
            .collect()
    };

    let asked = downgrade(&[]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), list, "it changed");
    assert_eq!(asked.status.code(), Some(1));
    let said = String::from_utf8_lossy(&asked.stdout);
    for line in [
        "would drop thinker",
        "would drop tablet",
        "would change laptop",
    ] {
        assert!(said.lines().any(|l| l.starts_with(line)), "{line}: {said}");
    }
    assert!(!said.contains("would drop laptop"), "{said}");
    let why = String::from_utf8_lossy(&asked.stderr);
    assert!(
        why.contains("nothing was changed") && why.contains("--yes"),
        "{why}"
    );
    assert!(kept().is_empty());

    let done = downgrade(&["--yes"]);
    assert_eq!(done.status.code(), Some(0));
    let new: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(new["version"], 1);
    assert_eq!(new["paired"].as_array().unwrap().len(), 1);
    assert_eq!(new["paired"][0]["label"], "laptop");
    let old = kept();
    assert_eq!(old.len(), 1, "{old:?}");
    assert_eq!(std::fs::read_to_string(&old[0]).unwrap(), list);
    let mode = std::fs::metadata(&old[0]).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let said = String::from_utf8_lossy(&done.stdout);
    let name = old[0].file_name().unwrap().to_string_lossy().into_owned();
    assert!(said.contains(&name), "{said}");
    for out in [&asked, &done] {
        for id in ids {
            assert!(!String::from_utf8_lossy(&out.stdout).contains(id));
        }
    }
    let _gone = std::fs::remove_dir_all(&dir);
}
