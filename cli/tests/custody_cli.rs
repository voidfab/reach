//! The custody proof at the binary: the helper's
//! key sealed under a YubiKey HMAC slot. What it guards: with `key_custody = "sealed"` and the sealer
//! absent, `serve` must exit 78, and so it must with a plain `secret.key` beside the envelope.
//!
//! No YubiKey is touched: `helper_ykman` points at a stand-in script under the crate's short relative `.t` folder (an
//! absolute path, never a bare name on PATH) that prints a fixed HMAC response the way `ykman otp calculate` prints
//! one. The relay is a loopback discard port; nothing leaves the machine.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_vulpine-reach");
/// The exit code `serve` refuses with when the sealed key cannot be had (sysexits' EX_CONFIG).
const EX_CONFIG: i32 = 78;

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    // Relative, so the helper's control socket stays under macOS's 104-byte socket path limit.
    let dir = PathBuf::from(".t").join(format!("k{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A stand-in for `ykman` that answers every `otp calculate 2 <challenge>` with `response` (40 hex digits). Its path
/// is absolute, as the config needs.
fn fake_ykman(dir: &Path, name: &str, response: &str) -> PathBuf {
    let path = std::env::current_dir().unwrap().join(dir).join(name);
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\n[ \"$1 $2 $3\" = \"otp calculate 2\" ] || exit 2\nprintf '%s\\n' {response}\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

const RESPONSE: &str = "0b5e7a1d2c3f405162738495a6b7c8d9e0f1a2b3";
const OTHER_RESPONSE: &str = "ffeeddccbbaa99887766554433221100ffeeddcc";

fn config(dir: &Path, extra: &str) -> PathBuf {
    let path = dir.join("reach.toml");
    std::fs::write(
        &path,
        format!("[reach]\nenabled = true\nhelper_relay_url = \"http://127.0.0.1:9\"\n{extra}"),
    )
    .unwrap();
    path
}

fn run(dir: &Path, config: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .arg("--state")
        .arg(dir.join("state"))
        .env("HOME", dir.join("state"))
        .args(args)
        .env("VULPINE_CONFIG", config)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// Run `serve` and wait for it to exit; a helper still running after `within` is killed and reported as serving.
fn serve(dir: &Path, config: &Path, within: Duration) -> Result<(i32, String), String> {
    let mut child = Command::new(BIN)
        .arg("--state")
        .arg(dir.join("state"))
        .env("HOME", dir.join("state"))
        .arg("serve")
        .env("VULPINE_CONFIG", config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut stderr = String::new();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            return Ok((status.code().unwrap_or(-1), stderr));
        }
        if start.elapsed() > within {
            let _killed = child.kill();
            let _reaped = child.wait();
            return Err("the helper kept serving".to_string());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn reach(dir: &Path) -> PathBuf {
    dir.join("state/reach")
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

fn endpoint_id(dir: &Path) -> String {
    std::fs::read_to_string(reach(dir).join("endpoint.id"))
        .unwrap()
        .trim()
        .to_string()
}

/// Sealed custody with no envelope at all never serves from a plain key.
#[test]
fn serve_refuses_when_the_key_is_not_sealed() {
    let dir = scratch("unsealed");
    let cfg = config(&dir, "key_custody = \"sealed\"\n");
    let (code, stderr) = serve(&dir, &cfg, Duration::from_secs(10)).expect("exits");
    assert_eq!(code, EX_CONFIG, "{stderr}");
    assert!(stderr.contains("not sealed"), "{stderr}");
    assert!(
        !reach(&dir).join("secret.key").exists(),
        "no plain key is made"
    );
}

/// The sealer absent (the YubiKey pulled: its tool answers nothing) is exit 78, never a plain-file fallback;
/// a plain `secret.key` beside the envelope is itself a refusal; the wrong YubiKey cannot open the envelope.
#[test]
fn serve_exits_78_with_the_sealer_absent_and_never_falls_back() {
    let dir = scratch("absent");
    let ykman = fake_ykman(&dir, "ykman", RESPONSE);
    let cfg = config(&dir, &format!("helper_ykman = \"{}\"\n", ykman.display()));

    // A plain key from before sealing: sealing rotates, so the sealed key is a fresh one.
    let before = run(&dir, &cfg, &["paired"]);
    assert!(before.status.success());
    std::fs::create_dir_all(reach(&dir)).unwrap();
    let plain = Command::new(BIN)
        .arg("--state")
        .arg(dir.join("state"))
        .env("HOME", dir.join("state"))
        .args(["invite", "--label", "seed"])
        .env("VULPINE_CONFIG", config(&dir, "key_custody = \"file\"\n"))
        .output()
        .unwrap();
    assert!(
        plain.status.success(),
        "{}",
        String::from_utf8_lossy(&plain.stderr)
    );
    assert!(reach(&dir).join("secret.key").exists());
    let old_id = endpoint_id(&dir);

    let cfg = config(&dir, &format!("helper_ykman = \"{}\"\n", ykman.display()));
    let sealed = run(&dir, &cfg, &["seal", "--sealer", "yk-hmac"]);
    let said = String::from_utf8_lossy(&sealed.stderr);
    assert!(sealed.status.success(), "{said}");
    let envelope = reach(&dir).join("secret.key.sealed");
    assert_eq!(mode(&envelope), 0o600);
    assert!(
        !reach(&dir).join("secret.key").exists(),
        "the plain key is moved aside"
    );
    let new_id = endpoint_id(&dir);
    assert_ne!(new_id, old_id, "sealing rotates: a fresh key");
    let text = std::fs::read_to_string(&envelope).unwrap();
    assert!(text.contains("\"yk-hmac\""));
    // Labels only on stderr: no EndpointId.
    assert!(!said.contains(&new_id) && !said.contains(&old_id), "{said}");

    // Present and right: it serves (killed after the deadline).
    assert!(serve(&dir, &cfg, Duration::from_secs(3)).is_err());

    // Absent: the tool is gone (the YubiKey pulled reads the same: the tool exits non-zero).
    let gone = config(
        &dir,
        &format!(
            "helper_ykman = \"{}\"\n",
            std::env::current_dir()
                .unwrap()
                .join(&dir)
                .join("no-ykman")
                .display()
        ),
    );
    let (code, stderr) = serve(&dir, &gone, Duration::from_secs(10)).expect("exits");
    assert_eq!(code, EX_CONFIG, "{stderr}");
    assert!(stderr.contains("sealing key is absent"), "{stderr}");
    assert!(!reach(&dir).join("secret.key").exists(), "no fallback key");

    // The wrong YubiKey: its response opens nothing.
    let other = fake_ykman(&dir, "ykman-other", OTHER_RESPONSE);
    let wrong = config(&dir, &format!("helper_ykman = \"{}\"\n", other.display()));
    let (code, stderr) = serve(&dir, &wrong, Duration::from_secs(10)).expect("exits");
    assert_eq!(code, EX_CONFIG, "{stderr}");

    // A plain key beside the envelope is a refusal, even with the right YubiKey present.
    std::fs::write(reach(&dir).join("secret.key"), "00".repeat(32)).unwrap();
    std::fs::set_permissions(
        reach(&dir).join("secret.key"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let (code, stderr) = serve(&dir, &cfg, Duration::from_secs(10)).expect("exits");
    assert_eq!(code, EX_CONFIG, "{stderr}");
    assert!(stderr.contains("plain secret.key"), "{stderr}");
    let _gone = std::fs::remove_dir_all(&dir);
}

/// `invite` under sealed custody needs no hardware: the envelope carries the public id. It never makes a plain key.
/// Sealing again rotates again.
#[test]
fn invite_reads_the_sealed_public_id_and_reseal_rotates() {
    let dir = scratch("invite");
    let ykman = fake_ykman(&dir, "ykman", RESPONSE);
    let cfg = config(&dir, &format!("helper_ykman = \"{}\"\n", ykman.display()));
    assert!(run(&dir, &cfg, &["seal", "--sealer", "yk-hmac"])
        .status
        .success());
    let first = endpoint_id(&dir);
    let gone = config(
        &dir,
        &format!(
            "helper_ykman = \"{}\"\n",
            std::env::current_dir()
                .unwrap()
                .join(&dir)
                .join("no-ykman")
                .display()
        ),
    );
    let out = run(&dir, &gone, &["invite", "--label", "laptop"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let invitation = String::from_utf8_lossy(&out.stdout);
    assert!(
        invitation.contains(&first),
        "the invitation names the sealed key"
    );
    assert!(!reach(&dir).join("secret.key").exists());

    // `config` rewrites the one file: point it at the stand-in again.
    let cfg = config(&dir, &format!("helper_ykman = \"{}\"\n", ykman.display()));
    assert!(run(&dir, &cfg, &["seal", "--sealer", "yk-hmac"])
        .status
        .success());
    assert_ne!(endpoint_id(&dir), first, "every seal is a fresh key");
    let _gone = std::fs::remove_dir_all(&dir);
}

/// `migrate --to SEALER` seals the key the helper already serves, so the EndpointId every device pinned
/// stays (no re-pair) and `serve` serves from the envelope; `migrate --to file` writes the same key back as the
/// owner-only file. Proven here with the yk-hmac stand-in (the enclave's own crypto is proven against a fake enclave
/// in `reach_iroh`'s `src/custody_tests.rs`); stderr names no EndpointId.
#[test]
fn migrate_keeps_the_endpoint_id_both_ways() {
    let dir = scratch("migrate");
    let file = config(&dir, "key_custody = \"file\"\n");
    let seeded = run(&dir, &file, &["invite", "--label", "seed"]);
    assert!(
        seeded.status.success(),
        "{}",
        String::from_utf8_lossy(&seeded.stderr)
    );
    let id = endpoint_id(&dir);

    let ykman = fake_ykman(&dir, "ykman", RESPONSE);
    let sealed = config(&dir, &format!("helper_ykman = \"{}\"\n", ykman.display()));
    let out = run(&dir, &sealed, &["migrate", "--to", "yk-hmac"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    assert!(said.contains("unchanged"), "{said}");
    assert!(!said.contains(&id), "{said}");
    assert_eq!(endpoint_id(&dir), id, "the same key, sealed");
    assert!(!reach(&dir).join("secret.key").exists());
    assert_eq!(mode(&reach(&dir).join("secret.key.sealed")), 0o600);
    assert!(
        serve(&dir, &sealed, Duration::from_secs(3)).is_err(),
        "it serves sealed"
    );

    // Again under the same sealer: nothing to do (exit 1), nothing changed.
    let again = run(&dir, &sealed, &["migrate", "--to", "yk-hmac"]);
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(endpoint_id(&dir), id);

    let back = run(&dir, &sealed, &["migrate", "--to", "file"]);
    let said = String::from_utf8_lossy(&back.stderr);
    assert!(back.status.success(), "{said}");
    assert!(said.contains("key_custody = \"file\""), "{said}");
    assert_eq!(endpoint_id(&dir), id);
    assert_eq!(mode(&reach(&dir).join("secret.key")), 0o600);
    assert!(!reach(&dir).join("secret.key.sealed").exists());

    let out = run(&dir, &sealed, &["migrate", "--to", "yk-otp"]);
    assert_eq!(out.status.code(), Some(2));
    let _gone = std::fs::remove_dir_all(&dir);
}

/// After `migrate --to SEALER` the plain key is gone. A config still saying `key_custody =
/// "file"` used to make `serve` mint a NEW key there, silently changing the gateway's identity (every paired device
/// lost it). Now `serve` exits 78 naming the config lines migrate asked for, `invite` refuses too, no plain key is
/// made, and the EndpointId stays.
#[test]
fn serve_under_a_stale_file_custody_refuses_and_never_mints_a_new_key() {
    let dir = scratch("stale-file");
    let file = config(&dir, "key_custody = \"file\"\n");
    assert!(run(&dir, &file, &["invite", "--label", "seed"])
        .status
        .success());
    let id = endpoint_id(&dir);
    let ykman = fake_ykman(&dir, "ykman", RESPONSE);
    let sealed = config(&dir, &format!("helper_ykman = \"{}\"\n", ykman.display()));
    let out = run(&dir, &sealed, &["migrate", "--to", "yk-hmac"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The config was never flipped.
    let stale = config(
        &dir,
        &format!(
            "key_custody = \"file\"\nhelper_ykman = \"{}\"\n",
            ykman.display()
        ),
    );
    let (code, stderr) = serve(&dir, &stale, Duration::from_secs(10))
        .expect("serve exits instead of minting a new key");
    assert_eq!(code, EX_CONFIG, "{stderr}");
    assert!(
        stderr.contains("key_custody = \"sealed\"") && stderr.contains("sealer = \"yk-hmac\""),
        "the refusal names migrate's config lines: {stderr}"
    );
    assert!(stderr.contains("migrate --to file"), "{stderr}");
    assert!(!reach(&dir).join("secret.key").exists(), "no new plain key");
    assert_eq!(endpoint_id(&dir), id, "the gateway keeps its identity");

    let invite = run(&dir, &stale, &["invite", "--label", "laptop"]);
    assert!(!invite.status.success());
    assert!(invite.stdout.is_empty(), "no invitation for another key");
    assert!(!reach(&dir).join("secret.key").exists());
    assert_eq!(endpoint_id(&dir), id);

    // Flipped as migrate said (`config` rewrites the one file): it serves the same key.
    let sealed = config(&dir, &format!("helper_ykman = \"{}\"\n", ykman.display()));
    assert!(serve(&dir, &sealed, Duration::from_secs(3)).is_err());
    assert_eq!(endpoint_id(&dir), id);
    let _gone = std::fs::remove_dir_all(&dir);
}

/// `migrate --to se` on a Mac whose helper is missing refuses with exit 78 and leaves the plain key where it was.
#[test]
fn migrate_to_the_enclave_without_its_helper_changes_nothing() {
    let dir = scratch("migrate-se");
    let file = config(&dir, "key_custody = \"file\"\n");
    assert!(run(&dir, &file, &["invite", "--label", "seed"])
        .status
        .success());
    let id = endpoint_id(&dir);
    let missing = std::env::current_dir()
        .unwrap()
        .join(&dir)
        .join("no-enclave-helper");
    let cfg = config(
        &dir,
        &format!("helper_enclave = \"{}\"\n", missing.display()),
    );
    let out = run(&dir, &cfg, &["migrate", "--to", "se"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(EX_CONFIG), "{said}");
    assert!(said.contains("Secure Enclave"), "{said}");
    assert!(
        reach(&dir).join("secret.key").exists(),
        "the plain key stays"
    );
    assert!(!reach(&dir).join("secret.key.sealed").exists());
    assert_eq!(endpoint_id(&dir), id);
    let _gone = std::fs::remove_dir_all(&dir);
}

/// With no Secure Enclave helper installed, the `se` sealer refuses with a plain line and seals nothing.
#[test]
fn the_secure_enclave_sealer_refuses_plainly() {
    let dir = scratch("se");
    let cfg = config(&dir, "");
    let out = run(&dir, &cfg, &["seal", "--sealer", "se"]);
    assert_eq!(out.status.code(), Some(EX_CONFIG));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Secure Enclave"), "{stderr}");
    assert!(!reach(&dir).join("secret.key.sealed").exists());
    let _gone = std::fs::remove_dir_all(&dir);
}

/// `custody doctor` opens with where the key lives in plain words; under `se` it reads the enclave
/// helper, not the smart card, and says plainly when the helper does not answer.
#[test]
fn custody_doctor_says_where_the_key_lives() {
    let dir = scratch("doctor");
    let file = config(&dir, "key_custody = \"file\"\n");
    let out = run(&dir, &file, &["custody", "doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.lines().next(),
        Some("Reach key: kept in a file only your account on this Mac can read"),
        "{stdout}"
    );
    let missing = std::env::current_dir()
        .unwrap()
        .join(&dir)
        .join("no-enclave-helper");
    let se = config(
        &dir,
        &format!(
            "sealer = \"se\"\nhelper_enclave = \"{}\"\n",
            missing.display()
        ),
    );
    let out = run(&dir, &se, &["custody", "doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.starts_with("Reach key: not sealed yet"), "{stdout}");
    assert!(
        stdout.contains("enclave: the helper did not answer"),
        "{stdout}"
    );
    assert!(!stdout.contains("card:"), "no smart card is read: {stdout}");
    let _gone = std::fs::remove_dir_all(&dir);
}

/// `custody enrol-piv` without `--yes` prints its steps (the ykman command with PIN and touch policy
/// never, no reset) and touches no card: no PC/SC call is made, so this runs on a host with no YubiKey.
#[test]
fn enrol_piv_prints_its_steps_and_needs_yes() {
    let dir = scratch("enrol");
    let ykman = fake_ykman(&dir, "ykman", RESPONSE);
    let config = config(&dir, &format!("helper_ykman = \"{}\"\n", ykman.display()));
    let out = run(&dir, &config, &["custody", "enrol-piv"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "{} piv keys generate --algorithm ECCP256 --pin-policy NEVER --touch-policy NEVER",
            ykman.display()
        )),
        "{stdout}"
    );
    // No reset and no PIN, PUK or management-key change is ever run (the "never:" line names them only).
    for verb in [
        "piv reset",
        "change-pin",
        "change-puk",
        "change-management-key",
        "access",
    ] {
        assert!(!stdout.contains(verb), "{verb}: {stdout}");
    }
    assert!(String::from_utf8_lossy(&out.stderr).contains("rerun with --yes"));
    assert!(!reach(&dir).join("piv-enrolment.json").exists());

    let out = run(&dir, &config, &["custody", "enrol-piv", "--now"]);
    assert_eq!(out.status.code(), Some(2));
    let out = run(&dir, &config, &["seal", "--sealer", "yk-otp"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("yk-piv"));
}

/// `custody attest` is the built-in attester's signer-program form. Anything on stdin that is not a
/// pairing statement is refused before a card is even listed, so this touches no smart card; a typo in the custody
/// verb names `attest` in the usage.
#[test]
fn custody_attest_refuses_anything_but_a_pairing_statement() {
    let dir = scratch("attest");
    let config = config(&dir, "");
    for stdin in ["not hex\n", "00112233\n"] {
        let mut child = Command::new(BIN)
            .arg("--state")
            .arg(dir.join("state"))
            .env("HOME", dir.join("state"))
            .args(["custody", "attest"])
            .env("VULPINE_CONFIG", &config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(stdin.as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(out.stdout.is_empty(), "nothing signed");
        assert!(
            stderr.contains("not hex") || stderr.contains("not a vulpine-reach pairing statement"),
            "{stderr}"
        );
    }
    let out = run(&dir, &config, &["custody", "attest", "--bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("custody attest [--print-key]"));
}

/// `custody doctor` names the paired devices that depend on a pinned attester key, before the
/// key leaves `[reach] attest_keys`. Plain: one `attesters:` line says how many keys are pinned and warns about any row
/// the admit re-check already refuses. `--without KEY` says which devices removing KEY would lock out, and exits 1
/// when there are any. Labels only; no key or id is printed.
#[test]
fn custody_doctor_warns_before_an_attester_key_is_removed() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("attesters");
    let reach = dir.join("state/reach");
    std::fs::create_dir_all(&reach).unwrap();
    let (key_a, key_b) = ("a1".repeat(32), "b2".repeat(32));
    let row = |label: &str, id: &str, key: &str| {
        serde_json::json!({"label": label, "endpoint_id": id, "role": "brain",
            "grants": {"alpns": [], "services": []},
            "attestation": {"kind": "ed25519", "public_key": key, "signature": "00".repeat(64), "attested_at": 5},
            "paired_at": 5, "last_seen": 6})
    };
    let (id_a, id_b, id_c) = (
        "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6",
        "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
        "5c1d0e9f4a7b8c6d2e3f40516273849a0b1c2d3e4f5061728394a5b6c7d8e9f0",
    );
    let list = serde_json::json!({"version": 3, "rows": [
        row("desk-brain", id_a, &key_a),
        row("studio-brain", id_b, &key_a),
        row("old-brain", id_c, &key_b),
    ]});
    let file = reach.join("paired.json");
    std::fs::write(&file, list.to_string()).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = config(
        &dir,
        &format!("key_custody = \"file\"\nattest_keys = \"{key_a}\"\n"),
    );

    let out = run(&dir, &cfg, &["custody", "doctor"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("attesters: 1 pinned key"), "{stdout}");
    assert!(
        stdout.contains(
            "1 paired device is attested by a key that is not pinned and is refused: old-brain"
        ),
        "{stdout}"
    );

    let out = run(&dir, &cfg, &["custody", "doctor", "--without", &key_a]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("attesters: removing that key would lock out 2 paired devices: desk-brain, studio-brain"),
        "{stdout}"
    );

    let out = run(&dir, &cfg, &["custody", "doctor", "--without", &key_b]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("attesters: removing that key would lock out no paired device"),
        "{stdout}"
    );
    // (The exit code also carries the card's state, which no test host has: only the lines are asserted.)
    for secret in [&key_a, &key_b] {
        assert!(!stdout.contains(secret.as_str()), "no key is printed");
    }
    for id in [id_a, id_b, id_c] {
        assert!(!stdout.contains(id), "no id is printed");
    }
    let bad = run(&dir, &cfg, &["custody", "doctor", "--without", "nothex"]);
    assert_eq!(bad.status.code(), Some(2));
    let _gone = std::fs::remove_dir_all(&dir);
}
