//! The brain mode at the binary: `vulpine-reach brain`
//! keeps the brain's key in its own folder, sealed like the helper's, and `brain serve` never falls back to a plain key.
//!
//! No YubiKey is touched: `helper_ykman` points at a stand-in script under the crate's short relative `.t` folder that
//! answers like `ykman otp calculate`. The relay is a loopback discard port; nothing leaves the machine.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use iroh::{EndpointAddr, SecretKey};
use reach_helper::brain::{brain_store, BRAIN_DIR};

const BIN: &str = env!("CARGO_BIN_EXE_vulpine-reach");
const EX_CONFIG: i32 = 78;
const RESPONSE: &str = "0b5e7a1d2c3f405162738495a6b7c8d9e0f1a2b3";
/// How long a brain process may take to exit. The poll returns the moment it exits; this bound only ever fires when
/// the exit never comes. A 10 s bound failed on a loaded build host: a process that starts
/// slowly under load is not a brain that keeps serving, so the bound is the loaded budget.
const EXIT_WITHIN: Duration = Duration::from_secs(60);

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("bc{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fake_ykman(dir: &Path) -> PathBuf {
    let path = std::env::current_dir().unwrap().join(dir).join("ykman");
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\n[ \"$1 $2 $3\" = \"otp calculate 2\" ] || exit 2\nprintf '%s\\n' {RESPONSE}\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn config(dir: &Path, extra: &str) -> PathBuf {
    let path = dir.join("reach.toml");
    std::fs::write(
        &path,
        format!(
            "[reach]\nenabled = true\nhelper_relay_url = \"http://127.0.0.1:9\"\n\
             brain_command = \"/bin/cat\"\n{extra}"
        ),
    )
    .unwrap();
    path
}

fn command(dir: &Path, config: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.arg("--state")
        .arg(dir.join("state"))
        .env("HOME", dir.join("state"))
        .args(args)
        .env("VULPINE_CONFIG", config)
        .stdin(Stdio::null());
    cmd
}

fn run(dir: &Path, config: &Path, args: &[&str]) -> Output {
    command(dir, config, args).output().unwrap()
}

/// Run `brain serve`; one still running after `within` is killed and reported as serving.
fn brain_serve(dir: &Path, config: &Path, within: Duration) -> Result<(i32, String), String> {
    let mut child = command(dir, config, &["brain", "serve"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut stderr = String::new();
            let _read = child.stderr.take().unwrap().read_to_string(&mut stderr);
            return Ok((status.code().unwrap_or(-1), stderr));
        }
        if start.elapsed() > within {
            let _killed = child.kill();
            let _reaped = child.wait();
            return Err("the brain kept serving".to_string());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The brain has paired with a gateway: its own store holds the gateway's address (what `brain pair` saves).
fn paired_with_a_gateway(dir: &Path) {
    let store = brain_store(&dir.join("state")).unwrap();
    let relay = "http://127.0.0.1:9".parse().unwrap();
    let gateway = EndpointAddr::new(SecretKey::generate().public()).with_relay_url(relay);
    store.save_gateway("home", &gateway).unwrap();
}

fn id_in(dir: &Path, folder: &str) -> String {
    std::fs::read_to_string(dir.join("state").join(folder).join("endpoint.id"))
        .unwrap()
        .trim()
        .to_string()
}

#[test]
fn brain_serve_is_off_until_enabled_and_needs_a_command_and_a_gateway() {
    let dir = scratch("off");
    let off = dir.join("off.toml");
    std::fs::write(&off, "[reach]\nbrain_command = \"/bin/cat\"\n").unwrap();
    let (code, stderr) = brain_serve(&dir, &off, EXIT_WITHIN).expect("exits");
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.contains("reach is off"), "{stderr}");

    let no_command = dir.join("no-command.toml");
    std::fs::write(&no_command, "[reach]\nenabled = true\n").unwrap();
    let (code, stderr) = brain_serve(&dir, &no_command, EXIT_WITHIN).expect("exits");
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("brain_command"), "{stderr}");

    let cfg = config(&dir, "");
    let (code, stderr) = brain_serve(&dir, &cfg, EXIT_WITHIN).expect("exits");
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("not paired"), "{stderr}");
}

/// The brain's key is sealed by default: no envelope is exit 78 and no plain key is made; a plain key beside the
/// envelope is exit 78 too.
#[test]
fn brain_serve_exits_78_without_its_sealed_key_and_never_falls_back() {
    let dir = scratch("sealed");
    let ykman = fake_ykman(&dir);
    let cfg = config(&dir, &format!("helper_ykman = \"{}\"\n", ykman.display()));
    paired_with_a_gateway(&dir);
    let (code, stderr) = brain_serve(&dir, &cfg, EXIT_WITHIN).expect("exits");
    assert_eq!(code, EX_CONFIG, "{stderr}");
    assert!(stderr.contains("not sealed"), "{stderr}");
    let brain_dir = dir.join("state").join(BRAIN_DIR);
    assert!(
        !brain_dir.join("secret.key").exists(),
        "no plain key is made"
    );

    let sealed = run(&dir, &cfg, &["brain", "seal", "--sealer", "yk-hmac"]);
    assert!(sealed.status.success(), "{sealed:?}");
    assert!(String::from_utf8_lossy(&sealed.stderr).contains("the brain must pair again"));
    std::fs::write(
        brain_dir.join("secret.key"),
        format!("{}\n", "11".repeat(32)),
    )
    .unwrap();
    std::fs::set_permissions(
        brain_dir.join("secret.key"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let (code, stderr) = brain_serve(&dir, &cfg, EXIT_WITHIN).expect("exits");
    assert_eq!(code, EX_CONFIG, "{stderr}");

    // With the plain key gone, the sealed brain unseals and serves (killed here once it is up).
    std::fs::remove_file(brain_dir.join("secret.key")).unwrap();
    assert!(brain_serve(&dir, &cfg, Duration::from_secs(3)).is_err());
}

/// The brain's own folder: sealing the brain's key leaves the helper's folder alone, and the two keys differ.
#[test]
fn the_brain_key_is_never_the_helpers() {
    let dir = scratch("two");
    let ykman = fake_ykman(&dir);
    let cfg = config(&dir, &format!("helper_ykman = \"{}\"\n", ykman.display()));
    let helper = run(&dir, &cfg, &["seal", "--sealer", "yk-hmac"]);
    assert!(helper.status.success(), "{helper:?}");
    let helper_id = id_in(&dir, "reach");
    let brain = run(&dir, &cfg, &["brain", "seal", "--sealer", "yk-hmac"]);
    assert!(brain.status.success(), "{brain:?}");
    assert_ne!(id_in(&dir, BRAIN_DIR), helper_id);
    assert_eq!(
        id_in(&dir, "reach"),
        helper_id,
        "the helper's key is untouched"
    );
    assert!(!dir.join("state/reach/secret.key").exists());
    assert!(!dir
        .join("state")
        .join(BRAIN_DIR)
        .join("secret.key")
        .exists());
}
