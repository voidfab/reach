//! `vulpine-reach --help` and `--version`: what someone who has just built the program types first.
//! Both answer on stdout with exit 0 and leave nothing behind: no state folder, no key.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("he{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

/// The program with `home` as its home folder and no other environment.
fn reach(program: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(program)
        .env_clear()
        .env("HOME", home)
        .args(args)
        .output()
        .unwrap()
}

fn built() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_vulpine-reach"))
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn is_empty(dir: &Path) -> bool {
    std::fs::read_dir(dir).unwrap().next().is_none()
}

#[test]
fn help_goes_to_stdout_one_verb_a_line_and_makes_nothing() {
    let home = scratch("help");
    let config = home.join(".config/vulpine/reach.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(&config, "").unwrap();
    for ask in [&["--help"][..], &["-h"], &["help"]] {
        let out = reach(&built(), &home, ask);
        let said = stdout(&out);
        assert_eq!(out.status.code(), Some(0), "{ask:?}");
        assert!(out.stderr.is_empty(), "{ask:?}");
        for line in ["  serve", "  open TARGET", "  hold", "  proxy SERVICE"] {
            assert!(said.lines().any(|l| l == line), "{ask:?}: {line}: {said}");
        }
        // Our own text fits a terminal; the config and state lines are as long as the reader's home path.
        let home_path = home.to_str().unwrap();
        let ours = |l: &&str| !l.contains(home_path);
        assert!(said.lines().filter(ours).all(|l| l.len() <= 120), "{said}");
        // Where its config and its state are, so the first question after "what can it do" is answered too.
        assert!(said.contains(config.to_str().unwrap()), "{said}");
        assert!(said.contains(".local/state/vulpine"), "{said}");
        let there: Vec<_> = std::fs::read_dir(&home).unwrap().collect();
        assert_eq!(there.len(), 1, "{ask:?} left something in the home");
    }
}

#[test]
fn help_after_a_state_folder_names_it_and_does_not_make_it() {
    let home = scratch("state");
    let state = home.join("elsewhere");
    let out = reach(
        &built(),
        &home,
        &["--state", state.to_str().unwrap(), "--help"],
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("elsewhere"));
    assert!(!state.exists());
}

#[test]
fn version_is_the_packages() {
    let home = scratch("version");
    let out = reach(&built(), &home, &["--version"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        stdout(&out),
        format!("vulpine-reach {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(is_empty(&home));
}

/// The models preset runs the installed `vulpine`, which installs keep under the state root.
#[cfg(feature = "blobs")]
#[test]
fn the_models_preset_finds_the_installed_vulpine_command() {
    use std::os::unix::fs::PermissionsExt;
    // A copy, so that no `vulpine` built beside this binary is the one found.
    let folder = scratch("models");
    let program = folder.join("vulpine-reach");
    std::fs::copy(built(), &program).unwrap();
    let share = |home: &Path| {
        let out = reach(&program, home, &["blobs", "share", "--preset", "models"]);
        assert_eq!(out.status.code(), Some(1));
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let home = folder.join("home");
    let bin = home.join(".local/state/vulpine/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let command = bin.join("vulpine");
    std::fs::write(&command, "#!/bin/sh\necho the stand-in ran >&2\nexit 3\n").unwrap();
    std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o755)).unwrap();
    let said = share(&home);
    assert!(said.contains("the stand-in ran"), "{said}");
    let bare = folder.join("home-bare");
    std::fs::create_dir_all(&bare).unwrap();
    let said = share(&bare);
    assert!(
        said.contains("no vulpine CLI (--vulpine PATH; looked at "),
        "{said}"
    );
    assert!(said.contains(".local/state/vulpine/bin/vulpine"), "{said}");
}
