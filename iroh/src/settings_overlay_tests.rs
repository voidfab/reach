use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::pairing::tests::scratch;

/// A home whose gateway state folder holds `body` as the overlay, mode `mode`.
fn home_with(name: &str, body: &str, mode: u32) -> PathBuf {
    let home = scratch(name);
    let dir = home.join(".local/state/reach");
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join(OVERLAY_FILE);
    fs::write(&file, body).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
    home
}

fn toml_on() -> HelperSettings {
    HelperSettings::parse("[reach]\nenabled = true\n").unwrap()
}

#[test]
fn an_overlay_reach_enabled_false_turns_a_toml_enabled_true_off() {
    let home = home_with(
        "off",
        r#"{"schema": 1, "fields": {"reach.enabled": false, "presence.enabled": true}}"#,
        0o600,
    );
    let mut settings = toml_on();
    let (source, line) = apply_from_home(&mut settings, &home);
    assert!(!settings.enabled);
    assert_eq!(source, Source::Overlay);
    let line = line.unwrap();
    assert!(
        line.contains("enabled = false") && line.contains("reach.toml says true"),
        "{line}"
    );
}

#[test]
fn an_overlay_true_turns_a_toml_off_on_and_an_agreeing_overlay_says_nothing() {
    let home = home_with(
        "on",
        r#"{"schema": 1, "fields": {"reach.enabled": true}}"#,
        0o600,
    );
    let mut off = HelperSettings::parse("").unwrap();
    assert_eq!(apply_from_home(&mut off, &home).0, Source::Overlay);
    assert!(off.enabled);
    let mut on = toml_on();
    assert_eq!(apply_from_home(&mut on, &home), (Source::Overlay, None));
    assert!(on.enabled);
}

#[test]
fn no_overlay_or_no_key_keeps_the_config_files_value() {
    let bare = scratch("bare");
    let mut settings = toml_on();
    assert_eq!(apply_from_home(&mut settings, &bare), (Source::Toml, None));
    assert!(settings.enabled);
    let other = home_with(
        "other",
        r#"{"schema": 1, "fields": {"presence.enabled": false}}"#,
        0o600,
    );
    assert_eq!(apply_from_home(&mut settings, &other), (Source::Toml, None));
    assert!(settings.enabled);
    let empty = home_with("nofields", r#"{"schema": 1}"#, 0o600);
    assert_eq!(apply_from_home(&mut settings, &empty), (Source::Toml, None));
}

#[test]
fn an_unreadable_overlay_never_turns_reach_on_and_logs_one_line() {
    for (name, body, mode, says) in [
        ("json", "{not json", 0o600, "JSON"),
        (
            "schema",
            r#"{"schema": 2, "fields": {"reach.enabled": true}}"#,
            0o600,
            "schema",
        ),
        (
            "mode",
            r#"{"schema": 1, "fields": {"reach.enabled": true}}"#,
            0o644,
            "0600",
        ),
        (
            "word",
            r#"{"schema": 1, "fields": {"reach.enabled": "true"}}"#,
            0o600,
            "not true or false",
        ),
        (
            "fields",
            r#"{"schema": 1, "fields": ["reach.enabled"]}"#,
            0o600,
            "not an object",
        ),
    ] {
        let home = home_with(name, body, mode);
        let mut settings = HelperSettings::parse("").unwrap();
        let (source, line) = apply_from_home(&mut settings, &home);
        assert!(!settings.enabled, "{name}");
        assert_eq!(source, Source::Toml, "{name}");
        let line = line.unwrap();
        assert!(
            line.contains(says) && line.contains("stays reach.toml's false"),
            "{name}: {line}"
        );
    }
}

#[test]
fn an_oversized_or_non_file_overlay_is_unreadable() {
    let big = home_with("big", &" ".repeat(OVERLAY_MAX_BYTES as usize + 1), 0o600);
    let dir = gateway_state_dir(&big).unwrap();
    assert!(read_enabled(&dir).unwrap_err().contains("larger"));
    let home = scratch("dir");
    fs::create_dir_all(home.join(".local/state/reach").join(OVERLAY_FILE)).unwrap();
    let dir = gateway_state_dir(&home).unwrap();
    assert_eq!(read_enabled(&dir).unwrap_err(), "not a regular file");
}

#[test]
fn the_state_folder_follows_the_gateways_rule() {
    let home = scratch("roots");
    assert_eq!(
        gateway_state_dir(&home),
        Some(home.join(".local/state/reach"))
    );
    // A product's own names: its folders in order, the first that exists, else the first.
    let names = Names {
        state_roots: &["current", "older", "oldest"],
        ..names::REACH
    };
    let state = home.join(".local/state");
    let (current, older, oldest) = (
        state.join("current"),
        state.join("older"),
        state.join("oldest"),
    );
    assert_eq!(gateway_state_dir_in(&names, &home), Some(current.clone()));
    fs::create_dir_all(&oldest).unwrap();
    assert_eq!(gateway_state_dir_in(&names, &home), Some(oldest));
    fs::create_dir_all(&older).unwrap();
    assert_eq!(gateway_state_dir_in(&names, &home), Some(older));
    fs::create_dir_all(&current).unwrap();
    assert_eq!(gateway_state_dir_in(&names, &home), Some(current));
    // A home under the external-volume root (built, so no drive literal sits in the source).
    assert_eq!(
        gateway_state_dir(&Path::new("/Volumes").join("x").join("home")),
        None
    );
}
