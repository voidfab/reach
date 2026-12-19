//! Tests of the `[reach]` keys `settings.rs` reads.

use super::*;

#[test]
fn no_table_is_off() {
    let s = HelperSettings::parse("[relay]\nbridge = \"x\"\n").unwrap();
    assert!(!s.enabled);
    assert!(s.relay_url.is_none());
    assert!(s.invite_direct);
    assert_eq!(s.relay_allowlist, crate::allowlist::Mode::Off);
}

#[test]
fn discovery_is_off_unless_listed_and_an_unknown_word_is_refused() {
    let read = |text: &str| HelperSettings::parse(text).map(|s| s.discovery);
    assert_eq!(read("[reach]\n"), Ok(Vec::new()));
    assert_eq!(read("[reach]\ndiscovery = []\n"), Ok(Vec::new()));
    assert!(!HelperSettings::parse("[reach]\n").unwrap().wake_sign);
    assert!(
        HelperSettings::parse("[reach]\nwake_sign = true\n")
            .unwrap()
            .wake_sign
    );
    assert_eq!(
        read("[reach]\ndiscovery = [\"dnssd\"] # found on the LAN\n"),
        Ok(vec!["dnssd"])
    );
    assert_eq!(
        read("[reach]\ndiscovery = [\"dnssd\", \"dnssd\"]\n"),
        Ok(vec!["dnssd"])
    );
    for bad in ["\"dnssd\"", "[dnssd]", "[\"mdns\"]", "true"] {
        assert!(
            read(&format!("[reach]\ndiscovery = {bad}\n")).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn reads_invite_direct_and_the_allowlist_toggle() {
    let s = HelperSettings::parse(
        "[reach]\ninvite_direct = false\nrelay_allowlist = \"local\"\nhelper_port = 7843\n",
    )
    .unwrap();
    assert!(!s.invite_direct);
    assert_eq!(s.relay_allowlist, crate::allowlist::Mode::Local);
    assert_eq!(s.port, Some(7843));
    assert!(HelperSettings::parse("[reach]\nrelay_allowlist = \"on\"\n").is_err());
    assert_eq!(
        HelperSettings::parse("[reach]\nhelper_port = 0\n")
            .unwrap()
            .port,
        None,
        "0 asks for a random port"
    );
    assert!(HelperSettings::parse("[reach]\nhelper_port = 70000\n").is_err());
    assert_eq!(
        HelperSettings::parse("[reach]\n").unwrap().port,
        Some(DEFAULT_HELPER_PORT),
        "unset pins the default port"
    );
}

#[test]
fn reads_the_relay_access_answerer_both_or_neither() {
    assert!(HelperSettings::parse("[reach]\n")
        .unwrap()
        .relay_access
        .is_none());
    let s = HelperSettings::parse(
        "[reach]\nrelay_access_listen = \"192.0.2.2:7844\"\nrelay_access_from = \"198.51.100.9, 198.51.100.10\"\n",
    )
    .unwrap();
    let (listen, from) = s.relay_access.unwrap();
    assert_eq!(listen.port(), 7844);
    assert_eq!(from.len(), 2);
    assert!(HelperSettings::parse("[reach]\nrelay_access_listen = \"192.0.2.2:7844\"\n").is_err());
    assert!(HelperSettings::parse("[reach]\nrelay_access_from = \"198.51.100.9\"\n").is_err());
    assert!(HelperSettings::parse(
        "[reach]\nrelay_access_listen = \"hub\"\nrelay_access_from = \"198.51.100.9\"\n"
    )
    .is_err());
}

#[test]
fn the_helper_keys_are_read_beside_the_relays() {
    let text = "[reach]\nenabled = true # on\nroutes = [\"ssh\"]\n\
                helper_relay_url = \"https://relay.reach.invalid\"\n\
                helper_ws = \"127.0.0.1:8787\" # the ws port\n\
                helper_services = \"echo=127.0.0.1:9000, tts=[::1]:9001\"\n[other]\nhelper_ws = \"x\"\n";
    let s = HelperSettings::parse(text).unwrap();
    assert!(s.enabled);
    assert_eq!(
        s.relay_url.unwrap().to_string(),
        "https://relay.reach.invalid/"
    );
    assert_eq!(s.targets.ws, Some("127.0.0.1:8787".parse().unwrap()));
    assert!(!s.ws_from_registry);
    assert_eq!(s.targets.services.len(), 2);
    assert!(s.targets.relay.is_none());
}

#[test]
fn ws_resolves_from_service_registry_without_helper_ws() {
    let mut s = HelperSettings::parse("[reach]\nenabled = true\n").unwrap();
    assert!(s.ws_from_registry);
    assert_eq!(s.targets.ws, Some("127.0.0.1:28780".parse().unwrap()));
    assert!(s.targets.ws_socket.is_none());

    let picked: SocketAddr = "127.0.0.1:41234".parse().unwrap();
    let empty_root = Path::new(".t/nonexistent-reach-ws-root");
    s.resolve_ws_target(empty_root, Some(picked));
    assert_eq!(s.targets.ws, Some(picked));

    let docs = HelperSettings::parse("[reach]\nhelper_services = \"docs\"\n").unwrap();
    assert_eq!(
        docs.targets.services["docs"],
        "127.0.0.1:7806".parse().unwrap()
    );
    assert!(HelperSettings::parse("[reach]\nhelper_services = \"7806\"\n").is_err());
}

#[test]
fn a_target_off_loopback_is_refused() {
    let err = HelperSettings::parse("[reach]\nhelper_ws = \"192.0.2.12:8787\"\n").unwrap_err();
    assert!(err.contains("loopback"), "{err}");
    assert!(
        HelperSettings::parse("[reach]\nhelper_services = \"bad name=127.0.0.1:1\"\n").is_err()
    );
    assert!(HelperSettings::parse("[reach]\nenabled = yes\n").is_err());
}

#[test]
fn the_tcp_allow_list_is_loopback_and_knows_ssh() {
    let s = HelperSettings::parse("[reach]\nhelper_tcp = \"ssh, git=127.0.0.1:2222\"\n").unwrap();
    assert_eq!(s.targets.tcp["ssh"], "127.0.0.1:22".parse().unwrap());
    assert_eq!(s.targets.tcp["git"], "127.0.0.1:2222".parse().unwrap());
    assert!(s.targets.services.is_empty());
    let off = HelperSettings::parse("[reach]\nhelper_tcp = \"ssh=192.0.2.4:22\"\n").unwrap_err();
    assert!(off.contains("loopback"), "{off}");
    // Only ssh is known bare; a bare name is never a raw port, and quic/1's table knows no bare names.
    assert!(HelperSettings::parse("[reach]\nhelper_tcp = \"telnet\"\n").is_err());
    assert!(HelperSettings::parse("[reach]\nhelper_tcp = \"22\"\n").is_err());
    assert!(HelperSettings::parse("[reach]\nhelper_services = \"ssh\"\n").is_err());
    assert!(HelperSettings::parse("[reach]\nhelper_tcp = \"ssh, ssh=127.0.0.1:22\"\n").is_err());
    assert!(HelperSettings::parse("[reach]\n")
        .unwrap()
        .targets
        .tcp
        .is_empty());
}

#[test]
fn custody_defaults_to_sealed_and_sensitive() {
    let s = HelperSettings::parse("[reach]\nenabled = true\n").unwrap();
    assert_eq!(s.custody, KeyCustody::Sealed);
    assert_eq!(s.sealer, SealerKind::YkHmac);
    assert_eq!(s.attest.mode, AttestMode::Sensitive);
    assert!(s.attest.keys.is_empty() && s.ykman.is_none());
    let key = "ab".repeat(32);
    let s = HelperSettings::parse(&format!(
        "[reach]\nkey_custody = \"file\"\nattest = \"off\"\nhelper_ykman = \"/opt/x/ykman\"\nattest_keys = \"{key}\"\n"
    ))
    .unwrap();
    assert_eq!(s.custody, KeyCustody::File);
    assert_eq!(s.attest.mode, AttestMode::Off);
    assert_eq!(s.attest.keys, vec![vec![0xab; 32]]);
    assert_eq!(s.ykman, Some(PathBuf::from("/opt/x/ykman")));
    // The PIV sealer over the smart-card interface.
    let s = HelperSettings::parse("[reach]\nsealer = \"yk-piv\"\n").unwrap();
    assert_eq!(s.sealer, SealerKind::YkPiv);
    // The Secure Enclave sealer and its helper's path.
    let s = HelperSettings::parse(
        "[reach]\nsealer = \"se\"\nhelper_enclave = \"/opt/x/vulpine-enclave\"\n",
    )
    .unwrap();
    assert_eq!(s.sealer, SealerKind::Se);
    assert_eq!(s.enclave, Some(PathBuf::from("/opt/x/vulpine-enclave")));
    assert!(HelperSettings::parse("[reach]\nhelper_enclave = \"vulpine-enclave\"\n").is_err());
    for bad in [
        "key_custody = \"plain\"",
        "sealer = \"yk-otp\"",
        "helper_ykman = \"ykman\"",
        "attest = \"always\"",
        "attest_keys = \"abc\"",
    ] {
        assert!(
            HelperSettings::parse(&format!("[reach]\n{bad}\n")).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn the_brain_keys_are_off_by_default_and_loopback_only() {
    let s = HelperSettings::parse("[reach]\nenabled = true\n").unwrap();
    assert!(s.brain_link.is_none());
    assert_eq!(s.brain, BrainSettings::default());
    assert_eq!(s.brain.custody, KeyCustody::Sealed);
    let s = HelperSettings::parse(
        "[reach]\nhelper_brain = \"127.0.0.1:8790\"\nbrain_command = \"/opt/x/pi\"\n\
         brain_args = \"--mode  rpc\"\nbrain_key_custody = \"file\"\n",
    )
    .unwrap();
    assert_eq!(s.brain_link, Some("127.0.0.1:8790".parse().unwrap()));
    assert_eq!(s.brain.command, Some(PathBuf::from("/opt/x/pi")));
    assert_eq!(s.brain.args, ["--mode", "rpc"]);
    assert_eq!(s.brain.custody, KeyCustody::File);
    assert_eq!(s.brain.launch, crate::brain_launch::LaunchMode::Fixed);
    let s = HelperSettings::parse("[reach]\nbrain_launch = \"gateway\"\n").unwrap();
    assert_eq!(s.brain.launch, crate::brain_launch::LaunchMode::Gateway);
    // The helper's own custody is untouched by the brain's.
    assert_eq!(s.custody, KeyCustody::Sealed);
    // The unspecified address, written as the integer zero: the parser must refuse it; nothing binds.
    let unspecified = format!("helper_brain = \"{}:8790\"", std::net::Ipv4Addr::from(0u32));
    for bad in [
        "helper_brain = \"192.0.2.12:8790\"",
        unspecified.as_str(),
        "brain_command = \"pi\"",
        "brain_key_custody = \"plain\"",
        "brain_launch = \"any\"",
    ] {
        assert!(
            HelperSettings::parse(&format!("[reach]\n{bad}\n")).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn delegations_are_off_by_default_and_capped_at_an_hour() {
    let s = HelperSettings::parse("[reach]\nenabled = true\n").unwrap();
    assert!(!s.delegations.enabled);
    assert_eq!(s.delegations.max_live.as_secs(), 3600);
    let s =
        HelperSettings::parse("[reach]\ndelegations = true\ndelegate_max_live = 600\n").unwrap();
    assert!(s.delegations.enabled);
    assert_eq!(s.delegations.max_live.as_secs(), 600);
    for bad in [
        "delegations = yes",
        "delegate_max_live = 0",
        "delegate_max_live = 3601",
        "delegate_max_live = \"60\"",
    ] {
        assert!(
            HelperSettings::parse(&format!("[reach]\n{bad}\n")).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn the_relay_command_is_an_absolute_program_and_excludes_the_relay_port() {
    let settings = HelperSettings::parse(
        "[reach]\nhelper_relay_command = \"/opt/v/vulpine-voice-gateway\"\nhelper_relay_args = \"relay-bridge\"\n",
    )
    .unwrap();
    assert_eq!(
        settings.relay_command,
        Some(crate::ChildCommand {
            program: PathBuf::from("/opt/v/vulpine-voice-gateway"),
            args: vec!["relay-bridge".to_string()],
        })
    );
    assert!(settings.targets.relay.is_none());
    for (text, needle) in [
        (
            "helper_relay_command = \"vulpine-voice-gateway\"",
            "absolute",
        ),
        (
            "helper_relay_args = \"relay-bridge\"",
            "needs helper_relay_command",
        ),
        (
            "helper_relay_command = \"/x/g\"\nhelper_relay_bridge = \"127.0.0.1:8799\"",
            "both",
        ),
    ] {
        let err = HelperSettings::parse(&format!("[reach]\n{text}\n")).unwrap_err();
        assert!(err.contains(needle), "{text}: {err}");
    }
}

#[test]
fn mcp_is_off_by_default_and_its_limits_hold_their_caps() {
    let s = HelperSettings::parse("").unwrap();
    assert_eq!(s.mcp, crate::mcp::McpOptions::default());
    assert!(!s.mcp.enabled);
    let s = HelperSettings::parse(
        "[reach]\nmcp = true\nhelper_mcp_command = \"/opt/v/vulpine-agent-link\"\nhelper_mcp_args = \"stdio\"\nmcp_max_frame = 262144\nmcp_machine_sessions = 2\nmcp_sessions = 8\n",
    )
    .unwrap();
    assert!(s.mcp.enabled);
    assert_eq!(
        s.mcp.command,
        Some(crate::ChildCommand {
            program: PathBuf::from("/opt/v/vulpine-agent-link"),
            args: vec!["stdio".into()],
        })
    );
    assert_eq!(
        (s.mcp.max_frame, s.mcp.machine_sessions, s.mcp.sessions),
        (262_144, 2, 8)
    );
    for (bad, says) in [
        ("mcp = \"on\"", "must be true or false"),
        (
            "helper_mcp_command = \"vulpine-agent-link\"",
            "absolute path",
        ),
        ("helper_mcp_args = \"stdio\"", "needs helper_mcp_command"),
        ("mcp_max_frame = 262145", "1 to 262144"),
        ("mcp_max_frame = 0", "1 to 262144"),
        ("mcp_machine_sessions = 17", "1 to 16"),
        ("mcp_sessions = 65", "1 to 64"),
    ] {
        let err = HelperSettings::parse(&format!("[reach]\n{bad}\n")).unwrap_err();
        assert!(err.contains(says), "{bad}: {err}");
    }
}

#[test]
fn blobs_is_off_by_default_and_its_cap_is_bounded() {
    let s = HelperSettings::parse("").unwrap();
    assert_eq!(s.blobs, crate::blobs::BlobsOptions::default());
    assert!(!s.blobs.enabled);
    assert_eq!(s.blobs.max_bytes, 1 << 30);
    let s = HelperSettings::parse("[reach]\nblobs = true\nblobs_max_bytes = 4096\n").unwrap();
    assert!(s.blobs.enabled);
    assert_eq!(s.blobs.max_bytes, 4096);
    for bad in [
        "blobs = 1",
        "blobs_max_bytes = 0",
        "blobs_max_bytes = 68719476737",
    ] {
        assert!(
            HelperSettings::parse(&format!("[reach]\n{bad}\n")).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn voice_is_off_by_default_and_a_plain_boolean() {
    assert!(!HelperSettings::parse("").unwrap().voice);
    assert!(
        !HelperSettings::parse("[reach]\nenabled = true\n")
            .unwrap()
            .voice
    );
    assert!(
        HelperSettings::parse("[reach]\nvoice = true # on\n")
            .unwrap()
            .voice
    );
    let err = HelperSettings::parse("[reach]\nvoice = \"on\"\n").unwrap_err();
    assert!(err.contains("voice must be true or false"), "{err}");
}

#[test]
fn same_host_is_off_by_default_and_a_plain_boolean() {
    assert!(!HelperSettings::parse("").unwrap().same_host);
    let on = HelperSettings::parse("[reach]\nsame_host = true\n").unwrap();
    assert!(on.same_host);
    assert!(HelperSettings::parse("[reach]\nsame_host = \"yes\"\n").is_err());
}

#[test]
fn presence_is_off_by_default_and_a_plain_boolean() {
    assert!(
        !HelperSettings::parse("[reach]\nenabled = true\n")
            .unwrap()
            .presence
    );
    assert!(
        HelperSettings::parse("[reach]\npresence = true # beats\n")
            .unwrap()
            .presence
    );
    let err = HelperSettings::parse("[reach]\npresence = \"yes\"\n").unwrap_err();
    assert!(err.contains("presence must be true or false"), "{err}");
}

#[test]
fn the_state_root_follows_the_environment_then_the_home() {
    let home = Path::new("/nonexistent-home");
    let env = |name: &str| (name == "REACH_STATE_DIR").then(|| "/s".to_string());
    assert_eq!(state_root(home, env), PathBuf::from("/s"));
    assert_eq!(
        state_root(home, |_| None),
        PathBuf::from("/nonexistent-home/.local/state/reach")
    );
    assert_eq!(
        config_path(home, |_| None),
        PathBuf::from("/nonexistent-home/.config/reach/reach.toml")
    );
    let env = |name: &str| (name == "REACH_CONFIG").then(|| "~/elsewhere.toml".to_string());
    assert_eq!(
        config_path(home, env),
        PathBuf::from("/nonexistent-home/elsewhere.toml")
    );
}

/// A product's own names: each variable in order, then each folder in order (the first that exists, else the first).
#[test]
fn a_products_names_are_read_in_their_order() {
    let names = crate::names::Names {
        state_env: &["NEW_STATE", "OLD_STATE"],
        state_roots: &["new", "old"],
        config_env: &["NEW_CONFIG", "OLD_CONFIG"],
        config_roots: &["new", "old"],
        config_file: "product.toml",
        env_prefixes: &["NEW_"],
    };
    let home = crate::pairing::tests::scratch("product-names");
    let env = |name: &str| (name == "OLD_STATE").then(|| "/old-state".to_string());
    assert_eq!(
        state_root_in(&names, &home, env),
        PathBuf::from("/old-state")
    );
    let both = |name: &str| match name {
        "NEW_STATE" => Some("/new-state".to_string()),
        "OLD_STATE" => Some("/old-state".to_string()),
        _ => None,
    };
    assert_eq!(
        state_root_in(&names, &home, both),
        PathBuf::from("/new-state")
    );
    let blank = |name: &str| (name == "NEW_STATE").then(String::new);
    assert_eq!(
        state_root_in(&names, &home, blank),
        home.join(".local/state/new")
    );
    std::fs::create_dir_all(home.join(".local/state/old")).unwrap();
    assert_eq!(
        state_root_in(&names, &home, |_| None),
        home.join(".local/state/old")
    );
    std::fs::create_dir_all(home.join(".config/old")).unwrap();
    assert_eq!(
        config_path_in(&names, &home, |_| None),
        home.join(".config/old/product.toml")
    );
    let env = |name: &str| (name == "OLD_CONFIG").then(|| "/c.toml".to_string());
    assert_eq!(config_path_in(&names, &home, env), PathBuf::from("/c.toml"));
}

/// The holder is off until `[reach] hold = true`.
#[test]
fn hold_is_off_by_default_and_a_boolean() {
    assert!(!HelperSettings::parse("[reach]\n").unwrap().hold);
    assert!(
        HelperSettings::parse("[reach]\nhold = true\n")
            .unwrap()
            .hold
    );
    assert!(HelperSettings::parse("[reach]\nhold = 1\n").is_err());
}

#[test]
fn helper_relay_url_pins_https_or_loopback_http() {
    for good in [
        "https://relay.example",
        "http://127.0.0.1:9",
        "http://[::1]:9",
        "http://localhost:9",
    ] {
        let parsed = HelperSettings::parse(&format!("[reach]\nhelper_relay_url = \"{good}\"\n"));
        assert!(parsed.is_ok(), "{good}: {parsed:?}");
    }
    for bad in [
        "http://relay.example",
        "ws://relay.example",
        "wss://relay.example",
        "ftp://relay.example",
        "http://localhost.example:9",
    ] {
        let parsed = HelperSettings::parse(&format!("[reach]\nhelper_relay_url = \"{bad}\"\n"));
        assert!(parsed.is_err(), "{bad}");
    }
}

/// `pq` prefers the hybrid key exchange by default; `require` is the only other word.
#[test]
fn pq_prefers_by_default_and_reads_require() {
    use crate::pq::PqPolicy;
    assert_eq!(
        HelperSettings::parse("[reach]\n").unwrap().pq,
        PqPolicy::Prefer
    );
    let read = |line: &str| HelperSettings::parse(&format!("[reach]\n{line}\n")).map(|s| s.pq);
    assert_eq!(read("pq = \"prefer\""), Ok(PqPolicy::Prefer));
    assert_eq!(read("pq = \"require\""), Ok(PqPolicy::Require));
    for bad in ["pq = \"off\"", "pq = require", "pq = true"] {
        assert!(read(bad).is_err(), "{bad}");
    }
}
