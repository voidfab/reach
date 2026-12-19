//! The hello, accept and naming rules, offline (the wire is proved in tests/mcp.rs).

use super::*;

fn hello(json: &str) -> Result<(Hello, Framing), &'static str> {
    check_hello(json.as_bytes(), "claude-code")
}

#[test]
fn a_hello_is_checked_against_the_delegations_kind_and_its_words() {
    let (h, framing) = hello(r#"{"v":1,"kind":"claude-code","label":"docs"}"#).unwrap();
    assert_eq!(h.label.as_deref(), Some("docs"));
    assert_eq!(framing, Framing::Len32, "no framing named: len32");
    assert_eq!(hello("not json"), Err("hello"));
    assert_eq!(hello(r#"{"v":2,"kind":"claude-code"}"#), Err("version"));
    assert_eq!(hello(r#"{"kind":"claude-code"}"#), Err("version"));
    assert_eq!(hello(r#"{"v":1,"kind":"codex"}"#), Err("kind"));
    assert_eq!(
        hello(r#"{"v":1,"kind":"claude-code","extra":1}"#),
        Err("hello")
    );
    assert_eq!(
        hello(r#"{"v":1,"kind":"claude-code","label":"a label far too long"}"#),
        Err("hello")
    );
    assert_eq!(
        hello(r#"{"v":1,"kind":"claude-code","label":"a/b"}"#),
        Err("hello")
    );
    assert_eq!(
        hello(r#"{"v":1,"kind":"claude-code","project":"short"}"#),
        Err("hello")
    );
    assert!(hello(r#"{"v":1,"kind":"claude-code","project":"AAAAAAAAAAA"}"#).is_ok());
    assert_eq!(
        hello(r#"{"v":1,"kind":"claude-code","resume":"AAAA"}"#),
        Err("resume"),
        "a resume secret is 16 bytes of base64url"
    );
    let secret = r#"{"v":1,"kind":"claude-code","resume":"AAAAAAAAAAAAAAAAAAAAAA"}"#;
    assert!(
        hello(secret).is_ok(),
        "a well-formed secret is for the lease table to judge"
    );
}

/// The shim lists its framings preferred first and the helper takes the first it knows; one it does not
/// know is skipped, and a list of only unknown ones is refused.
#[test]
fn framing_is_negotiated_in_the_hello() {
    let pick = |list: &str| {
        hello(&format!(
            r#"{{"v":1,"kind":"claude-code","framing":{list}}}"#
        ))
        .map(|(_, f)| f)
    };
    assert_eq!(pick(r#"["len32","ndjson"]"#), Ok(Framing::Len32));
    assert_eq!(pick(r#"["ndjson","len32"]"#), Ok(Framing::Ndjson));
    assert_eq!(pick(r#"["cbor","ndjson"]"#), Ok(Framing::Ndjson));
    assert_eq!(pick(r#"["cbor"]"#), Err("hello"));
    assert_eq!(
        Hello::new("pi").framing,
        ["len32", "ndjson"],
        "ours first, the spec's beside it"
    );
}

#[test]
fn answers_round_trip_and_refusals_are_closed_words() {
    let accept = Answer::Accept(Accept {
        v: VERSION,
        lease_ok: true,
        resume: None,
        max_frame: 65_536,
        framing: "len32".into(),
        roll_in_s: Some(3_600),
    });
    let json = accept.to_json();
    assert_eq!(
        String::from_utf8(json.clone()).unwrap(),
        r#"{"v":1,"lease_ok":true,"resume":null,"max_frame":65536,"framing":"len32","roll_in_s":3600}"#
    );
    // An accept from before leases (no `roll_in_s`) still parses: a shim against such a helper never rolls.
    let s1 = br#"{"v":1,"lease_ok":true,"resume":null,"max_frame":65536,"framing":"len32"}"#;
    assert!(matches!(Answer::parse(s1), Ok(Answer::Accept(a)) if a.roll_in_s.is_none()));
    assert_eq!(Answer::parse(&json).unwrap(), accept);
    for word in REFUSALS {
        let refuse = Answer::Refuse(word.into());
        assert_eq!(
            String::from_utf8(refuse.to_json()).unwrap(),
            format!(r#"{{"v":1,"refuse":"{word}"}}"#)
        );
        assert_eq!(Answer::parse(&refuse.to_json()).unwrap(), refuse);
    }
    assert!(Answer::parse(br#"{"v":2,"refuse":"x"}"#).is_err());
}

#[test]
fn the_subject_fits_the_gateways_rule() {
    assert_eq!(
        subject_for("studio", "claude-code").as_deref(),
        Some("agent/studio-claude-code")
    );
    assert_eq!(
        subject_for("Studio Mac", "codex").as_deref(),
        Some("agent/studio-mac-codex")
    );
    assert_eq!(subject_for("...", "pi"), None);
    assert_eq!(subject_for(&"m".repeat(30), "claude-code"), None);
    for kind in KINDS {
        assert!(kind_ok(kind));
        assert!(crate::service_header(kind).is_ok(), "{kind} fits a record");
    }
    assert!(!kind_ok("Claude-Code"));
}

#[test]
fn options_hold_their_caps() {
    McpOptions::default().check().unwrap();
    for bad in [
        McpOptions {
            max_frame: MAX_FRAME_CAP + 1,
            ..McpOptions::default()
        },
        McpOptions {
            machine_sessions: 0,
            ..McpOptions::default()
        },
        McpOptions {
            sessions: SESSIONS_CAP + 1,
            ..McpOptions::default()
        },
    ] {
        assert!(bad.check().is_err(), "{bad:?}");
    }
}

#[tokio::test]
async fn idle_ends_a_session_that_carries_nothing() {
    let activity = Notify::new();
    let end = until_done(
        std::future::pending(),
        std::future::pending(),
        &activity,
        Duration::from_millis(50),
    )
    .await;
    assert_eq!(end, End::Idle);
    let end = until_done(
        async { End::Done },
        async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            End::Done
        },
        &activity,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(end, End::Done, "up ending waits for down");
    let end = until_done(
        async { End::Limit },
        std::future::pending(),
        &activity,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(end, End::Limit);
}
