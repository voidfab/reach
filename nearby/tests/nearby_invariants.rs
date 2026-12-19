use std::time::Duration;

use reach_nearby::nearby::{nearby, BrowseError, Browser, Resolved};
use reach_nearby::txt::{TxtError, TxtRecord};

/// A host name: `label` under the mDNS domain (RFC 6762), without the trailing dot.
fn mdns_name(label: &str) -> String {
    format!("{label}.local")
}

struct FakeBrowser(Vec<Resolved>);

impl Browser for FakeBrowser {
    fn browse(&self, _window: Duration) -> Result<Vec<Resolved>, BrowseError> {
        Ok(self.0.clone())
    }
}

#[test]
fn nearby_txt_zone_and_resolved_sanitization() {
    let err = TxtRecord::build(&[("id", "fe80::1%en0"), ("proto", "1"), ("pair", "1")]);
    assert_eq!(err, Err(TxtError::AddressShaped("id".into())));

    let valid_txt = vec![
        ("txtvers".into(), "1".into()),
        ("id".into(), "abcdefgh23".into()),
        ("proto".into(), "1".into()),
        ("pair".into(), "1".into()),
        ("ws".into(), "9111".into()),
    ];
    let bad_host = Resolved {
        instance: "Living\u{202e}\x1b[31mRoom".repeat(12),
        host: "bad host;id".into(),
        port: 9111,
        txt: valid_txt.clone(),
    };
    let good_host = Resolved {
        instance: "Living\u{202e}\u{061c}\x07Room".repeat(10),
        host: mdns_name("gw"),
        port: 9111,
        txt: valid_txt,
    };
    let rows = nearby(
        &FakeBrowser(vec![bad_host, good_host]),
        Duration::from_millis(1),
        1,
    )
    .expect("browse succeeds");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].host, mdns_name("gw"));
    assert!(rows[0].name.chars().count() <= 63);
    assert!(!rows[0]
        .name
        .chars()
        .any(|c| c.is_control() || c == '\u{202e}' || c == '\u{061c}'));
}

#[cfg(feature = "pair")]
#[test]
fn nearby_pair_parse_answer_rejects_bidi_label() {
    use reach_nearby::pair::parse_answer;
    let raw = format!(
        r#"{{"ok":true,"host":"{}","label":"bad\u202elabel"}}"#,
        mdns_name("gw")
    );
    assert!(parse_answer(Some(0), &raw).is_err());
}
