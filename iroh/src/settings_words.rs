//! A `[reach]` key whose value is a list of known words (`discovery = ["dnssd"]`, `doors = ["webtransport"]`).

/// The words of `value`, each one of `known`, in the order written and once each. An unknown word is refused, so a
/// typo never reads as "off".
pub(crate) fn words(
    key: &str,
    value: &str,
    known: &[&'static str],
) -> Result<Vec<&'static str>, String> {
    let example = known.first().copied().unwrap_or("word");
    let shape = || format!("[reach] {key} is a list of words, as [\"{example}\"]");
    let inner = value
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or_else(shape)?;
    let mut out = Vec::new();
    for item in inner
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        let word = item
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .ok_or_else(shape)?;
        let known_word = known.iter().find(|known| **known == word).ok_or_else(|| {
            format!(
                "[reach] {key}: unknown word {word:?} (known: {})",
                known.join(", ")
            )
        })?;
        if !out.contains(known_word) {
            out.push(*known_word);
        }
    }
    Ok(out)
}

/// A port a listener binds: 1 to 65535.
pub(crate) fn port(key: &str, value: &str) -> Result<u16, String> {
    value
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| format!("[reach] {key} is a port from 1 to 65535, not {value}"))
}

/// A page a browser may use the door from: `https://`, or plain http on this machine only. A browser opens
/// WebTransport and holds a WebCrypto key only in a secure context, which is one of those two. No fragment: the
/// link is put there.
pub(crate) fn page(key: &str, value: &str) -> Result<String, String> {
    let local = ["http://localhost", "http://127.0.0.1", "http://[::1]"]
        .iter()
        .any(|prefix| {
            value.strip_prefix(prefix).is_some_and(|rest| {
                rest.is_empty() || rest.starts_with(':') || rest.starts_with('/')
            })
        });
    let https = value
        .strip_prefix("https://")
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'));
    let plain = value.is_ascii() && !value.contains(['#', ' ', '"', '<', '>']);
    if (local || https) && plain {
        Ok(value.to_string())
    } else {
        Err(format!(
            "[reach] {key} is an https:// page, or http://localhost for a browser on this machine"
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::settings::{HelperSettings, DEFAULT_DOOR_PORT, DEFAULT_DOOR_RTC_PORT};

    #[test]
    fn hop_is_off_unless_it_is_set_true() {
        let read = |text: &str| HelperSettings::parse(text).map(|s| s.hop);
        assert_eq!(read("[reach]\n"), Ok(false));
        assert_eq!(read("[reach]\nhop = false\n"), Ok(false));
        assert_eq!(read("[reach]\nhop = true\n"), Ok(true));
        assert!(read("[reach]\nhop = \"yes\"\n").is_err());
    }

    #[test]
    fn the_relay_door_is_off_unless_it_is_set_true() {
        let read = |text: &str| HelperSettings::parse(text).map(|s| s.door_relay);
        assert_eq!(read("[reach]\n"), Ok(false));
        assert_eq!(read("[reach]\ndoor_relay = false\n"), Ok(false));
        assert_eq!(read("[reach]\ndoor_relay = true\n"), Ok(true));
        assert!(read("[reach]\ndoor_relay = \"on\"\n").is_err());
    }

    #[test]
    fn a_relays_host_is_a_plain_address_or_name_and_its_ports_default_to_the_doors() {
        let read = |text: &str| {
            HelperSettings::parse(text)
                .map(|s| (s.door_relay_host, s.door_relay_port, s.door_relay_rtc_port))
        };
        assert_eq!(
            read("[reach]\n"),
            Ok((None, DEFAULT_DOOR_PORT, DEFAULT_DOOR_RTC_PORT))
        );
        assert_eq!(
            read("[reach]\ndoor_relay_host = \"door.example.com\"\ndoor_relay_port = 9000\ndoor_relay_rtc_port = 9001\n"),
            Ok((Some("door.example.com".to_string()), 9000, 9001))
        );
        for bad in [
            "https://door.example.com",
            "door.example.com/x",
            "door example",
            "",
        ] {
            assert!(
                read(&format!("[reach]\ndoor_relay_host = \"{bad}\"\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_doors_page_is_https_or_this_machine() {
        let read = |text: &str| HelperSettings::parse(text).map(|s| s.door_page);
        assert_eq!(read("[reach]\n"), Ok(None));
        for good in [
            "https://door.example/",
            "https://door.example/reach/index.html",
            "http://localhost:5173/",
            "http://localhost",
            "http://127.0.0.1:8080/door/",
        ] {
            assert_eq!(
                read(&format!("[reach]\ndoor_page = \"{good}\"\n")),
                Ok(Some(good.to_string())),
                "{good}"
            );
        }
        for bad in [
            "http://door.example/",
            "http://192.0.2.7/",
            "http://localhost.example/",
            "https://",
            "https://door.example/#x",
            "door.example",
            "file:///page.html",
        ] {
            assert!(
                read(&format!("[reach]\ndoor_page = \"{bad}\"\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn no_door_is_served_unless_listed_and_an_unknown_door_is_refused() {
        let read = |text: &str| HelperSettings::parse(text).map(|s| (s.doors, s.door_port));
        assert_eq!(read("[reach]\n"), Ok((Vec::new(), DEFAULT_DOOR_PORT)));
        assert_eq!(read("[reach]\ndoors = []\n"), Ok((Vec::new(), 28844)));
        assert_eq!(
            read("[reach]\ndoors = [\"webtransport\"]\ndoor_port = 9000\n"),
            Ok((vec!["webtransport"], 9000))
        );
        for bad in ["\"webtransport\"", "[webtransport]", "[\"masque\"]", "true"] {
            let refused = read(&format!("[reach]\ndoors = {bad}\n"));
            assert!(refused.is_err(), "{bad}");
        }
        let unknown = read("[reach]\ndoors = [\"masque\"]\n").unwrap_err();
        assert!(
            unknown.contains("doors") && unknown.contains("webtransport, webrtc"),
            "{unknown}"
        );
        // The WebRTC door is a word of its own, with a port of its own.
        let rtc = |text: &str| HelperSettings::parse(text).map(|s| (s.doors, s.door_rtc_port));
        assert_eq!(rtc("[reach]\n"), Ok((Vec::new(), DEFAULT_DOOR_RTC_PORT)));
        assert_eq!(
            rtc("[reach]\ndoors = [\"webtransport\", \"webrtc\"]\ndoor_rtc_port = 9001\n"),
            Ok((vec!["webtransport", "webrtc"], 9001))
        );
        for key in ["door_port", "door_rtc_port"] {
            for bad in ["0", "70000", "\"7844\"", "-1"] {
                let refused = read(&format!("[reach]\n{key} = {bad}\n"));
                assert!(refused.is_err_and(|why| why.contains(key)), "{key} = {bad}");
            }
        }
    }
}
