//! The reach helper's pairing answer, read the same way by every shell
//! that redeems an invitation (an admin app's Connect step, a client app's "Connect to your gateway" card), so no
//! shell needs to link another's code: the bundled helper runs as `<helper> --state <state root> pair - --json` with the invitation on stdin, and its one JSON line becomes [`Paired`] (the label,
//! the route, the round trip) or a [`Refused`] in plain words. Each shell runs the helper its own way; the words name
//! the shell through [`Shell`]. Nothing here keeps, logs or prints the invitation, a key, an address or a relay.

use std::time::Duration;

/// The pairing's deadline: a dial through a relay plus the exchange (the helper's own is 30 s).
pub const PAIR_DEADLINE: Duration = Duration::from_secs(45);
/// The longest text taken as an invitation (a version 2 one with a few LAN addresses is about 250 bytes).
pub const INVITATION_MAX: usize = 4096;

/// The helper's arguments after `--state <state root>`: the invitation comes on stdin, never in argv.
pub const PAIR_ARGS: [&str; 3] = ["pair", "-", "--json"];

/// The text has an invitation's shape: one line starting with the helper's prefix. Checked before anything runs; the
/// helper checks the rest.
pub fn looks_like_invitation(text: &str) -> bool {
    let text = text.trim();
    let body = text
        .strip_prefix("vulpine-reach:1:")
        .or_else(|| text.strip_prefix("vulpine-reach:2:"));
    let Some(body) = body else {
        return false;
    };
    !body.is_empty() && text.len() <= INVITATION_MAX && text.bytes().all(|b| b.is_ascii_graphic())
}

/// The shell whose words a refusal names: its app and how its card takes a pasted invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shell {
    /// The app's name ("Vulpine Gateway").
    pub app: &'static str,
    /// What the person does with a new invitation, after copying it ("press Paste invitation").
    pub paste: &'static str,
}

/// The path the pairing took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Direct,
    Relay,
    ThisMac,
    Unknown,
}

impl Route {
    fn from_word(word: &str) -> Self {
        match word {
            "direct" => Self::Direct,
            "relay" => Self::Relay,
            "local" => Self::ThisMac,
            _ => Self::Unknown,
        }
    }

    /// The helper's own word (`direct`, `relay`, `local`), None when it named none.
    pub fn word(self) -> Option<&'static str> {
        match self {
            Self::Direct => Some("direct"),
            Self::Relay => Some("relay"),
            Self::ThisMac => Some("local"),
            Self::Unknown => None,
        }
    }

    pub fn words(self) -> &'static str {
        match self {
            Self::Direct => "directly over your network",
            Self::Relay => "through a relay over the internet, encrypted end to end",
            Self::ThisMac => "on this Mac",
            Self::Unknown => "over reach",
        }
    }
}

/// A pairing that worked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paired {
    /// The name the gateway knows this Mac by.
    pub label: String,
    pub route: Route,
    pub rtt_ms: Option<u64>,
}

impl Paired {
    /// The Connect step's line: the label, the route and the round trip, in words.
    pub fn words(&self) -> String {
        let rtt = match self.rtt_ms {
            Some(ms) => format!(" ({ms} ms round trip)"),
            None => String::new(),
        };
        format!(
            "This Mac is paired with your gateway as \u{201c}{}\u{201d}, {}{rtt}.",
            self.label,
            self.route.words()
        )
    }
}

/// Why a pairing did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The invitation was used already (one use), revoked, or is not this gateway's.
    Used,
    Expired,
    AlreadyPaired,
    /// The invitation asks for a hardware key's attestation (an ssh or brain invitation).
    NeedsHardwareKey,
    NotAnInvitation,
    /// The gateway did not answer (off, reach off, or no route).
    Unreachable,
    /// The gateway could not record the pairing.
    GatewayStore,
    /// This copy of the app carries no reach helper.
    NoHelper,
    /// The helper did not run or did not answer in its shape.
    HelperFailed,
}

impl Refused {
    fn from_word(word: &str) -> Self {
        match word {
            "unknown" => Self::Used,
            "expired" => Self::Expired,
            "already-paired" => Self::AlreadyPaired,
            "attestation-needed" | "attestation-invalid" | "attestation-not-pinned" => {
                Self::NeedsHardwareKey
            }
            "not-an-invitation" => Self::NotAnInvitation,
            "unreachable" => Self::Unreachable,
            "store" => Self::GatewayStore,
            _ => Self::HelperFailed,
        }
    }

    /// What happened, in one sentence, in `shell`'s words.
    pub fn sentence_in(self, shell: &Shell) -> String {
        match self {
            Self::Used => {
                "This invitation was already used, or it is not from your gateway.".into()
            }
            Self::Expired => "This invitation expired: it is more than ten minutes old.".into(),
            Self::AlreadyPaired => "This Mac is already paired with that gateway.".into(),
            Self::NeedsHardwareKey => "That invitation is for a device with a hardware key.".into(),
            Self::NotAnInvitation => "What you pasted is not an invitation.".into(),
            Self::Unreachable => "Your gateway did not answer.".into(),
            Self::GatewayStore => "Your gateway could not record the pairing.".into(),
            Self::NoHelper => format!(
                "This copy of {} does not carry the reach helper.",
                shell.app
            ),
            Self::HelperFailed => "Pairing did not finish.".into(),
        }
    }

    /// What to do about it, in `shell`'s words.
    pub fn fix_in(self, shell: &Shell) -> String {
        match self {
            Self::Used | Self::Expired | Self::NotAnInvitation => format!(
                "Make a new invitation on the gateway's Reach page, copy it, then {}.",
                shell.paste
            ),
            Self::AlreadyPaired => {
                "Remove this Mac on the gateway's Reach page, then pair again with a new invitation.".into()
            }
            Self::NeedsHardwareKey => {
                "On the gateway's Reach page, make an invitation for a computer instead.".into()
            }
            Self::Unreachable => {
                "Check that the gateway's Mac is on and its Reach page says reach is on, then press Pair again."
                    .into()
            }
            Self::GatewayStore | Self::HelperFailed => "Press Pair again in a moment.".into(),
            Self::NoHelper => format!("Update {}, then try again.", shell.app),
        }
    }
}

/// The helper's answer: its exit code and its one JSON line.
pub fn parse_answer(code: Option<i32>, stdout: &str) -> Result<Paired, Refused> {
    let line = stdout.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let value: serde_json::Value =
        serde_json::from_str(line).map_err(|_bad_json| Refused::HelperFailed)?;
    if code == Some(0) && value.get("paired").and_then(|v| v.as_bool()) == Some(true) {
        let label = value
            .get("label")
            .and_then(|v| v.as_str())
            .filter(|l| {
                !l.trim().is_empty()
                    && l.len() <= 64
                    && !l.chars().any(|c| {
                        c.is_control()
                            || matches!(
                                c,
                                '\u{061C}'
                                    | '\u{200E}'
                                    | '\u{200F}'
                                    | '\u{202A}'..='\u{202E}'
                                    | '\u{2066}'..='\u{2069}'
                            )
                    })
            })
            .ok_or(Refused::HelperFailed)?;
        return Ok(Paired {
            label: label.to_string(),
            route: Route::from_word(value.get("route").and_then(|v| v.as_str()).unwrap_or("")),
            rtt_ms: value.get("rtt_ms").and_then(|v| v.as_u64()),
        });
    }
    let word = value.get("refused").and_then(|v| v.as_str()).unwrap_or("");
    Err(Refused::from_word(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GATEWAY: Shell = Shell {
        app: "Vulpine Gateway",
        paste: "press Paste invitation",
    };
    const VULPINE: Shell = Shell {
        app: "Vulpine",
        paste: "paste it into this card and press Pair",
    };

    /// Each shell's words name its own app and its own paste, and no refusal names the helper, a setting or an
    /// address.
    #[test]
    fn refusals_read_in_each_shells_words() {
        assert_eq!(
            Refused::NoHelper.sentence_in(&VULPINE),
            "This copy of Vulpine does not carry the reach helper."
        );
        assert_eq!(
            Refused::Used.fix_in(&GATEWAY),
            "Make a new invitation on the gateway's Reach page, copy it, then press Paste invitation."
        );
        assert!(Refused::Expired.fix_in(&VULPINE).contains("press Pair"));
        for refused in [
            Refused::Used,
            Refused::Expired,
            Refused::AlreadyPaired,
            Refused::NeedsHardwareKey,
            Refused::NotAnInvitation,
            Refused::Unreachable,
            Refused::GatewayStore,
            Refused::NoHelper,
            Refused::HelperFailed,
        ] {
            for shell in [GATEWAY, VULPINE] {
                for words in [refused.sentence_in(&shell), refused.fix_in(&shell)] {
                    for banned in ["vulpine-reach", "[reach]", "https://", "--json"] {
                        assert!(!words.contains(banned), "{words}");
                    }
                }
            }
        }
    }

    #[test]
    fn the_helpers_json_line_reads_as_paired_or_refused() {
        let paired = parse_answer(
            Some(0),
            r#"{"paired":true,"label":"laptop","route":"direct","rtt_ms":4}"#,
        )
        .unwrap();
        assert_eq!(paired.label, "laptop");
        assert_eq!(paired.route, Route::Direct);
        assert_eq!(paired.route.word(), Some("direct"));
        assert_eq!(paired.rtt_ms, Some(4));
        assert_eq!(
            parse_answer(Some(1), r#"{"paired":false,"refused":"expired"}"#),
            Err(Refused::Expired)
        );
        assert_eq!(
            parse_answer(Some(0), "paired as laptop"),
            Err(Refused::HelperFailed)
        );
        assert!(looks_like_invitation(" vulpine-reach:2:ab\n"));
        assert!(!looks_like_invitation("vulpine-reach:2:a b"));
    }
}
