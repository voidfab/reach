//! The gateway's brain turn rides
//! `vulpine/brain/1` through the helper's loopback `helper_brain` port instead of a local `pi` spawn.
//!
//! - **The shim.** The host's `brain dial --link 127.0.0.1:PORT -- ARGS...` is what the gateway spawns in place of
//!   `pi` when its `[brain] reach_link` is set. It connects to the helper's loopback link, writes ONE launch line
//!   ([`Launch`]: the pi arguments the gateway built, the shim's cwd, and the names of its environment that start
//!   with an allowed prefix), then carries its stdin and stdout over that connection byte for byte. The gateway's own process
//!   handling (the stderr tail, the kill, `try_wait`, the retirement) keeps working unchanged: to the gateway the shim
//!   is the brain process, and it exits when the link ends.
//! - **The brain host's choice.** `[reach] brain_launch` on the brain host decides what that line may do:
//!   `"fixed"` (the default) drops the line and runs `brain_command` with `brain_args` alone;
//!   `"gateway"` runs `brain_command` (the program is always the brain host's) with `brain_args` then the gateway's
//!   arguments, in the gateway's cwd, with the allowlisted names added to its own environment. A stream whose first
//!   line is not a launch line is carried exactly as before (the line is the brain's first input).
//! - **Bounds.** The line is at most [`MAX_LINE`] bytes; [`MAX_ARGS`] arguments; environment names match
//!   one of the process's prefixes ([`crate::names`]; `REACH_` for reach's own) followed by `[A-Z0-9_]`, so `PATH`, `DYLD_*` and the like never cross; the cwd is
//!   absolute. A malformed launch line refuses the stream before any process starts.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The key that marks a launch line (the first JSON object on a `vulpine/brain/1` stream from the shim).
pub const LAUNCH_KEY: &str = "vulpine_brain_launch";

/// The launch line's version.
pub const LAUNCH_VERSION: u32 = 1;

/// The most bytes one launch line may hold (pi's arguments carry the voice system prompts: tens of kB today).
pub const MAX_LINE: usize = 1024 * 1024;

/// The most arguments one launch may carry.
pub const MAX_ARGS: usize = 1024;

/// What the brain host does with the gateway's launch line (`[reach] brain_launch`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LaunchMode {
    /// The brain host's `brain_args` alone; a launch line is dropped.
    #[default]
    Fixed,
    /// The gateway's arguments, cwd and allowlisted environment, on the brain host's own program.
    Gateway,
}

impl LaunchMode {
    pub fn from_word(word: &str) -> Option<Self> {
        match word {
            "fixed" => Some(Self::Fixed),
            "gateway" => Some(Self::Gateway),
            _ => None,
        }
    }
}

/// One brain launch as the gateway built it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Launch {
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
}

#[derive(Serialize, Deserialize)]
struct Line {
    vulpine_brain_launch: u32,
    #[serde(flatten)]
    launch: Launch,
}

/// Whether `name` may cross the link under the process's names ([`crate::names::current`]).
pub fn env_name_ok(name: &str) -> bool {
    env_name_ok_in(&crate::names::current(), name)
}

/// Whether `name` may cross the link under `names`: one of its prefixes, then at least one of `[A-Z0-9_]`, at most
/// 128 bytes in all.
pub fn env_name_ok_in(names: &crate::names::Names, name: &str) -> bool {
    name.len() <= 128
        && names.env_prefixes.iter().any(|prefix| {
            name.strip_prefix(prefix).is_some_and(|rest| {
                !rest.is_empty()
                    && rest
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            })
        })
}

impl Launch {
    /// The shim's launch: `args`, `cwd`, and the allowlisted names of `env` (others are dropped, sorted by name).
    pub fn from_parts(
        args: Vec<String>,
        cwd: Option<PathBuf>,
        env: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        let mut env: Vec<(String, String)> = env
            .into_iter()
            .filter(|(name, _)| env_name_ok(name))
            .collect();
        env.sort();
        env.dedup_by(|a, b| a.0 == b.0);
        Launch { args, cwd, env }
    }

    /// The launch line, newline-terminated.
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        self.check()?;
        let mut line = serde_json::to_vec(&Line {
            vulpine_brain_launch: LAUNCH_VERSION,
            launch: self.clone(),
        })
        .map_err(|_| "unencodable")?;
        line.push(b'\n');
        if line.len() > MAX_LINE {
            return Err("too long");
        }
        Ok(line)
    }

    /// The bounds every launch keeps, at encode and at decode.
    fn check(&self) -> Result<(), &'static str> {
        if self.args.len() > MAX_ARGS {
            return Err("too many arguments");
        }
        if self.args.iter().any(|arg| arg.contains('\0')) {
            return Err("an argument holds a NUL");
        }
        if let Some(cwd) = &self.cwd {
            if !cwd.is_absolute() {
                return Err("the cwd is not absolute");
            }
        }
        for (name, value) in &self.env {
            if !env_name_ok(name) {
                return Err("an environment name outside the allowlist");
            }
            if value.contains('\0') {
                return Err("an environment value holds a NUL");
            }
        }
        Ok(())
    }
}

/// What the first line of a stream is.
#[derive(Debug, PartialEq, Eq)]
pub enum FirstLine {
    /// A launch line from the shim.
    Launch(Launch),
    /// Not a launch line: the brain's first input, carried as is.
    Input,
}

/// Read `line` (the stream's first line, newline included or not): a launch line (checked), not one, or a refusal word.
pub fn decode(line: &[u8]) -> Result<FirstLine, &'static str> {
    // Cheap test first: a Pi RPC command line never starts with the launch key.
    let marked = line
        .strip_prefix(b"{\"")
        .is_some_and(|rest| rest.starts_with(LAUNCH_KEY.as_bytes()));
    if !marked {
        return Ok(FirstLine::Input);
    }
    if line.len() > MAX_LINE {
        return Err("too long");
    }
    let parsed: Line = serde_json::from_slice(line).map_err(|_| "malformed")?;
    if parsed.vulpine_brain_launch != LAUNCH_VERSION {
        return Err("version");
    }
    parsed.launch.check()?;
    Ok(FirstLine::Launch(parsed.launch))
}

/// How long the shim waits for the helper's loopback link to accept.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// The shim: connect to the helper's loopback `link`, write `launch`'s line, then carry `input` up the link (its end
/// half-closes the link, which pi reads as its shutdown) and the link down to `output`, flushed per read, until the
/// link ends. Plain threads and blocking sockets: one hop with no runtime between the bytes.
pub fn dial(
    link: SocketAddr,
    launch: &Launch,
    input: impl Read + Send + 'static,
    mut output: impl Write,
) -> std::io::Result<()> {
    let link = crate::brain::link_addr(link).map_err(std::io::Error::other)?;
    let line = launch.encode().map_err(std::io::Error::other)?;
    let down = TcpStream::connect_timeout(&link, DIAL_TIMEOUT)?;
    down.set_nodelay(true)?;
    let mut up = down.try_clone()?;
    up.write_all(&line)?;
    std::thread::spawn(move || {
        let mut input = input;
        let _copied = std::io::copy(&mut input, &mut up);
        let _closed = up.shutdown(Shutdown::Write);
    });
    let mut down = down;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let read = match down.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        output.write_all(&buf[..read])?;
        output.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch() -> Launch {
        Launch::from_parts(
            vec!["--mode".into(), "rpc".into(), "--model".into(), "m".into()],
            Some(PathBuf::from("/srv/workspace")),
            [
                ("REACH_LOADOUT".to_string(), "default".to_string()),
                ("REACH_ROOMS_FILE".to_string(), "1".to_string()),
                ("PATH".to_string(), "/evil".to_string()),
                ("DYLD_INSERT_LIBRARIES".to_string(), "/x.dylib".to_string()),
                ("REACH_".to_string(), "empty suffix".to_string()),
                ("REACH_lower".to_string(), "lower".to_string()),
                ("OTHER_NAME".to_string(), "another prefix".to_string()),
            ],
        )
    }

    #[test]
    fn a_launch_round_trips_and_only_allowlisted_names_cross() {
        let line = launch().encode().unwrap();
        assert!(line.ends_with(b"\n"));
        let FirstLine::Launch(back) = decode(&line).unwrap() else {
            panic!("a launch line");
        };
        assert_eq!(back, launch());
        let names: Vec<&str> = back.env.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["REACH_LOADOUT", "REACH_ROOMS_FILE"]);
    }

    #[test]
    fn a_products_prefixes_decide_which_names_cross() {
        let names = crate::names::Names {
            env_prefixes: &["NEW_", "OLD_"],
            ..crate::names::REACH
        };
        assert!(env_name_ok_in(&names, "NEW_A"));
        assert!(env_name_ok_in(&names, &format!("OLD_{}", "A".repeat(124))));
        assert!(!env_name_ok_in(&names, &format!("OLD_{}", "A".repeat(125))));
        assert!(!env_name_ok_in(&names, "REACH_A"));
        assert!(!env_name_ok_in(&names, "NEW_"));
        assert!(!env_name_ok_in(&names, "OLD_lower"));
        assert!(env_name_ok("REACH_A"));
        assert!(!env_name_ok("NEW_A"));
    }

    #[test]
    fn a_pi_rpc_line_is_input_not_a_launch() {
        let line = b"{\"type\":\"prompt\",\"message\":\"hello\"}\n";
        assert_eq!(decode(line).unwrap(), FirstLine::Input);
        assert_eq!(decode(b"").unwrap(), FirstLine::Input);
    }

    #[test]
    fn a_marked_line_out_of_bounds_is_refused() {
        let bad = [
            "{\"vulpine_brain_launch\":2,\"args\":[]}\n",
            "{\"vulpine_brain_launch\":1,\"args\":[],\"cwd\":\"relative\"}\n",
            "{\"vulpine_brain_launch\":1,\"args\":[],\"env\":[[\"PATH\",\"/x\"]]}\n",
            "{\"vulpine_brain_launch\":1,\"args\":[\"a\\u0000b\"]}\n",
            "{\"vulpine_brain_launch\":1,\"args\":\n",
        ];
        for line in bad {
            assert!(decode(line.as_bytes()).is_err(), "{line}");
        }
        let many = Launch {
            args: vec![String::new(); MAX_ARGS + 1],
            ..Launch::default()
        };
        assert!(many.encode().is_err());
    }

    #[test]
    fn the_mode_words() {
        assert_eq!(LaunchMode::from_word("fixed"), Some(LaunchMode::Fixed));
        assert_eq!(LaunchMode::from_word("gateway"), Some(LaunchMode::Gateway));
        assert_eq!(LaunchMode::from_word("any"), None);
        assert_eq!(LaunchMode::default(), LaunchMode::Fixed);
    }
}
