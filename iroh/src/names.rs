//! The names a product built on reach gives its state folder, its config file and the environment it reads.
//!
//! Reach's own names are [`REACH`]: the state root `REACH_STATE_DIR`, else `~/.local/state/reach`; the config file
//! `REACH_CONFIG`, else `~/.config/reach/reach.toml`; and the brain link carries environment names that start with
//! `REACH_`. A product that ships the helper under names of its own (and whose installs already keep files under them)
//! sets its [`Names`] once, first thing in `main`, with [`set`]; every reader in this crate then uses them. A program
//! that never calls [`set`] gets [`REACH`].
//!
//! The readers that take a [`Names`] argument (`settings::state_root_in`, `settings::config_path_in`,
//! `settings_overlay::gateway_state_dir_in`, `brain_launch::env_name_ok_in`) say the same thing for one call, so a
//! test can read another product's names without touching the process's.

use std::sync::OnceLock;

/// One product's names, each list tried in order (the first entry is also the default when none is found).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Names {
    /// The environment variables that name the state root, first set and non-empty wins.
    pub state_env: &'static [&'static str],
    /// The folders under `~/.local/state` tried for the state root: the first that exists, else the first.
    pub state_roots: &'static [&'static str],
    /// The environment variables that name the config file, first set and non-empty wins (`~/` is the home).
    pub config_env: &'static [&'static str],
    /// The folders under `~/.config` tried for the config file: the first that exists, else the first.
    pub config_roots: &'static [&'static str],
    /// The config file's name inside its folder.
    pub config_file: &'static str,
    /// The prefixes an environment name must start with to cross the brain link (`crate::brain_launch`).
    pub env_prefixes: &'static [&'static str],
}

/// Reach's own names.
pub const REACH: Names = Names {
    state_env: &["REACH_STATE_DIR"],
    state_roots: &["reach"],
    config_env: &["REACH_CONFIG"],
    config_roots: &["reach"],
    config_file: "reach.toml",
    env_prefixes: &["REACH_"],
};

static NAMES: OnceLock<Names> = OnceLock::new();

/// Make `names` the process's names. Call it once, before anything reads a path or the brain link's environment:
/// the first read fixes the names in force. Setting the names already in force is a no-op; other names after that
/// are refused, and the error carries the names in force.
pub fn set(names: Names) -> Result<(), Names> {
    let _ = NAMES.set(names);
    let now = current();
    if now == names {
        Ok(())
    } else {
        Err(now)
    }
}

/// The process's names: the ones [`set`] gave, else [`REACH`].
pub fn current() -> Names {
    *NAMES.get_or_init(|| REACH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reachs_names_are_its_own() {
        assert_eq!(REACH.state_roots, ["reach"]);
        assert_eq!(REACH.config_roots, ["reach"]);
        assert_eq!(REACH.config_file, "reach.toml");
        for name in REACH.state_env.iter().chain(REACH.config_env) {
            assert!(name.starts_with("REACH_"), "{name}");
        }
        assert_eq!(REACH.env_prefixes, ["REACH_"]);
    }

    #[test]
    fn the_first_read_fixes_the_names() {
        // This crate's tests never set other names, so the process keeps reach's.
        assert_eq!(current(), REACH);
        assert_eq!(set(REACH), Ok(()));
        let other = Names {
            config_file: "other.toml",
            ..REACH
        };
        assert_eq!(set(other), Err(REACH));
        assert_eq!(current(), REACH);
    }
}
