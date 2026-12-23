//! The names `vulpine-reach` runs under: the reach library reads its own (`REACH_*`,
//! `~/.local/state/reach`, `~/.config/reach/reach.toml`) unless the program sets others, and this program's are
//! vulpine's. The binary sets them first thing in `main`, so every reader in the library (the state root, the config
//! file, the Admin overlay's folder, the brain link's environment rule) reads the same ones:
//!
//! - the state root: `VULPINE_STATE_DIR`, else `~/.local/state/vulpine`;
//! - the config file: `VULPINE_CONFIG`, else `~/.config/vulpine/reach.toml`;
//! - the brain link carries `VULPINE_*` names;
//! - the path log's switch is `VULPINE_REACH_PATH_LOG`.

use reach_iroh::names::Names;

/// The names a new install has.
pub const VULPINE_NAMES: Names = Names {
    state_env: &["VULPINE_STATE_DIR"],
    state_roots: &["vulpine"],
    config_env: &["VULPINE_CONFIG"],
    config_roots: &["vulpine"],
    config_file: "reach.toml",
    env_prefixes: &["VULPINE_"],
};

/// The path log's environment switch (`reach_iroh::path_log::sink_from` reads its value).
pub const PATH_LOG_ENV: &str = "VULPINE_REACH_PATH_LOG";

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use reach_iroh::brain_launch::env_name_ok_in;
    use reach_iroh::settings::{config_path_in, state_root_in};
    use reach_iroh::settings_overlay::gateway_state_dir_in;

    use super::*;

    #[test]
    fn a_new_installs_files_are_vulpines() {
        // Nothing is there, so each answer is the first name's.
        let home = Path::new("/nonexistent-home");
        assert_eq!(
            state_root_in(&VULPINE_NAMES, home, |_| None),
            home.join(".local/state/vulpine")
        );
        assert_eq!(
            gateway_state_dir_in(&VULPINE_NAMES, home),
            Some(home.join(".local/state/vulpine"))
        );
        assert_eq!(
            config_path_in(&VULPINE_NAMES, home, |_| None),
            home.join(".config/vulpine/reach.toml")
        );
        let state = |name: &str| (name == "VULPINE_STATE_DIR").then(|| "/s".to_string());
        assert_eq!(
            state_root_in(&VULPINE_NAMES, home, state),
            PathBuf::from("/s")
        );
        let config = |name: &str| (name == "VULPINE_CONFIG").then(|| "~/x/my.toml".to_string());
        assert_eq!(
            config_path_in(&VULPINE_NAMES, home, config),
            home.join("x/my.toml")
        );
    }

    #[test]
    fn the_brain_link_carries_vulpines_names_and_no_others() {
        assert!(env_name_ok_in(&VULPINE_NAMES, "VULPINE_LOADOUT"));
        assert!(!env_name_ok_in(&VULPINE_NAMES, "REACH_LOADOUT"));
        assert!(!env_name_ok_in(&VULPINE_NAMES, "PATH"));
        assert_eq!(PATH_LOG_ENV, "VULPINE_REACH_PATH_LOG");
    }
}
