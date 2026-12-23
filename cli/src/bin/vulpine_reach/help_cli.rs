//! `vulpine-reach --help` and `--version`: answered on stdout before any store is opened, so asking makes no folder.

use std::path::Path;
use std::process::ExitCode;

use super::USAGE;

/// What the usage line says once, before the verbs and after them.
const HEAD: &str = "usage: vulpine-reach [--state DIR] ";
const TAIL: &str = "; any verb takes --path-log";

/// The usage line's verbs, one each.
fn verbs() -> impl Iterator<Item = &'static str> {
    let list = USAGE.strip_prefix(HEAD).unwrap_or(USAGE);
    list.strip_suffix(TAIL).unwrap_or(list).split(" | ")
}

/// The help text, with the config file and the state root this run would use.
fn text(config: &Path, state: &Path) -> String {
    let mut out = String::from(
        "vulpine-reach: private connections between machines you have paired, over iroh\n\n\
         usage: vulpine-reach [--state DIR] VERB ...\n\n",
    );
    for verb in verbs() {
        out.push_str("  ");
        out.push_str(verb);
        out.push('\n');
    }
    out.push_str(&format!(
        "\nAny verb takes --path-log (iroh's path events, on stderr).\n\
         config: {} (its [reach] table; `serve` needs enabled = true)\n\
         state:  {}\n",
        config.display(),
        state.display()
    ));
    out
}

/// The answer to `--help`, `-h`, `help` or `--version` as the first word; None for every other command line.
pub(crate) fn answer(first: Option<&str>, config: &Path, state: &Path) -> Option<ExitCode> {
    match first? {
        "--help" | "-h" | "help" => print!("{}", text(config, state)),
        "--version" => println!("vulpine-reach {}", env!("CARGO_PKG_VERSION")),
        _ => return None,
    }
    Some(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_verb_the_dispatch_knows_is_in_the_help() {
        let verbs: Vec<&str> = verbs().collect();
        assert!(!verbs.iter().any(|verb| verb.contains("usage:")));
        assert!(!verbs.iter().any(|verb| verb.contains("--path-log")));
        // The main dispatch, after the last store is opened: each arm is `["verb", ...] =>`.
        let source = include_str!("../vulpine_reach.rs");
        let (_, arms) = source.split_once("match Store::open(&root)").unwrap();
        let mut seen = 0;
        for arm in arms.lines().filter_map(|l| l.trim().strip_prefix("[\"")) {
            let verb = arm.split('"').next().unwrap();
            seen += 1;
            assert!(
                verbs.iter().any(|v| v.split(' ').next() == Some(verb)),
                "`{verb}` is not in the usage line"
            );
        }
        assert!(seen > 20, "the dispatch was not found: {seen} arms");
    }
}
