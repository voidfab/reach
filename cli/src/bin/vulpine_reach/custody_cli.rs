//! `vulpine-reach custody enrol-piv [--yes]` and `custody doctor`: the
//! `yk-piv` sealer's enrolment and its read-only check (`reach_helper::custody_piv`).
//!
//! `enrol-piv` without `--yes` prints the steps it would take and touches no card. With `--yes` it puts a P-256 key
//! in the YubiKey's slot 9d with PIN and touch policy never (only with the factory-default management key, reusing a
//! conforming key, never overwriting another), and records the slot's attestation. `doctor` reads the card and the
//! envelope and prints labels only (no key, no fingerprint, no serial); it never runs an ECDH or writes a file.
//!
//! `custody doctor` starts with one plain line on where the key lives ("Reach key: sealed in this Mac's
//! Secure Enclave"); under the `se` sealer it reads the enclave (`reach_helper::custody_se::doctor`) instead of the card.
//! `migrate --to SEALER|file` moves the key the store already serves between custody kinds, keeping its EndpointId.
//!
//! `custody attest` is the built-in attester (`reach_helper::custody_piv::PivAttester`): a pairing statement in hex on
//! stdin, slot 9d signs its SHA-256, one `p256 <public key hex> <DER signature hex>` line on stdout (CommandAttester's
//! protocol). `custody attest --print-key` prints the slot's public key for `[reach] attest_keys`. [`attester`] maps
//! `--attest-with builtin:piv` to the same attester in process, and any other value to a signer program's path.

use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

use reach_helper::attest::{Attester, CommandAttester};

use reach_helper::custody::{
    key_words, sealer_for, CustodyError, SealerKind, EX_CONFIG, YKMAN_PATHS,
};
use reach_helper::custody_piv::{
    attest_error, doctor, enrol_piv, enrol_plan, PivAttester, SystemBus, YkmanKeyGen, BUILTIN_PIV,
};
use reach_helper::custody_se::{doctor as enclave_doctor, SecureEnclave};
use reach_helper::pairing::Store;
use reach_helper::settings::KeyCustody;

use super::{fail, settings};

const CUSTODY_USAGE: &str =
    "usage: vulpine-reach custody enrol-piv [--yes] | custody doctor [--without KEY] | custody attest [--print-key]";

/// `--attest-with`: `builtin:piv` is the YubiKey's slot 9d in process; anything else is a signer program's absolute
/// path.
pub(crate) fn attester(word: &str) -> Result<Box<dyn Attester>, String> {
    if word == BUILTIN_PIV {
        return Ok(Box::new(PivAttester::system()));
    }
    Ok(Box::new(CommandAttester::new(PathBuf::from(word))?))
}

/// `custody attest [--print-key]`: needs no config, so a signer-program caller never depends on it.
fn attest(print_key: bool) -> ExitCode {
    let piv = PivAttester::system();
    if print_key {
        return match piv.public_key_hex() {
            Ok(key) => {
                println!("{key}");
                eprintln!("vulpine-reach: put it in the helper's [reach] attest_keys = \"{key}\"");
                ExitCode::SUCCESS
            }
            Err(err) => fail(1, attest_error(err)),
        };
    }
    let mut text = String::new();
    if let Err(err) = std::io::stdin().read_to_string(&mut text) {
        return fail(2, format!("stdin: {err}"));
    }
    match piv.answer_line(&text) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(err) => fail(1, err),
    }
}

/// `[reach] helper_ykman`, else the first Homebrew ykman that exists (else the first, which then fails plainly).
fn ykman(configured: Option<PathBuf>) -> PathBuf {
    configured.unwrap_or_else(|| {
        YKMAN_PATHS
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from(YKMAN_PATHS[0]))
    })
}

pub(crate) fn custody(store: &Store, words: &[&str]) -> ExitCode {
    match words {
        ["attest"] => return attest(false),
        ["attest", "--print-key"] => return attest(true),
        _ => {}
    }
    let settings = match settings() {
        Ok(settings) => settings,
        Err(err) => return fail(2, err),
    };
    match words {
        ["enrol-piv"] => {
            for line in enrol_plan(&ykman(settings.ykman)) {
                println!("{line}");
            }
            eprintln!("vulpine-reach: nothing was done; rerun with --yes to enrol");
            ExitCode::SUCCESS
        }
        ["enrol-piv", "--yes"] => {
            let gen = YkmanKeyGen::new(ykman(settings.ykman));
            match enrol_piv(&SystemBus, &gen, store) {
                Ok(done) => {
                    eprintln!(
                        "vulpine-reach: slot 9d {}; attestation recorded ({}); now `vulpine-reach seal --sealer yk-piv` and set [reach] sealer = \"yk-piv\"",
                        if done.generated {
                            "generated (P-256, PIN and touch policy never)"
                        } else {
                            "already held a conforming key, reused"
                        },
                        if done.key_in_attestation {
                            "it carries the slot's key"
                        } else {
                            "WARNING: it does not carry the slot's key"
                        }
                    );
                    if done.key_in_attestation {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(err) => fail(1, err),
            }
        }
        ["doctor"] => custody_doctor(store, &settings, &[]),
        ["doctor", "--without", key] => match reach_helper::attest::parse_keys(key) {
            Ok(keys) if keys.len() == 1 => custody_doctor(store, &settings, &keys),
            _ => fail(2, "--without takes one attester public key in hex"),
        },
        _ => fail(2, CUSTODY_USAGE),
    }
}

/// The `attesters:` lines of `custody doctor`. The pins, and the paired devices that depend on them: those the
/// admit re-check already refuses (attested by a key no longer pinned), and with `removing` the ones taking those keys
/// out of `[reach] attest_keys` would lock out. Labels only. `true` when removing would lock someone out.
fn attester_lines(
    store: &Store,
    policy: &reach_helper::attest::AttestPolicy,
    removing: &[Vec<u8>],
) -> (Vec<String>, bool) {
    use reach_helper::attest::AttestRefusal;
    use reach_helper::pairing::lockout_if_removed;
    let plural =
        |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    let mut lines = vec![format!(
        "attesters: {}",
        plural(policy.keys.len(), "pinned key", "pinned keys")
    )];
    let rows = match store.paired() {
        Ok(rows) => rows,
        Err(err) => {
            lines.push(format!("attesters: the paired list is unreadable ({err})"));
            return (lines, false);
        }
    };
    let refused: Vec<&str> = rows
        .iter()
        .filter(|row| row.custody_under(policy) == Err(AttestRefusal::NotPinned))
        .map(|row| row.label.as_str())
        .collect();
    if !refused.is_empty() {
        lines.push(format!(
            "attesters: {} attested by a key that is not pinned and is refused: {}",
            plural(refused.len(), "paired device is", "paired devices are"),
            refused.join(", ")
        ));
    }
    let mut locks = false;
    if !removing.is_empty() {
        let out = lockout_if_removed(&rows, policy, removing);
        locks = !out.is_empty();
        lines.push(if out.is_empty() {
            "attesters: removing that key would lock out no paired device".to_string()
        } else {
            format!(
                "attesters: removing that key would lock out {}: {}",
                plural(out.len(), "paired device", "paired devices"),
                out.join(", ")
            )
        });
    }
    (lines, locks)
}

fn custody_doctor(
    store: &Store,
    settings: &reach_helper::settings::HelperSettings,
    removing: &[Vec<u8>],
) -> ExitCode {
    let sealed = match store.sealed_reference() {
        Ok(sealed) => sealed,
        Err(err) => return fail(1, err),
    };
    println!(
        "{}",
        key_words(
            settings.custody,
            sealed.as_ref().map(|(word, _)| word.as_str())
        )
    );
    println!(
        "config: key_custody={} sealer={}",
        match settings.custody {
            KeyCustody::Sealed => "sealed",
            KeyCustody::File => "file",
        },
        settings.sealer.word()
    );
    let enclave = settings.sealer == SealerKind::Se
        || sealed
            .as_ref()
            .is_some_and(|(word, _)| word == SealerKind::Se.word());
    let (lines, ok) = if enclave {
        let reference = sealed
            .as_ref()
            .filter(|(word, _)| word == SealerKind::Se.word())
            .map(|(_, reference)| reference.as_slice());
        let sealer = SecureEnclave::helper(settings.enclave.clone(), store.dir());
        let report = enclave_doctor(&sealer, reference);
        (report.lines, report.ok)
    } else {
        let report = doctor(&SystemBus, store);
        (report.lines, report.ok)
    };
    for line in &lines {
        println!("{line}");
    }
    let (attesters, locks) = attester_lines(store, &settings.attest, removing);
    for line in &attesters {
        println!("{line}");
    }
    if ok && !locks {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Seal a fresh helper key (sealing always rotates). Exit 78 when the sealer cannot answer.
pub(crate) fn seal(store: &Store, word: &str, repair: &str) -> ExitCode {
    let Some(kind) = SealerKind::from_word(word) else {
        return fail(2, "--sealer is yk-hmac, yk-piv or se");
    };
    let settings = match settings() {
        Ok(settings) => settings,
        Err(err) => return fail(2, err),
    };
    let sealer = sealer_for(kind, &settings, store);
    match store.seal_fresh(sealer.as_ref()) {
        Ok(sealed) => {
            eprintln!(
                "vulpine-reach: sealed a fresh key under {word}; {repair}{}",
                if sealed.moved_aside.is_some() {
                    "; the old plain secret.key was moved aside in the reach folder: remove it from this machine and its backups"
                } else {
                    ""
                }
            );
            ExitCode::SUCCESS
        }
        Err(err) => fail(EX_CONFIG, err),
    }
}

/// `migrate --to SEALER|file`, the key this store already serves moved between custody kinds with its
/// EndpointId kept (no device re-pairs). The sealer it moves from is the one the envelope names. Exit 0 done, 1 nothing
/// to do, 2 usage, 78 a sealer that cannot answer (nothing is changed then).
pub(crate) fn migrate(store: &Store, to: &str) -> ExitCode {
    let settings = match settings() {
        Ok(settings) => settings,
        Err(err) => return fail(2, err),
    };
    let target = if to == "file" {
        None
    } else {
        match SealerKind::from_word(to) {
            Some(kind) => Some(kind),
            None => return fail(2, "--to is se, yk-piv, yk-hmac or file"),
        }
    };
    let from = match store.sealed_reference() {
        Ok(sealed) => sealed
            .and_then(|(word, _)| SealerKind::from_word(&word))
            .map(|kind| sealer_for(kind, &settings, store)),
        Err(err) => return fail(EX_CONFIG, err),
    };
    let result = match target {
        None => match from.as_deref() {
            Some(from) => store.migrate_to_file(from),
            None if store.is_sealed() => Err(CustodyError::Refused(
                "the key is sealed under a sealer this helper does not know".to_string(),
            )),
            None => Err(CustodyError::Refused(
                "the key is not sealed; it already lives in a plain file".to_string(),
            )),
        },
        Some(kind) => {
            let to = sealer_for(kind, &settings, store);
            store.migrate_to_sealed(from.as_deref(), to.as_ref())
        }
    };
    match (result, target) {
        (Ok(_), Some(kind)) => {
            eprintln!(
                "vulpine-reach: {}; its EndpointId is unchanged, so no device pairs again. Set [reach] key_custody = \"sealed\" and sealer = \"{}\", then restart the helper. A backup or snapshot from while the key was a plain file still holds it; `seal --sealer {}` makes a fresh key instead (every device pairs again)",
                key_words(KeyCustody::Sealed, Some(kind.word())),
                kind.word(),
                kind.word()
            );
            ExitCode::SUCCESS
        }
        (Ok(_), None) => {
            eprintln!(
                "vulpine-reach: {}; its EndpointId is unchanged. Set [reach] key_custody = \"file\", then restart the helper; the old envelope was moved aside in the reach folder",
                key_words(KeyCustody::File, None)
            );
            ExitCode::SUCCESS
        }
        (Err(CustodyError::Refused(why)), _) => fail(1, why),
        (Err(err), _) => fail(EX_CONFIG, err),
    }
}
