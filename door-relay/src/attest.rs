//! The attester a relay pairs with: an operator-chosen signer program.
//!
//! A row that grants `door` is sensitive, so the gateway takes it only with an attestation: a signature by a key
//! the relay's machine holds and cannot read out, over one statement naming the relay's key, the gateway and the
//! invitation ([`reach_core::attest::statement`]). This crate links no hardware and no cloud client: the signer is
//! a program, as every attester is (a YubiKey slot, a Secure Enclave key, a cloud KMS key).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

const ATTEST_STDOUT_MAX: u64 = 4096;

use reach_core::hex::{hex, unhex};

pub use reach_core::attest::{AttestKind, Attester, Signed};

/// An operator-chosen signer program (an absolute path): the statement in hex and a newline on stdin; one line
/// `<ed25519|p256> <public key hex> <signature hex>` on stdout; exit 0. It is given no arguments.
#[derive(Debug, Clone)]
pub struct CommandAttester {
    program: PathBuf,
}

impl CommandAttester {
    /// Refused unless `program` is absolute (never a bare name on PATH).
    pub fn new(program: PathBuf) -> Result<Self, String> {
        let bad_bytes = program
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|b| *b < 0x20 || *b == 0x7f);
        if bad_bytes
            || !program.is_absolute()
            || program
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("--attest-with needs an absolute path to the signer program".to_string());
        }
        Ok(Self { program })
    }
}

impl Attester for CommandAttester {
    fn attest(&self, statement: &[u8]) -> Result<Signed, String> {
        let mut child = Command::new(&self.program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|err| format!("the attestation signer did not start ({})", err.kind()))?;
        if let Some(mut stdin) = child.stdin.take() {
            if let Err(err) = writeln!(stdin, "{}", hex(statement)) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("the attestation signer: {err}"));
            }
        }
        let mut stdout_bytes = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            if let Err(err) = stdout
                .take(ATTEST_STDOUT_MAX + 1)
                .read_to_end(&mut stdout_bytes)
            {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("the attestation signer: {err}"));
            }
            if stdout_bytes.len() as u64 > ATTEST_STDOUT_MAX {
                let _ = child.kill();
                let _ = child.wait();
                return Err("the attestation signer's answer is unreadable".to_string());
            }
        }
        let status = child
            .wait()
            .map_err(|err| format!("the attestation signer: {err}"))?;
        if !status.success() {
            return Err(
                "the attestation signer refused (is the hardware key present?)".to_string(),
            );
        }
        let text = String::from_utf8_lossy(&stdout_bytes);
        let mut words = text.split_whitespace();
        let unreadable = || "the attestation signer's answer is unreadable".to_string();
        let kind = words
            .next()
            .and_then(AttestKind::from_word)
            .ok_or_else(unreadable)?;
        let public_key = words.next().and_then(unhex).ok_or_else(unreadable)?;
        let signature = words.next().and_then(unhex).ok_or_else(unreadable)?;
        if words.next().is_some() {
            return Err(unreadable());
        }
        let signed = Signed {
            kind,
            public_key,
            signature,
        };
        // Checked here, before anything is sent: a signer that signed other bytes pairs nothing.
        if !signed.verifies(statement) {
            return Err("the attestation signer's signature does not verify".to_string());
        }
        Ok(signed)
    }
}
