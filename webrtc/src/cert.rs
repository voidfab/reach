//! A DTLS certificate and its private key, as the door and the native client are handed them.

use std::fmt;

use str0m::config::DtlsCert;

use crate::crypto;

/// One certificate (DER) and its private key (PKCS#8 DER, ECDSA P-256).
///
/// A door serves the certificate its client pinned by hash. The helper hands this door the same certificates its
/// WebTransport door serves, so one pins list covers both.
#[derive(Clone)]
pub struct Cert {
    pub(crate) der: Vec<u8>,
    pub(crate) key: Vec<u8>,
}

impl Drop for Cert {
    fn drop(&mut self) {
        self.key.fill(0);
    }
}

/// The certificate's size only, never the key.
impl fmt::Debug for Cert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cert({} bytes)", self.der.len())
    }
}

impl Cert {
    /// A certificate made elsewhere: its DER bytes and its private key as PKCS#8 DER.
    pub fn new(der: Vec<u8>, key: Vec<u8>) -> Self {
        Cert { der, key }
    }

    /// A new self-signed certificate with a new ECDSA P-256 key: what a native client presents. The door reads
    /// nothing from a client's certificate; the door hello proves the client.
    pub fn generate() -> Option<Self> {
        let key = rcgen::KeyPair::generate().ok()?;
        let params = rcgen::CertificateParams::new(vec!["reach".to_string()]).ok()?;
        let made = params.self_signed(&key).ok()?;
        Some(Cert {
            der: made.der().to_vec(),
            key: key.serialize_der(),
        })
    }

    /// The SHA-256 of the certificate's DER bytes: what a client pins.
    pub fn fingerprint(&self) -> [u8; 32] {
        crypto::sha256(&self.der)
    }

    pub(crate) fn dtls(&self) -> DtlsCert {
        DtlsCert {
            certificate: self.der.clone(),
            private_key: self.key.clone(),
        }
    }
}
