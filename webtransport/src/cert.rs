//! The door's certificate: self-signed, ECDSA P-256, valid for under fourteen days.
//!
//! A browser accepts a WebTransport server it has only a hash for (`serverCertificateHashes`) when the certificate
//! is an X.509v3 certificate with an ECDSA P-256 key and a validity period under two weeks. A door on a home
//! network has no name a certificate authority would sign, so this is the certificate it serves, and its SHA-256 is
//! what a client pins.

use std::fmt;
use std::time::Duration;

use rcgen::{CertificateParams, KeyPair};
use time::OffsetDateTime;
use web_transport_noq::noq::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};

/// From `not_before` to `not_after`: thirteen days, under the fourteen a browser allows.
pub const VALIDITY: Duration = Duration::from_secs(13 * 24 * 60 * 60);
/// How far before its making a certificate's validity starts, so a client whose clock runs behind still takes it.
pub const BACKDATE: Duration = Duration::from_secs(60 * 60);

/// Why a certificate could not be made. The word names the step, never a name or a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertError {
    /// The time is outside what a certificate can state.
    Time,
    /// A name is not a DNS name or an IP address.
    Name,
    /// The key or the certificate could not be generated.
    Generate,
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CertError::Time => "door certificate: bad time",
            CertError::Name => "door certificate: bad name",
            CertError::Generate => "door certificate: not generated",
        })
    }
}

impl std::error::Error for CertError {}

/// One door certificate and its private key.
pub struct DoorCert {
    der: CertificateDer<'static>,
    key: Vec<u8>,
    fingerprint: [u8; 32],
    not_before: u64,
    not_after: u64,
}

impl Drop for DoorCert {
    fn drop(&mut self) {
        self.key.fill(0);
    }
}

/// A certificate as it is kept between runs: its DER bytes, its private key (PKCS#8 DER) and its validity. The
/// key is a secret: keep the parts in a file only its owner reads.
#[derive(Clone, PartialEq, Eq)]
pub struct CertParts {
    pub der: Vec<u8>,
    pub key: Vec<u8>,
    pub not_before: u64,
    pub not_after: u64,
}

/// The validity only, never the key.
impl fmt::Debug for CertParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CertParts({}..{})", self.not_before, self.not_after)
    }
}

/// The validity only: never the key, and the fingerprint is the caller's to print.
impl fmt::Debug for DoorCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DoorCert({}..{})", self.not_before, self.not_after)
    }
}

/// A DNS name or an IP address in its plain text form: letters, digits, `-`, `.` and (for IPv6) `:`. The
/// certificate library takes any ASCII string as a name, so the shape is checked here.
fn name_ok(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    if let Ok(ip) = name.parse::<std::net::IpAddr>() {
        return !ip.is_unspecified()
            && !ip.is_multicast()
            && !matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast());
    }
    if name.contains(':') || name.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn at(unix: u64) -> Result<OffsetDateTime, CertError> {
    let secs = i64::try_from(unix).map_err(|_| CertError::Time)?;
    OffsetDateTime::from_unix_timestamp(secs).map_err(|_| CertError::Time)
}

impl DoorCert {
    /// A new key and certificate for `names` (DNS names or IP addresses the door is dialed by), made at `now`
    /// (unix seconds). Valid from [`BACKDATE`] before `now` for [`VALIDITY`].
    pub fn generate(names: &[&str], now: u64) -> Result<Self, CertError> {
        let not_before = now.saturating_sub(BACKDATE.as_secs());
        let not_after = not_before
            .checked_add(VALIDITY.as_secs())
            .ok_or(CertError::Time)?;
        if names.is_empty() || !names.iter().all(|name| name_ok(name)) {
            return Err(CertError::Name);
        }
        let names: Vec<String> = names.iter().map(|name| (*name).to_string()).collect();
        let mut params = CertificateParams::new(names).map_err(|_| CertError::Name)?;
        params.not_before = at(not_before)?;
        params.not_after = at(not_after)?;
        // rcgen's default key is ECDSA P-256 with SHA-256: the one key a browser must accept by hash.
        let key = KeyPair::generate().map_err(|_| CertError::Generate)?;
        let cert = params.self_signed(&key).map_err(|_| CertError::Generate)?;
        let der = cert.der().clone();
        let digest = ring::digest::digest(&ring::digest::SHA256, der.as_ref());
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(digest.as_ref());
        Ok(DoorCert {
            der,
            key: key.serialize_der(),
            fingerprint,
            not_before,
            not_after,
        })
    }

    /// The certificate as it is kept between runs.
    pub fn to_parts(&self) -> CertParts {
        CertParts {
            der: self.der.as_ref().to_vec(),
            key: self.key.clone(),
            not_before: self.not_before,
            not_after: self.not_after,
        }
    }

    /// A certificate kept from an earlier run. Its bytes are taken as they are: a door that cannot serve them
    /// says so when it binds.
    pub fn from_parts(parts: CertParts) -> Result<Self, CertError> {
        if parts.der.is_empty() || parts.key.is_empty() {
            return Err(CertError::Generate);
        }
        if parts.not_before >= parts.not_after {
            return Err(CertError::Time);
        }
        let digest = ring::digest::digest(&ring::digest::SHA256, &parts.der);
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(digest.as_ref());
        Ok(DoorCert {
            der: CertificateDer::from(parts.der),
            key: parts.key,
            fingerprint,
            not_before: parts.not_before,
            not_after: parts.not_after,
        })
    }

    /// The SHA-256 of the certificate's DER bytes: what a client pins and what the hello's challenge names.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// When the certificate starts to be valid, unix seconds.
    pub fn not_before(&self) -> u64 {
        self.not_before
    }

    /// When the certificate stops being valid, unix seconds.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    pub(crate) fn der(&self) -> CertificateDer<'static> {
        self.der.clone()
    }

    pub(crate) fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_763_337_600;

    #[test]
    fn a_door_certificate_lives_under_fourteen_days_and_starts_before_it_was_made() {
        let cert = DoorCert::generate(&["localhost", "127.0.0.1"], NOW).unwrap();
        assert_eq!(cert.not_before(), NOW - 3600);
        let life = cert.not_after() - cert.not_before();
        assert!(life < 14 * 24 * 60 * 60, "{life}");
        assert_eq!(life, VALIDITY.as_secs());
    }

    #[test]
    fn the_fingerprint_is_the_sha256_of_the_der_and_two_certificates_never_share_one() {
        let one = DoorCert::generate(&["localhost"], NOW).unwrap();
        let two = DoorCert::generate(&["localhost"], NOW).unwrap();
        let digest = ring::digest::digest(&ring::digest::SHA256, one.der().as_ref());
        assert_eq!(one.fingerprint().as_slice(), digest.as_ref());
        assert_ne!(one.fingerprint(), two.fingerprint());
    }

    #[test]
    fn a_kept_certificate_comes_back_with_the_same_fingerprint_and_prints_no_key() {
        let cert = DoorCert::generate(&["localhost"], NOW).unwrap();
        let parts = cert.to_parts();
        assert_eq!(
            format!("{parts:?}").len(),
            "CertParts(1763334000..1764457200)".len()
        );
        let back = DoorCert::from_parts(parts.clone()).unwrap();
        assert_eq!(back.fingerprint(), cert.fingerprint());
        assert_eq!(back.not_after(), cert.not_after());
        assert_eq!(back.to_parts(), parts);
        let mut empty = parts.clone();
        empty.key.clear();
        assert_eq!(
            DoorCert::from_parts(empty).unwrap_err(),
            CertError::Generate
        );
        let mut backwards = parts;
        backwards.not_after = backwards.not_before;
        assert_eq!(
            DoorCert::from_parts(backwards).unwrap_err(),
            CertError::Time
        );
    }

    #[test]
    fn debug_prints_no_key_and_a_bad_name_is_refused_in_a_word() {
        let cert = DoorCert::generate(&["localhost"], NOW).unwrap();
        let text = format!("{cert:?}");
        assert!(text.starts_with("DoorCert("), "{text}");
        assert!(text.len() < 40, "{text}");
        for bad in [&["not a name"][..], &[""], &["a/b"], &[]] {
            assert_eq!(
                DoorCert::generate(bad, NOW).unwrap_err(),
                CertError::Name,
                "{bad:?}"
            );
        }
        assert!(DoorCert::generate(&["::1", "door.example"], NOW).is_ok());
    }
}
