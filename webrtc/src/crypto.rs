//! The door's crypto provider for str0m: what the stack needs to end ICE and DTLS for data channels, and nothing
//! for media.
//!
//! str0m takes its crypto through a provider. Its own backends are `aws-lc-rs` (a C library build) and a pure-Rust
//! one that still pulls `aws-lc-rs` in to make a certificate. This one links neither:
//!
//! - STUN's HMAC-SHA1 and the SHA-1 and SHA-256 digests are `ring`, which every reach crate already links.
//! - DTLS is dimpl on its RustCrypto backend. The wrapper (`Dtls` and `Instance` below) is adapted from
//!   `src/dtls.rs` of `str0m-rust-crypto` 0.7.0 (<https://github.com/algesten/str0m>, MIT OR Apache-2.0, author
//!   Martin Algesten; its copyright line is in `THIRD_PARTY_NOTICES.md` at the repository root).
//!   It differs in four places: no certificate generation (the door is handed its certificate), the server
//!   cookie stays on, the settings are built once and shared, and the debug output hides the session state.
//! - SRTP is refused. The door opens data channels only, so no media key is ever used; a cipher made from this
//!   provider fails every call instead of pretending.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use ring::{digest, hmac};
use str0m::config::{CryptoProvider, DtlsCert, DtlsVersion};
use str0m::crypto::dtls::{DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider, ProtocolVersion};
use str0m::crypto::{
    AeadAes128GcmCipher, AeadAes256GcmCipher, Aes128CmSha1_80Cipher, CryptoError, Sha1HmacProvider,
    Sha1Provider, Sha256Provider, SrtpProvider, SupportedAeadAes128Gcm, SupportedAeadAes256Gcm,
    SupportedAes128CmSha1_80,
};

/// The provider every door session is built with.
pub(crate) fn provider() -> CryptoProvider {
    CryptoProvider {
        srtp_provider: &NoMedia,
        sha1_hmac_provider: &Hashes,
        sha1_provider: &Hashes,
        sha256_provider: &Hashes,
        dtls_provider: &Dtls,
    }
}

/// HMAC-SHA1 of `payloads` under `key`: STUN's message integrity.
pub(crate) fn sha1_hmac(key: &[u8], payloads: &[&[u8]]) -> [u8; 20] {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let mut context = hmac::Context::with_key(&key);
    for payload in payloads {
        context.update(payload);
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(context.sign().as_ref());
    out
}

/// The SHA-256 of `bytes`.
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, bytes).as_ref());
    out
}

#[derive(Debug)]
struct Hashes;

impl Sha1HmacProvider for Hashes {
    fn sha1_hmac(&self, key: &[u8], payloads: &[&[u8]]) -> [u8; 20] {
        sha1_hmac(key, payloads)
    }
}

impl Sha1Provider for Hashes {
    fn sha1(&self, data: &[u8]) -> [u8; 20] {
        let mut out = [0u8; 20];
        out.copy_from_slice(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data).as_ref());
        out
    }
}

impl Sha256Provider for Hashes {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        sha256(data)
    }
}

/// The DTLS settings every connection with this `mtu` runs on, built once and shared.
///
/// `build` self-tests the whole crypto backend each time (key exchanges, signatures, ciphers): milliseconds in a
/// release build, against a fraction of one for the connection itself. The door makes a connection for every
/// stranger's first check, on the task that carries all its sessions, so it must not pay that per knock. The
/// settings hold no secret and no state: each connection draws its own cookie secret and keys.
fn config(mtu: Option<usize>) -> Result<Arc<dimpl::Config>, CryptoError> {
    // One entry per MTU in use, and the crate uses one.
    static BUILT: Mutex<Vec<(Option<usize>, Arc<dimpl::Config>)>> = Mutex::new(Vec::new());
    let mut built = BUILT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, config)) = built.iter().find(|(of, _)| *of == mtu) {
        return Ok(Arc::clone(config));
    }
    // The cookie stays on. The door's ICE name and password are public (there is no signaling to hand out a
    // secret one), so an answered ICE check does not show the peer is at its address; the cookie round trip
    // does, before the door sends its certificate flight anywhere.
    let mut builder = dimpl::Config::builder().use_server_cookie(true);
    if let Some(mtu) = mtu {
        builder = builder.mtu(mtu);
    }
    let config = Arc::new(
        builder
            .build()
            .map_err(|err| CryptoError::Other(format!("dtls config: {err}")))?,
    );
    built.push((mtu, Arc::clone(&config)));
    Ok(config)
}

#[derive(Debug)]
struct Dtls;

impl DtlsProvider for Dtls {
    /// None: the door is handed its certificate (`RtcConfig::set_dtls_cert`) and this provider makes none.
    fn generate_certificate(&self) -> Option<DtlsCert> {
        None
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        dtls_version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let certificate = dimpl::DtlsCertificate {
            certificate: cert.certificate.clone(),
            private_key: cert.private_key.clone(),
        };
        let config = config(mtu)?;
        let dtls = match dtls_version {
            DtlsVersion::Dtls12 => dimpl::Dtls::new_12(config, certificate, now),
            DtlsVersion::Dtls13 => dimpl::Dtls::new_13(config, certificate, now),
            DtlsVersion::Auto => dimpl::Dtls::new_auto(config, certificate, now),
            other => return Err(CryptoError::Other(format!("dtls version: {other}"))),
        };
        Ok(Box::new(Instance(dtls)))
    }
}

struct Instance(dimpl::Dtls);

/// Nothing of the handshake's state: it holds the session's keys.
impl std::fmt::Debug for Instance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Instance")
    }
}

impl DtlsInstance for Instance {
    fn set_active(&mut self, active: bool) {
        self.0.set_active(active);
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        self.0.handle_packet(packet)
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        self.0.poll_output(buf)
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.0.handle_timeout(now)
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        self.0.send_application_data(data)
    }

    fn is_active(&self) -> bool {
        self.0.is_active()
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.0.protocol_version()
    }

    fn is_closing(&self) -> bool {
        self.0.is_closing()
    }

    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.0.close()
    }
}

/// The SRTP half of the provider, for a door that carries no media. A browser's DTLS hello still offers SRTP
/// profiles, so the stack derives media keys it never uses: the derivation's block cipher answers zeros and every
/// cipher made from it refuses.
#[derive(Debug)]
struct NoMedia;

fn no_media<T>() -> Result<T, CryptoError> {
    Err(CryptoError::Other("this door carries no media".to_string()))
}

impl SrtpProvider for NoMedia {
    fn aes_128_cm_sha1_80(&self) -> &'static dyn SupportedAes128CmSha1_80 {
        &NoMedia
    }

    fn aead_aes_128_gcm(&self) -> &'static dyn SupportedAeadAes128Gcm {
        &NoMedia
    }

    fn aead_aes_256_gcm(&self) -> &'static dyn SupportedAeadAes256Gcm {
        &NoMedia
    }

    fn srtp_aes_128_ecb_round(&self, _key: &[u8], _input: &[u8], output: &mut [u8]) {
        output.fill(0);
    }

    fn srtp_aes_256_ecb_round(&self, _key: &[u8], _input: &[u8], output: &mut [u8]) {
        output.fill(0);
    }
}

impl SupportedAes128CmSha1_80 for NoMedia {
    fn create_cipher(&self, _key: [u8; 16], _encrypt: bool) -> Box<dyn Aes128CmSha1_80Cipher> {
        Box::new(NoMedia)
    }
}

impl SupportedAeadAes128Gcm for NoMedia {
    fn create_cipher(&self, _key: [u8; 16], _encrypt: bool) -> Box<dyn AeadAes128GcmCipher> {
        Box::new(NoMedia)
    }
}

impl SupportedAeadAes256Gcm for NoMedia {
    fn create_cipher(&self, _key: [u8; 32], _encrypt: bool) -> Box<dyn AeadAes256GcmCipher> {
        Box::new(NoMedia)
    }
}

impl Aes128CmSha1_80Cipher for NoMedia {
    fn encrypt(
        &mut self,
        _iv: &[u8; 16],
        _input: &[u8],
        _output: &mut [u8],
    ) -> Result<(), CryptoError> {
        no_media()
    }

    fn decrypt(
        &mut self,
        _iv: &[u8; 16],
        _input: &[u8],
        _output: &mut [u8],
    ) -> Result<(), CryptoError> {
        no_media()
    }
}

impl AeadAes128GcmCipher for NoMedia {
    fn encrypt(
        &mut self,
        _iv: &[u8; 12],
        _aad: &[u8],
        _input: &[u8],
        _output: &mut [u8],
    ) -> Result<(), CryptoError> {
        no_media()
    }

    fn decrypt(
        &mut self,
        _iv: &[u8; 12],
        _aads: &[&[u8]],
        _input: &[u8],
        _output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        no_media()
    }
}

impl AeadAes256GcmCipher for NoMedia {
    fn encrypt(
        &mut self,
        _iv: &[u8; 12],
        _aad: &[u8],
        _input: &[u8],
        _output: &mut [u8],
    ) -> Result<(), CryptoError> {
        no_media()
    }

    fn decrypt(
        &mut self,
        _iv: &[u8; 12],
        _aads: &[&[u8]],
        _input: &[u8],
        _output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        no_media()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Building the settings self-tests the whole crypto backend, key exchanges included. A stranger's knock must
    /// not make the door pay for that, or a few hundred knocks a second hold up every session it carries.
    #[test]
    fn connections_share_one_self_tested_config() {
        let first = config(Some(1200)).unwrap();
        assert!(first.use_server_cookie());
        assert!(Arc::ptr_eq(&first, &config(Some(1200)).unwrap()));
        let other = config(Some(1100)).unwrap();
        assert_eq!((first.mtu(), other.mtu()), (1200, 1100));
        assert!(Arc::ptr_eq(&first, &config(Some(1200)).unwrap()));
    }
}
