//! The relay's folder: its long-lived key and the gateway it paired with.
//!
//! The files are the ones `vulpine-reach door relay` keeps in `<state>/reach-door-relay/`, byte for byte, so either
//! program reads what the other wrote: `secret.key` (hex, 0600), `endpoint.id` (the public half, 0644) and
//! `gateway.json` (0600). A file others can read is refused, never used, and so is a folder they can use.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use iroh::{EndpointAddr, EndpointId, RelayUrl, SecretKey};
use reach_core::hex::{hex, unhex};
use serde::{Deserialize, Serialize};

/// The relay's folder under a state root.
pub const DIR: &str = "reach-door-relay";
const SECRET_FILE: &str = "secret.key";
/// A sealed key's envelope (`vulpine-reach custody`): this crate opens none, and never makes a plain key beside one.
const SEALED_FILE: &str = "secret.key.sealed";
const ENDPOINT_ID_FILE: &str = "endpoint.id";
const GATEWAY_FILE: &str = "gateway.json";
const LOCK_FILE: &str = ".lock";
/// The most direct addresses a gateway's record carries.
pub(crate) const MAX_DIRECT: usize = 4;
const MAX_STORE_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    /// A file is readable by others than its owner: refused rather than used.
    Exposed(PathBuf),
    /// The folder can be used by others than its owner: refused, and its mode left alone.
    ExposedDir(PathBuf),
    /// A file could not be parsed.
    Corrupt(&'static str),
    /// The key is sealed: this program opens no sealed key and makes no plain one beside it.
    Sealed,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io(err) => write!(f, "relay store: {err}"),
            StoreError::Exposed(path) => write!(
                f,
                "relay store: {} is readable by others; it must be 0600",
                path.display()
            ),
            StoreError::ExposedDir(path) => write!(
                f,
                "relay store: others can use the folder {}; it must be 0700, so close it or name one of the relay's own",
                path.display()
            ),
            StoreError::Corrupt(what) => write!(f, "relay store: {what} could not be read"),
            StoreError::Sealed => {
                f.write_str("relay store: the key is sealed; this program reads only a plain key")
            }
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(err: io::Error) -> Self {
        StoreError::Io(err)
    }
}

/// `a.b.c.d-port,a.b.c.d-port`: the IPv4 addresses with a port among `addrs`, once each, at most [`MAX_DIRECT`].
pub(crate) fn encode_direct<'a>(addrs: impl IntoIterator<Item = &'a SocketAddr>) -> String {
    let mut out: Vec<SocketAddrV4> = Vec::new();
    for addr in addrs {
        if let SocketAddr::V4(v4) = addr {
            if v4.port() != 0 && !out.contains(v4) && out.len() < MAX_DIRECT {
                out.push(*v4);
            }
        }
    }
    out.iter()
        .map(|a| format!("{}-{}", a.ip(), a.port()))
        .collect::<Vec<_>>()
        .join(",")
}

/// The inverse of [`encode_direct`]: one to [`MAX_DIRECT`] addresses, each with a port. None for anything else.
pub(crate) fn decode_direct(text: &str) -> Option<Vec<SocketAddrV4>> {
    let mut out = Vec::new();
    for part in text.split(',') {
        if out.len() >= MAX_DIRECT {
            return None;
        }
        let (ip, port) = part.split_once('-')?;
        let ip: Ipv4Addr = ip.parse().ok()?;
        let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
        out.push(SocketAddrV4::new(ip, port));
    }
    (!out.is_empty()).then_some(out)
}

/// The record of the gateway this relay paired with.
#[derive(Serialize, Deserialize)]
struct GatewayFile {
    version: u32,
    label: String,
    endpoint_id: String,
    relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    direct: String,
}

/// The relay's folder.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// Open `dir`. One that does not exist is made for its owner alone (0700), with the folders above it. One that
    /// does may be anybody's choice of folder, so its mode is never changed: it is refused when others than its owner
    /// can use it.
    pub fn open_dir(dir: PathBuf) -> Result<Self, StoreError> {
        if let Err(err) = fs::symlink_metadata(&dir) {
            if err.kind() != io::ErrorKind::NotFound {
                return Err(err.into());
            }
            if let Some(above) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(above)?;
            }
            match DirBuilder::new().mode(0o700).create(&dir) {
                // Made by another process since: read below like any folder found here.
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                made => made?,
            }
        }
        let meta = fs::symlink_metadata(&dir)?;
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay store path must be a regular directory",
            )
            .into());
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(StoreError::ExposedDir(dir));
        }
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn lock(&self) -> io::Result<File> {
        let path = self.dir.join(LOCK_FILE);
        let pre = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "relay lock path must be a regular file",
                    ));
                }
                Some((meta.dev(), meta.ino()))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        };
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() || pre.is_some_and(|id| id != (meta.dev(), meta.ino())) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay lock path must be a regular file",
            ));
        }
        file.lock()?;
        Ok(file)
    }

    /// The relay's long-lived key: read from `secret.key`, or made and written (0600, exclusive create) on first
    /// use. `endpoint.id` is kept equal to its public half.
    pub fn secret_key(&self) -> Result<SecretKey, StoreError> {
        let _lock = self.lock()?;
        match fs::symlink_metadata(self.dir.join(SEALED_FILE)) {
            Ok(_) => return Err(StoreError::Sealed),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        let path = self.dir.join(SECRET_FILE);
        let key = match read_private(&path)? {
            Some(text) => {
                let bytes = unhex(text.trim())
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    .ok_or(StoreError::Corrupt(SECRET_FILE))?;
                SecretKey::from_bytes(&bytes)
            }
            None => {
                let key = SecretKey::generate();
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?;
                file.write_all(format!("{}\n", hex(&key.to_bytes())).as_bytes())?;
                file.sync_all()?;
                key
            }
        };
        self.write_public_id(&key.public())?;
        Ok(key)
    }

    fn write_public_id(&self, id: &EndpointId) -> Result<(), StoreError> {
        let text = format!("{id}\n");
        let path = self.dir.join(ENDPOINT_ID_FILE);
        if let Ok(lmeta) = fs::symlink_metadata(&path) {
            if lmeta.file_type().is_file() && lmeta.len() <= 256 {
                if let Ok(file) = File::open(&path) {
                    if let Ok(meta) = file.metadata() {
                        if meta.file_type().is_file()
                            && (meta.dev(), meta.ino()) == (lmeta.dev(), lmeta.ino())
                        {
                            let mut existing = String::new();
                            if file.take(257).read_to_string(&mut existing).is_ok()
                                && existing == text
                            {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }
        self.write(ENDPOINT_ID_FILE, text.as_bytes(), 0o644)
    }

    /// Write `name` whole: a temporary file beside it, then a rename.
    fn write(&self, name: &str, bytes: &[u8], mode: u32) -> Result<(), StoreError> {
        let tmp = self.dir.join(format!(".{name}.tmp"));
        if fs::symlink_metadata(&tmp).is_ok() {
            fs::remove_file(&tmp)?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, self.dir.join(name))?;
        Ok(())
    }

    /// Keep the gateway this relay paired with, and the label it was paired under.
    pub fn save_gateway(&self, label: &str, gateway: &EndpointAddr) -> Result<(), StoreError> {
        if !reach_core::pairing::valid_label(label) {
            return Err(StoreError::Corrupt(GATEWAY_FILE));
        }
        let _lock = self.lock()?;
        let file = GatewayFile {
            version: 1,
            label: label.to_string(),
            endpoint_id: gateway.id.to_string(),
            relay_url: gateway.relay_urls().next().map(|u| u.to_string()),
            direct: encode_direct(gateway.ip_addrs()),
        };
        let mut text =
            serde_json::to_string_pretty(&file).map_err(|_| StoreError::Corrupt("json"))?;
        text.push('\n');
        self.write(GATEWAY_FILE, text.as_bytes(), 0o600)
    }

    /// The gateway this relay paired with and the label it was paired under; None before a pairing.
    pub fn gateway(&self) -> Result<Option<(String, EndpointAddr)>, StoreError> {
        const BAD: StoreError = StoreError::Corrupt(GATEWAY_FILE);
        let Some(text) = read_private(&self.dir.join(GATEWAY_FILE))? else {
            return Ok(None);
        };
        let file: GatewayFile = serde_json::from_str(&text).map_err(|_| BAD)?;
        if file.version != 1 || !reach_core::pairing::valid_label(&file.label) {
            return Err(BAD);
        }
        let id: EndpointId = file.endpoint_id.parse().map_err(|_| BAD)?;
        let mut addr = EndpointAddr::new(id);
        if let Some(url) = file.relay_url {
            let url: RelayUrl = url.parse().map_err(|_| BAD)?;
            if !reach_core::pairing::relay_scheme_ok(url.scheme(), url.host_str()) {
                return Err(BAD);
            }
            addr = addr.with_relay_url(url);
        }
        if !file.direct.is_empty() {
            for one in decode_direct(&file.direct).ok_or(BAD)? {
                addr = addr.with_ip_addr(one.into());
            }
        }
        Ok(Some((file.label, addr)))
    }
}

/// The file's text, None when it does not exist; refused when its mode lets anyone but the owner read it.
fn read_private(path: &Path) -> Result<Option<String>, StoreError> {
    let lmeta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if !lmeta.file_type().is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file").into());
    }
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || (meta.dev(), meta.ino()) != (lmeta.dev(), lmeta.ino()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file").into());
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(StoreError::Exposed(path.to_path_buf()));
    }
    if meta.len() > MAX_STORE_BYTES {
        return Err(StoreError::Corrupt("file"));
    }
    let mut text = String::new();
    file.take(MAX_STORE_BYTES + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(StoreError::Corrupt("file"));
    }
    Ok(Some(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = PathBuf::from(".t").join(format!("st{}-{name}", std::process::id()));
        let _gone = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn the_key_is_made_once_kept_private_and_its_public_half_is_written_beside_it() {
        let store = Store::open_dir(scratch("key")).unwrap();
        let key = store.secret_key().unwrap();
        assert_eq!(store.secret_key().unwrap().to_bytes(), key.to_bytes());
        let mode = |name: &str| {
            fs::metadata(store.dir().join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode(SECRET_FILE), 0o600);
        assert_eq!(mode(ENDPOINT_ID_FILE), 0o644);
        assert_eq!(mode("."), 0o700);
        let id = fs::read_to_string(store.dir().join(ENDPOINT_ID_FILE)).unwrap();
        assert_eq!(id, format!("{}\n", key.public()));
        // The secret is hex of the 32 bytes and a newline, as `vulpine-reach` writes it.
        let text = fs::read_to_string(store.dir().join(SECRET_FILE)).unwrap();
        assert_eq!(text, format!("{}\n", hex(&key.to_bytes())));
    }

    /// `--dir` may name any folder: one that others can use is refused, not changed under its owner's feet.
    #[test]
    fn a_folder_others_can_use_is_refused_and_left_as_it_was() {
        let mode = |dir: &Path| fs::metadata(dir).unwrap().permissions().mode() & 0o777;
        for open in [0o755, 0o750, 0o770, 0o777, 0o702] {
            let dir = scratch(&format!("open-{open:o}"));
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(open)).unwrap();
            let refused = Store::open_dir(dir.clone())
                .map(|_| ())
                .unwrap_err()
                .to_string();
            assert!(refused.contains("it must be 0700"), "{open:o}: {refused}");
            assert_eq!(mode(&dir), open, "the folder's mode was changed");
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        }
        // A folder this program made before, or one its owner made private, opens as it did.
        let private = scratch("private");
        Store::open_dir(private.clone()).unwrap();
        assert_eq!(mode(&private), 0o700);
        Store::open_dir(private.clone()).unwrap();
        assert_eq!(mode(&private), 0o700);
        // The folders above a new one are made too, and only the last is the relay's.
        let nested = scratch("nested").join("above/relay");
        Store::open_dir(nested.clone()).unwrap();
        assert_eq!(mode(&nested), 0o700);
    }

    #[test]
    fn a_key_others_can_read_a_sealed_key_and_a_broken_key_are_refused() {
        let store = Store::open_dir(scratch("refused")).unwrap();
        store.secret_key().unwrap();
        let path = store.dir().join(SECRET_FILE);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(store.secret_key(), Err(StoreError::Exposed(_))));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, "not a key\n").unwrap();
        assert!(matches!(
            store.secret_key(),
            Err(StoreError::Corrupt(SECRET_FILE))
        ));
        // A sealed key: no plain key is read, and none is made beside the envelope.
        let sealed = Store::open_dir(scratch("sealed")).unwrap();
        fs::write(sealed.dir().join(SEALED_FILE), "{}").unwrap();
        assert!(matches!(sealed.secret_key(), Err(StoreError::Sealed)));
        assert!(!sealed.dir().join(SECRET_FILE).exists());
    }

    #[test]
    fn the_gateway_is_kept_with_its_relay_and_its_direct_addresses() {
        let store = Store::open_dir(scratch("gateway")).unwrap();
        assert!(store.gateway().unwrap().is_none());
        let id = SecretKey::generate().public();
        let direct: SocketAddr = "203.0.113.20:7843".parse().unwrap();
        let v6: SocketAddr = "[fe80::1]:7843".parse().unwrap();
        let addr = EndpointAddr::new(id)
            .with_relay_url("https://relay.example.com".parse().unwrap())
            .with_ip_addr(direct)
            .with_ip_addr(v6);
        store.save_gateway("edge relay", &addr).unwrap();
        let (label, read) = store.gateway().unwrap().unwrap();
        assert_eq!(label, "edge relay");
        assert_eq!(read.id, id);
        assert_eq!(read.relay_urls().count(), 1);
        // Only IPv4 addresses are kept.
        assert_eq!(read.ip_addrs().copied().collect::<Vec<_>>(), [direct]);
        let mode = fs::metadata(store.dir().join(GATEWAY_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        fs::write(store.dir().join(GATEWAY_FILE), "{").unwrap();
        fs::set_permissions(
            store.dir().join(GATEWAY_FILE),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(matches!(
            store.gateway(),
            Err(StoreError::Corrupt(GATEWAY_FILE))
        ));
    }

    #[test]
    fn direct_addresses_round_trip_and_anything_else_is_refused() {
        let addrs: Vec<SocketAddr> = vec![
            "192.0.2.2:7843".parse().unwrap(),
            "192.0.2.2:7843".parse().unwrap(),
            "192.0.2.3:1".parse().unwrap(),
        ];
        let text = encode_direct(&addrs);
        assert_eq!(text, "192.0.2.2-7843,192.0.2.3-1");
        assert_eq!(decode_direct(&text).unwrap().len(), 2);
        for bad in [
            "",
            "192.0.2.2",
            "192.0.2.2-0",
            "host-1",
            "1.1.1.1-1,2.2.2.2-2,3.3.3.3-3,4.4.4.4-4,5.5.5.5-5",
        ] {
            assert_eq!(decode_direct(bad), None, "{bad}");
        }
    }
}
