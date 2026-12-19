//! [`crate::blobs`] without the `blobs` cargo feature: no iroh-blobs is linked. The provider is
//! uninhabited and its handler cannot be built, so the helper's and the control socket's code keeps one shape whichever
//! way the crate is built; [`Provider::open`] is the only way to make a provider and it refuses, so `[reach] blobs =
//! true` stops the helper at start (a plain refusal, never a silent no-op).

use std::path::{Path, PathBuf};

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::EndpointAddr;

use super::{BlobsError, Shared};

const UNBUILT: &str =
    "this vulpine-reach was built without the `blobs` feature (cargo --features blobs)";

/// The asset-pack provider of a build without the `blobs` feature: never constructed.
#[derive(Debug, Clone)]
pub enum Provider {}

impl Provider {
    /// Refuses: this build serves no packs.
    pub async fn open(_dir: &Path, _max_bytes: u64) -> Result<Provider, BlobsError> {
        Err(BlobsError::Refused(UNBUILT.to_string()))
    }

    /// The same folder as the full build (`<reach state>/blobs/store/`).
    pub fn dir_in(state: &Path) -> PathBuf {
        state.join("blobs").join("store")
    }

    pub fn handler(&self) -> BlobsHandler {
        match *self {}
    }

    pub fn connections(&self) -> u64 {
        match *self {}
    }

    pub async fn share(&self, _dir: &Path, _label: &str) -> Result<Shared, BlobsError> {
        match *self {}
    }
}

/// The `vulpine/blobs/1` handler of a build without the `blobs` feature: only [`Provider::handler`] could make one, and
/// no provider exists. (A struct rather than an empty enum, so the helper's `router.accept(.., provider.handler())`
/// does not read as unreachable code.)
#[derive(Debug, Clone)]
pub struct BlobsHandler {
    _never: (),
}

impl ProtocolHandler for BlobsHandler {
    async fn accept(&self, _connection: Connection) -> Result<(), AcceptError> {
        Ok(())
    }
}

/// Refuses: this build mints no tickets.
pub fn ticket(_addr: EndpointAddr, _root: &str) -> Result<String, BlobsError> {
    Err(BlobsError::Refused(UNBUILT.to_string()))
}
