//! Restart-safe stable direct UDP port helper, relay/discovery address registry, and phone dial/refresh client.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use iroh::{EndpointAddr, EndpointId, RelayUrl, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::doc::{check_endpoint_id, read_text_safe, sync_err, write_atomic_private};
use super::RelayAllowlistSync;
use crate::allowlist::SyncError;
use crate::direct::{
    filter_nearby_addrs, is_dialable_from, is_nearby_addr, validate_helper_port, Ipv4Net,
    DEFAULT_HELPER_PORT, MAX_DIRECT,
};
use crate::pairing::{hex, now_secs, valid_label};
use crate::relay_access::RelayAccessResponder;

#[derive(Debug, Clone)]
pub struct HelperNetworkConfig {
    pub helper_port: Option<u16>,
    pub bind_ip: IpAddr,
    pub advertise_ips: Vec<IpAddr>,
    pub relay_url: Option<String>,
    pub fallback_to_random: bool,
}

impl Default for HelperNetworkConfig {
    fn default() -> Self {
        Self {
            helper_port: Some(DEFAULT_HELPER_PORT),
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            advertise_ips: Vec::new(),
            relay_url: None,
            fallback_to_random: true,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DiscoveryRecord {
    pub endpoint_id: String,
    pub direct_addrs: Vec<SocketAddr>,
    pub relay_url: Option<String>,
    pub epoch: u64,
    pub updated_at: u64,
}

impl fmt::Debug for DiscoveryRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryRecord")
            .field("direct_addrs", &self.direct_addrs)
            .field("relay_url", &self.relay_url)
            .field("epoch", &self.epoch)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

#[derive(Default)]
pub struct RelayDiscoveryRegistry {
    access: Option<Arc<RelayAccessResponder>>,
    records: Mutex<BTreeMap<String, DiscoveryRecord>>,
}

impl RelayDiscoveryRegistry {
    pub fn new(access: Option<Arc<RelayAccessResponder>>) -> Self {
        Self {
            access,
            records: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn publish(&self, record: DiscoveryRecord) -> Result<(), SyncError> {
        const MAX_RECORDS: usize = 4096;
        let endpoint_id = check_endpoint_id(&record.endpoint_id, "discovery endpoint_id")?;
        if let Some(url_str) = &record.relay_url {
            let url: RelayUrl = url_str
                .parse()
                .map_err(|_| sync_err("discovery relay_url is invalid"))?;
            if !reach_core::pairing::relay_scheme_ok(url.scheme(), url.host_str()) {
                return Err(sync_err("discovery relay_url scheme is not allowed"));
            }
        }
        let clean_addrs = filter_nearby_addrs(record.direct_addrs, MAX_DIRECT);
        let clean = DiscoveryRecord {
            endpoint_id: endpoint_id.clone(),
            direct_addrs: clean_addrs,
            relay_url: record.relay_url,
            epoch: record.epoch,
            updated_at: record.updated_at,
        };
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        if !records.contains_key(&endpoint_id) && records.len() >= MAX_RECORDS {
            return Err(sync_err("discovery registry capacity exceeded"));
        }
        records.insert(endpoint_id, clean);
        Ok(())
    }

    pub fn lookup(
        &self,
        gateway_endpoint_id: &str,
        caller_endpoint_id: Option<&str>,
    ) -> Result<Option<DiscoveryRecord>, SyncError> {
        let gateway_id = check_endpoint_id(gateway_endpoint_id, "gateway endpoint_id")?;
        if let Some(access) = &self.access {
            let Some(caller_raw) = caller_endpoint_id else {
                return Ok(None);
            };
            let caller_id = check_endpoint_id(caller_raw, "caller endpoint_id")?;
            if !access.sync().allows(&caller_id) || !access.sync().allows(&gateway_id) {
                return Ok(None);
            }
        }
        Ok(self
            .records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&gateway_id)
            .cloned())
    }
}

struct RunningUdp {
    bound_port: u16,
    stop_tx: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

pub struct DirectUdpHelper {
    gateway_endpoint_id: String,
    sync: Arc<RelayAllowlistSync>,
    config: HelperNetworkConfig,
    discovery: Option<Arc<RelayDiscoveryRegistry>>,
    running: Option<RunningUdp>,
    fell_back_to_random: bool,
    epoch: u64,
}

impl DirectUdpHelper {
    pub fn new(
        gateway_endpoint_id: &str,
        sync: Arc<RelayAllowlistSync>,
        config: HelperNetworkConfig,
        discovery: Option<Arc<RelayDiscoveryRegistry>>,
    ) -> Result<Self, SyncError> {
        let gateway_endpoint_id = check_endpoint_id(gateway_endpoint_id, "gateway_endpoint_id")?;
        Ok(Self {
            gateway_endpoint_id,
            sync,
            config,
            discovery,
            running: None,
            fell_back_to_random: false,
            epoch: 0,
        })
    }

    pub fn bound_port(&self) -> Result<u16, SyncError> {
        self.running
            .as_ref()
            .map(|r| r.bound_port)
            .ok_or_else(|| sync_err("helper is not running"))
    }

    pub fn fell_back_to_random(&self) -> bool {
        self.fell_back_to_random
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn direct_addrs(&self) -> Result<Vec<SocketAddr>, SyncError> {
        let port = self.bound_port()?;
        let ips: Vec<IpAddr> = if self.config.advertise_ips.is_empty() {
            vec![self.config.bind_ip]
        } else {
            self.config.advertise_ips.clone()
        };
        Ok(filter_nearby_addrs(
            ips.into_iter().map(|ip| SocketAddr::new(ip, port)),
            MAX_DIRECT,
        ))
    }

    pub async fn start(&mut self) -> Result<(), SyncError> {
        if self.running.is_some() {
            return Ok(());
        }
        let target_port = validate_helper_port(self.config.helper_port);
        let (sock, fell_back) =
            match UdpSocket::bind(SocketAddr::new(self.config.bind_ip, target_port)).await {
                Ok(sock) => (sock, false),
                Err(e)
                    if target_port != 0
                        && self.config.fallback_to_random
                        && matches!(
                            e.kind(),
                            io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                        ) =>
                {
                    let sock = UdpSocket::bind(SocketAddr::new(self.config.bind_ip, 0))
                        .await
                        .map_err(|e2| sync_err(format!("cannot bind fallback UDP port: {e2}")))?;
                    (sock, true)
                }
                Err(e) => {
                    return Err(sync_err(format!(
                        "cannot bind helper UDP port {target_port}: {e}"
                    )));
                }
            };
        let bound_port = sock
            .local_addr()
            .map_err(|e| sync_err(e.to_string()))?
            .port();
        self.fell_back_to_random = fell_back;
        self.epoch += 1;

        let (stop_tx, mut stop_rx) = oneshot::channel();
        let sync = Arc::clone(&self.sync);
        let gateway_id = self.gateway_endpoint_id.clone();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    res = sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { break };
                        if let Some(reply) = handle_udp_probe(&sync, &gateway_id, bound_port, &buf[..n]) {
                            if sock.send_to(&reply, peer).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });
        self.running = Some(RunningUdp {
            bound_port,
            stop_tx,
            task,
        });
        if let Some(discovery) = &self.discovery {
            discovery.publish(DiscoveryRecord {
                endpoint_id: self.gateway_endpoint_id.clone(),
                direct_addrs: self.direct_addrs()?,
                relay_url: self.config.relay_url.clone(),
                epoch: self.epoch,
                updated_at: now_secs(),
            })?;
        }
        Ok(())
    }

    pub async fn stop(&mut self) {
        if let Some(running) = self.running.take() {
            let _ = running.stop_tx.send(());
            let _ = running.task.await;
        }
    }

    pub async fn restart(
        &mut self,
        new_config: Option<HelperNetworkConfig>,
    ) -> Result<(), SyncError> {
        self.stop().await;
        if let Some(cfg) = new_config {
            self.config = cfg;
        }
        self.start().await
    }
}

fn handle_udp_probe(
    sync: &RelayAllowlistSync,
    gateway_id: &str,
    bound_port: u16,
    data: &[u8],
) -> Option<Vec<u8>> {
    let msg: Value = serde_json::from_slice(data).ok()?;
    let obj = msg.as_object()?;
    if obj.get("op").and_then(Value::as_str) != Some("dial") {
        return None;
    }
    let nonce = obj.get("nonce").and_then(Value::as_str)?;
    if nonce.is_empty() || nonce.len() > 128 {
        return None;
    }
    let client_id = obj.get("client_id").and_then(Value::as_str).unwrap_or("");
    let reply = if !sync.allows(client_id) {
        serde_json::json!({ "v": 1, "ok": false, "reason": "unpaired" })
    } else {
        serde_json::json!({
            "v": 1,
            "ok": true,
            "gateway_id": gateway_id,
            "nonce": nonce,
            "port": bound_port,
        })
    };
    serde_json::to_vec(&reply).ok()
}

#[derive(Clone, PartialEq, Eq)]
pub struct PhoneGatewayRecord {
    pub version: u32,
    pub label: String,
    pub endpoint_id: String,
    pub direct_addrs: Vec<SocketAddr>,
    pub relay_url: Option<String>,
    pub kept_addr: Option<SocketAddr>,
}

impl fmt::Debug for PhoneGatewayRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhoneGatewayRecord")
            .field("version", &self.version)
            .field("label", &self.label)
            .field("direct_addrs", &self.direct_addrs)
            .field("relay_url", &self.relay_url)
            .field("kept_addr", &self.kept_addr)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct GatewayRecordFile {
    version: u32,
    label: String,
    endpoint_id: String,
    #[serde(default)]
    direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kept_addr: Option<String>,
}

fn parse_nearby_socket_addr(text: &str) -> Result<SocketAddr, SyncError> {
    let parsed: SocketAddr = text
        .parse()
        .map_err(|_| sync_err("invalid direct address entry"))?;
    if !is_nearby_addr(&parsed) {
        return Err(sync_err("direct address is not a nearby IP:port"));
    }
    Ok(SocketAddr::new(parsed.ip().to_canonical(), parsed.port()))
}

impl PhoneGatewayRecord {
    pub fn save(&self, path: &Path) -> Result<(), SyncError> {
        let file = GatewayRecordFile {
            version: self.version,
            label: self.label.clone(),
            endpoint_id: self.endpoint_id.clone(),
            direct_addrs: self.direct_addrs.iter().map(ToString::to_string).collect(),
            relay_url: self.relay_url.clone(),
            kept_addr: self.kept_addr.map(|a| a.to_string()),
        };
        let text = serde_json::to_string_pretty(&file)
            .map_err(|_| sync_err("failed to serialize gateway.json"))?;
        write_atomic_private(path, &format!("{text}\n"))
    }

    pub fn load(path: &Path, check_permissions: bool) -> Result<Self, SyncError> {
        let raw = read_text_safe(path, check_permissions)?;
        let file: GatewayRecordFile =
            serde_json::from_str(&raw).map_err(|_| sync_err("corrupt gateway.json"))?;
        if file.version != 1 {
            return Err(sync_err("corrupt gateway.json"));
        }
        if !valid_label(&file.label) {
            return Err(sync_err("gateway.json has an invalid label"));
        }
        let endpoint_id = check_endpoint_id(&file.endpoint_id, "gateway.json endpoint_id")?;
        let addrs = file
            .direct_addrs
            .iter()
            .map(|s| parse_nearby_socket_addr(s))
            .collect::<Result<Vec<_>, _>>()?;
        let kept_addr = file
            .kept_addr
            .as_deref()
            .map(parse_nearby_socket_addr)
            .transpose()?;
        if let Some(url_str) = &file.relay_url {
            let url: RelayUrl = url_str
                .parse()
                .map_err(|_| sync_err("gateway.json relay_url is invalid"))?;
            if !reach_core::pairing::relay_scheme_ok(url.scheme(), url.host_str()) {
                return Err(sync_err("gateway.json relay_url scheme is not allowed"));
            }
        }
        Ok(Self {
            version: 1,
            label: file.label,
            endpoint_id,
            direct_addrs: filter_nearby_addrs(addrs, MAX_DIRECT),
            relay_url: file.relay_url,
            kept_addr,
        })
    }

    pub fn to_endpoint_addr(&self) -> Result<EndpointAddr, SyncError> {
        let id: EndpointId = self
            .endpoint_id
            .parse()
            .map_err(|_| sync_err("gateway.json endpoint_id is invalid"))?;
        let mut out = EndpointAddr::new(id);
        if let Some(url_str) = &self.relay_url {
            let url: RelayUrl = url_str
                .parse()
                .map_err(|_| sync_err("gateway.json relay_url is invalid"))?;
            if !reach_core::pairing::relay_scheme_ok(url.scheme(), url.host_str()) {
                return Err(sync_err("gateway.json relay_url scheme is not allowed"));
            }
            out = out.with_relay_url(url);
        }
        for addr in &self.direct_addrs {
            out = out.with_ip_addr(*addr);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialPath {
    Direct,
    DirectRefreshed,
    Relay,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialResult {
    pub ok: bool,
    pub path: DialPath,
    pub addr: Option<SocketAddr>,
    pub refreshed: bool,
    pub reason: Option<String>,
}

pub struct PhoneClient {
    client_endpoint_id: String,
    pub record: PhoneGatewayRecord,
    record_path: Option<PathBuf>,
    discovery: Option<Arc<RelayDiscoveryRegistry>>,
    relay_access: Option<Arc<RelayAccessResponder>>,
}

impl PhoneClient {
    pub fn new(
        client_endpoint_id: &str,
        record: PhoneGatewayRecord,
        record_path: Option<PathBuf>,
        discovery: Option<Arc<RelayDiscoveryRegistry>>,
        relay_access: Option<Arc<RelayAccessResponder>>,
    ) -> Result<Self, SyncError> {
        Ok(Self {
            client_endpoint_id: check_endpoint_id(client_endpoint_id, "client_endpoint_id")?,
            record,
            record_path,
            discovery,
            relay_access,
        })
    }

    fn candidates(&self, local_networks: &[Ipv4Net]) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for addr in self
            .record
            .kept_addr
            .into_iter()
            .chain(self.record.direct_addrs.iter().copied())
        {
            if is_dialable_from(&addr, local_networks) && !out.contains(&addr) {
                out.push(addr);
            }
        }
        out
    }

    fn relay_admits_pair(&self) -> bool {
        match &self.relay_access {
            None => true,
            Some(access) => {
                access.sync().allows(&self.client_endpoint_id)
                    && access.sync().allows(&self.record.endpoint_id)
            }
        }
    }

    async fn probe_direct(&self, addr: SocketAddr, timeout: Duration) -> Result<(), String> {
        let nonce = hex(&SecretKey::generate().to_bytes()[..16]);
        let payload = serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "op": "dial",
            "client_id": self.client_endpoint_id,
            "nonce": nonce,
        }))
        .map_err(|_| "encode".to_string())?;
        let bind_ip = match addr {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            SocketAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        };
        let sock = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .map_err(|_| "bind".to_string())?;
        sock.send_to(&payload, addr)
            .await
            .map_err(|_| "timeout".to_string())?;
        let mut buf = [0u8; 4096];
        let n = match tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => n,
            _ => return Err("timeout".to_string()),
        };
        let reply: Value =
            serde_json::from_slice(&buf[..n]).map_err(|_| "bad-reply".to_string())?;
        let obj = reply.as_object().ok_or_else(|| "bad-reply".to_string())?;
        if !obj.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(obj
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("refused")
                .to_string());
        }
        if obj.get("gateway_id").and_then(Value::as_str) != Some(self.record.endpoint_id.as_str()) {
            return Err("gateway-key-mismatch".to_string());
        }
        let reply_nonce = obj.get("nonce").and_then(Value::as_str).unwrap_or("");
        if !ct_eq(reply_nonce.as_bytes(), nonce.as_bytes()) {
            return Err("nonce-mismatch".to_string());
        }
        Ok(())
    }

    pub async fn dial(
        &mut self,
        timeout: Duration,
        local_networks: &[Ipv4Net],
        allow_relay_refresh: bool,
    ) -> DialResult {
        let mut last_reason = "no-direct-addrs".to_string();
        for addr in self.candidates(local_networks) {
            match self.probe_direct(addr, timeout).await {
                Ok(()) => {
                    self.record.kept_addr = Some(addr);
                    if let Some(path) = &self.record_path {
                        let _ = self.record.save(path);
                    }
                    return DialResult {
                        ok: true,
                        path: DialPath::Direct,
                        addr: Some(addr),
                        refreshed: false,
                        reason: None,
                    };
                }
                Err(reason) => {
                    if reason == "unpaired" {
                        return DialResult {
                            ok: false,
                            path: DialPath::None,
                            addr: None,
                            refreshed: false,
                            reason: Some(reason),
                        };
                    }
                    last_reason = reason;
                }
            }
        }

        if !allow_relay_refresh {
            return DialResult {
                ok: false,
                path: DialPath::None,
                addr: None,
                refreshed: false,
                reason: Some(last_reason),
            };
        }

        if !self.relay_admits_pair() {
            return DialResult {
                ok: false,
                path: DialPath::None,
                addr: None,
                refreshed: false,
                reason: Some("relay-denied".to_string()),
            };
        }

        let Some(discovery) = &self.discovery else {
            return self.relay_or_fail(false, last_reason);
        };
        let fresh = discovery
            .lookup(&self.record.endpoint_id, Some(&self.client_endpoint_id))
            .ok()
            .flatten();
        let Some(fresh) = fresh else {
            return self.relay_or_fail(false, "discovery-empty".to_string());
        };

        self.record.direct_addrs = fresh.direct_addrs;
        if let Some(url) = fresh.relay_url {
            self.record.relay_url = Some(url);
        }
        self.record.kept_addr = None;
        if let Some(path) = &self.record_path {
            let _ = self.record.save(path);
        }

        for addr in self.candidates(local_networks) {
            match self.probe_direct(addr, timeout).await {
                Ok(()) => {
                    self.record.kept_addr = Some(addr);
                    if let Some(path) = &self.record_path {
                        let _ = self.record.save(path);
                    }
                    return DialResult {
                        ok: true,
                        path: DialPath::DirectRefreshed,
                        addr: Some(addr),
                        refreshed: true,
                        reason: None,
                    };
                }
                Err(reason) => last_reason = reason,
            }
        }

        self.relay_or_fail(true, last_reason)
    }

    fn relay_or_fail(&self, refreshed: bool, reason: String) -> DialResult {
        if self.record.relay_url.is_some() {
            DialResult {
                ok: true,
                path: DialPath::Relay,
                addr: None,
                refreshed,
                reason: None,
            }
        } else {
            DialResult {
                ok: false,
                path: DialPath::None,
                addr: None,
                refreshed,
                reason: Some(reason),
            }
        }
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
