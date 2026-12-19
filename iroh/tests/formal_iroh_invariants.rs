use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use iroh::SecretKey;
use reach_iroh::allowlist::{parse_list, plan, render, FileSink, Mode, Sink, LIST_FILE};
use reach_iroh::allowlist_sync::{
    check_endpoint_id, is_valid_access_url, load_paired_file, parse_allowlist, parse_asked_key,
    parse_paired_document, read_endpoint_id_file, render_allowlist, wanted_ids, PairRequest,
    PhoneGatewayRecord, RelayAccessResponder, RelayAllowlistSync, RelayAllowlistSyncConfig,
    PAIRED_FILE,
};
use reach_iroh::attest::AttestMode;
use reach_iroh::direct::{
    decode as decode_direct, encode as encode_direct, filter_nearby_addrs, is_dialable_from,
    is_lan, is_nearby_addr, Ipv4Net, MAX_DIRECT,
};
use reach_iroh::framing::{read_len32, read_line, write_len32, write_line, FrameError};
use reach_iroh::limits::PerKey;
use reach_iroh::pairing::Invitation;
use reach_iroh::settings::HelperSettings;
use reach_iroh::{service_header, MAX_SERVICE_NAME};
use serde_json::json;

const CASES: usize = 256;

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn hex_id(&mut self) -> String {
        let mut raw = [0u8; 32];
        self.fill_bytes(&mut raw);
        let mut out = String::with_capacity(64);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for b in raw {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn label(&mut self, idx: usize) -> String {
        const ALPH: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";
        let len = 1 + self.next_usize(12);
        let mut s = format!("dev{idx}_");
        for _ in 0..len {
            s.push(ALPH[self.next_usize(ALPH.len())] as char);
        }
        s
    }

    fn adv_ascii(&mut self, max_len: usize) -> String {
        let len = self.next_usize(max_len + 1);
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let b = (self.next_u64() % 128) as u8;
            out.push(b as char);
        }
        out
    }
}

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "vulpine-formal-iroh-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn allowlist_plan_algebra_and_idempotent_sync_invariants() {
    let mut rng = SplitMix64::new(0x10a1_10c5_0001);
    for _ in 0..CASES {
        let pool: Vec<String> = (0..10).map(|_| rng.hex_id()).collect();
        let mut listed = BTreeSet::new();
        let mut wanted = BTreeSet::new();
        let mut added = BTreeSet::new();
        for id in &pool {
            if rng.next_bool() {
                listed.insert(id.clone());
            }
            if rng.next_bool() {
                wanted.insert(id.clone());
            }
            if rng.next_bool() {
                added.insert(id.clone());
            }
        }
        let p = plan(&listed, &wanted, &added);
        assert!(p.add.is_disjoint(&p.remove));
        for id in &p.add {
            assert!(wanted.contains(id) && !listed.contains(id));
        }
        for id in &p.remove {
            assert!(listed.contains(id) && added.contains(id) && !wanted.contains(id));
        }
        let next: BTreeSet<String> = listed
            .union(&p.add)
            .filter(|id| !p.remove.contains(*id))
            .cloned()
            .collect();
        let next_added: BTreeSet<String> = added
            .union(&p.add)
            .filter(|id| !p.remove.contains(*id))
            .cloned()
            .collect();
        assert!(wanted.is_subset(&next));
        for hand in listed.difference(&added) {
            assert!(next.contains(hand), "hand-listed key removed");
        }
        let second = plan(&next, &wanted, &next_added);
        assert!(second.is_empty(), "plan must converge in one step");

        let rendered_text = render(&next);
        assert_eq!(parse_list(&rendered_text), Some(next.clone()));
        let vec_ids: Vec<String> = next.iter().cloned().collect();
        let rendered_sync = render_allowlist(&vec_ids).unwrap();
        let parsed_sync: BTreeSet<String> = parse_allowlist(&rendered_sync)
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(parsed_sync, next);
    }

    let dir = ScratchDir::new("idempotent-sync");
    let gw = rng.hex_id();
    let hand = rng.hex_id();
    let paired_path = dir.path().join(PAIRED_FILE);
    let allowlist_path = dir.path().join(LIST_FILE);
    fs::write(&allowlist_path, format!("# manual\n{hand}\n")).unwrap();
    let mut cfg = RelayAllowlistSyncConfig::new(paired_path, allowlist_path.clone());
    cfg.gateway_id = Some(gw.clone());
    let syncer = RelayAllowlistSync::new(cfg).unwrap();

    let first = syncer.sync().unwrap();
    assert!(first.changed && first.added == 1 && first.removed == 0);
    for _ in 0..CASES {
        let again = syncer.sync().unwrap();
        assert!(!again.changed && again.added == 0 && again.removed == 0);
        let unchanged = syncer.sync_if_changed().unwrap();
        assert!(!unchanged.changed && unchanged.added == 0 && unchanged.removed == 0);
    }
    let listed = parse_allowlist(&fs::read_to_string(&allowlist_path).unwrap()).unwrap();
    assert!(listed.contains(&gw) && listed.contains(&hand));
    assert_eq!(
        fs::metadata(&allowlist_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn allowlist_sync_refuses_duplicates_malformed_peer_ids_and_non_bool_revoked() {
    let mut rng = SplitMix64::new(0x10a1_10c5_0002);
    let dir = ScratchDir::new("dup-malformed");
    let gw = rng.hex_id();
    let mut cfg =
        RelayAllowlistSyncConfig::new(dir.path().join(PAIRED_FILE), dir.path().join(LIST_FILE));
    cfg.gateway_id = Some(gw);
    let syncer = RelayAllowlistSync::new(cfg).unwrap();

    for i in 0..CASES {
        let bad_id = match i % 6 {
            0 => rng.hex_id()[..63].to_string(),
            1 => format!("{}a", rng.hex_id()),
            2 => {
                let mut s = rng.hex_id();
                s.replace_range(10..11, "g");
                s
            }
            3 => format!("{}\0", &rng.hex_id()[..63]),
            4 => rng.adv_ascii(40),
            _ => "not-hex-".repeat(8),
        };
        if bad_id.len() == 64 && bad_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        assert!(check_endpoint_id(&bad_id, "test").is_err());
        assert!(!syncer.allows(&bad_id));
        let mut bad_cfg =
            RelayAllowlistSyncConfig::new(dir.path().join("p.json"), dir.path().join("a.txt"));
        bad_cfg.gateway_id = Some(bad_id.clone());
        assert!(RelayAllowlistSync::new(bad_cfg).is_err());
        assert!(syncer.pair(PairRequest::client("valid", &bad_id)).is_err());
        if bad_id
            .lines()
            .map(str::trim)
            .any(|l| !l.is_empty() && !l.starts_with('#'))
        {
            assert!(
                parse_allowlist(&format!("{bad_id}\n")).is_err(),
                "expected parse_allowlist refusal for {bad_id:?}"
            );
            assert!(
                parse_list(&format!("{bad_id}\n")).is_none(),
                "expected parse_list refusal for {bad_id:?}"
            );
        }
        let bad_doc = json!({"version": 3, "rows": [{"label": "x", "endpoint_id": bad_id}]});
        assert!(parse_paired_document(&bad_doc).is_err());
    }

    for bad_revoked in [json!("true"), json!(1), json!(0), json!([]), json!({})] {
        let id = rng.hex_id();
        let doc = json!({
            "version": 3,
            "rows": [{
                "label": "dev",
                "endpoint_id": id,
                "role": "client",
                "revoked": bad_revoked
            }]
        });
        assert!(
            parse_paired_document(&doc).is_err(),
            "non-boolean revoked flag must fail closed: {bad_revoked}"
        );
    }

    let id1 = rng.hex_id();
    let id2 = rng.hex_id();
    syncer.pair(PairRequest::client("laptop", &id1)).unwrap();
    assert!(syncer.pair(PairRequest::client("laptop", &id2)).is_err());
    assert!(syncer.pair(PairRequest::client("other", &id1)).is_err());
    assert!(syncer
        .pair(PairRequest::client("other2", id1.to_uppercase()))
        .is_err());
}

#[test]
fn allowlist_sync_refuses_path_traversal_symlinks_and_world_readable_files() {
    let mut rng = SplitMix64::new(0x10a1_10c5_0003);
    let dir = ScratchDir::new("path-traversal");
    let target = dir.path().join("real.txt");
    fs::write(&target, "").unwrap();
    let link = dir.path().join("symlink.txt");
    symlink(&target, &link).unwrap();
    let subdir = dir.path().join("subdir");
    fs::create_dir_all(&subdir).unwrap();

    for i in 0..CASES {
        let seg = format!("seg{}", rng.next_u64() % 10_000);
        let trav = match i % 5 {
            0 => dir.path().join("..").join(&seg),
            1 => dir.path().join(&seg).join("..").join("escape.txt"),
            2 => PathBuf::from(format!("../{seg}/paired.json")),
            3 => PathBuf::from(""),
            _ => PathBuf::from(".."),
        };
        let cfg1 = RelayAllowlistSyncConfig::new(trav.clone(), dir.path().join(LIST_FILE));
        assert!(RelayAllowlistSync::new(cfg1).is_err(), "paired: {trav:?}");
        let cfg2 = RelayAllowlistSyncConfig::new(dir.path().join(PAIRED_FILE), trav.clone());
        assert!(RelayAllowlistSync::new(cfg2).is_err(), "list: {trav:?}");
        let mut cfg3 =
            RelayAllowlistSyncConfig::new(dir.path().join(PAIRED_FILE), dir.path().join(LIST_FILE));
        cfg3.ledger_path = Some(trav.clone());
        assert!(RelayAllowlistSync::new(cfg3).is_err(), "ledger: {trav:?}");
        let mut cfg4 =
            RelayAllowlistSyncConfig::new(dir.path().join(PAIRED_FILE), dir.path().join(LIST_FILE));
        cfg4.gateway_id_file = Some(trav.clone());
        assert!(RelayAllowlistSync::new(cfg4).is_err(), "gw file: {trav:?}");
        assert!(load_paired_file(&trav, false).is_err());
        assert!(read_endpoint_id_file(&trav, "test").is_err());
        let rec = PhoneGatewayRecord {
            version: 1,
            label: "home".to_string(),
            endpoint_id: rng.hex_id(),
            direct_addrs: Vec::new(),
            relay_url: None,
            kept_addr: None,
        };
        assert!(rec.save(&trav).is_err());
        let sink = FileSink { path: trav };
        assert!(sink.write(&BTreeSet::new()).is_err());
    }

    let sym_cfg = RelayAllowlistSyncConfig::new(dir.path().join(PAIRED_FILE), link.clone());
    let sym_sync = RelayAllowlistSync::new(sym_cfg).unwrap();
    assert!(sym_sync.sync().is_err());
    assert!(load_paired_file(&link, false).is_err());
    assert!(FileSink { path: link }.write(&BTreeSet::new()).is_err());

    let dir_cfg = RelayAllowlistSyncConfig::new(dir.path().join(PAIRED_FILE), subdir.clone());
    let dir_sync = RelayAllowlistSync::new(dir_cfg).unwrap();
    assert!(dir_sync.sync().is_err());
    assert!(FileSink { path: subdir }.write(&BTreeSet::new()).is_err());

    let sink_path = dir.path().join("safe-allowlist.txt");
    let preplanted = sink_path.with_extension("txt.tmp");
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, "keep-me").unwrap();
    symlink(&victim, &preplanted).unwrap();
    let sink = FileSink {
        path: sink_path.clone(),
    };
    let one = BTreeSet::from([rng.hex_id()]);
    sink.write(&one).unwrap();
    assert_eq!(fs::read_to_string(&victim).unwrap(), "keep-me");
    assert_eq!(sink.read().unwrap(), one);

    let exposed = dir.path().join("exposed-paired.json");
    fs::write(&exposed, r#"{"version":3,"rows":[]}"#).unwrap();
    for mode in [0o644u32, 0o640, 0o604, 0o666] {
        fs::set_permissions(&exposed, fs::Permissions::from_mode(mode)).unwrap();
        assert!(load_paired_file(&exposed, true).is_err());
    }
    fs::set_permissions(&exposed, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_paired_file(&exposed, true).is_ok());
}

#[test]
fn allowlist_sync_revoke_removes_peer_immediately_across_randomized_traces() {
    let mut rng = SplitMix64::new(0x10a1_10c5_0004);
    let dir = ScratchDir::new("revoke-immediate");
    let gw = rng.hex_id();
    let hand = rng.hex_id();
    let paired_path = dir.path().join(PAIRED_FILE);
    let allowlist_path = dir.path().join(LIST_FILE);
    fs::write(&allowlist_path, format!("# pinned\n{hand}\n")).unwrap();

    let mut cfg = RelayAllowlistSyncConfig::new(paired_path, allowlist_path.clone());
    cfg.gateway_id = Some(gw.clone());
    let syncer = Arc::new(RelayAllowlistSync::new(cfg).unwrap());
    let responder =
        RelayAccessResponder::new(Arc::clone(&syncer), [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    syncer.sync().unwrap();

    let mut active: Vec<(String, String)> = Vec::new();
    // 32 disk-backed pair/revoke transitions keep APFS fsync latency well under budget
    // while 256+ randomized document/HTTP-access revoke checks verify every shape in memory.
    for step in 0..32 {
        let do_pair = active.is_empty() || (active.len() < 8 && rng.next_usize(10) < 6);
        if do_pair {
            let label = rng.label(step);
            let id = rng.hex_id();
            let req = PairRequest::client(&label, &id);
            let out = syncer.pair(req).unwrap();
            assert!(out.changed && out.added == 1 && out.removed == 0);
            assert!(syncer.allows(&id));
            let head = format!("POST / HTTP/1.1\r\nX-Iroh-Endpoint-Id: {id}\r\n");
            assert_eq!(
                responder.evaluate_http_request(IpAddr::V4(Ipv4Addr::LOCALHOST), head.as_bytes()),
                (200, "true")
            );
            active.push((label, id));
        } else {
            let pick = rng.next_usize(active.len());
            let (label, id) = active.swap_remove(pick);
            let soft = rng.next_bool();
            let by_id = rng.next_bool();
            let target = if by_id {
                if rng.next_bool() {
                    id.to_uppercase()
                } else {
                    id.clone()
                }
            } else {
                label
            };
            let out = syncer.revoke(&target, soft).unwrap();
            assert!(out.changed && out.removed == 1);
            assert!(!syncer.allows(&id), "revoked peer still allowed");
            let listed = parse_allowlist(&fs::read_to_string(&allowlist_path).unwrap()).unwrap();
            assert!(!listed.contains(&id), "revoked peer stayed in allowlist");
            assert!(listed.contains(&gw) && listed.contains(&hand));
            let head = format!("POST / HTTP/1.1\r\nX-Iroh-Endpoint-Id: {id}\r\n");
            assert_eq!(
                responder.evaluate_http_request(IpAddr::V4(Ipv4Addr::LOCALHOST), head.as_bytes()),
                (200, "false")
            );
            for (_, other_id) in &active {
                assert!(syncer.allows(other_id));
                assert!(listed.contains(other_id));
            }
        }
    }

    for i in 0..CASES {
        let peer_a = rng.hex_id();
        let peer_b = rng.hex_id();
        let doc_val = json!({
            "version": 3,
            "rows": [
                {"label": format!("a{i}"), "endpoint_id": peer_a, "role": "client", "revoked": true},
                {"label": format!("b{i}"), "endpoint_id": peer_b, "role": "client", "revoked": false}
            ]
        });
        let parsed = parse_paired_document(&doc_val).unwrap();
        let ids = wanted_ids(&parsed, Some(&gw), &[], AttestMode::Off).unwrap();
        assert!(!ids.contains(&peer_a));
        assert!(ids.contains(&peer_b) && ids.contains(&gw));
        let head = format!("POST / HTTP/1.1\r\nX-Iroh-Endpoint-Id: {peer_a}\r\n");
        assert_eq!(
            responder.evaluate_http_request(IpAddr::V4(Ipv4Addr::LOCALHOST), head.as_bytes()),
            (200, "false")
        );
    }

    let doc = load_paired_file(&dir.path().join(PAIRED_FILE), true).unwrap();
    let got: BTreeSet<String> = wanted_ids(&doc, Some(&gw), &[], AttestMode::Off)
        .unwrap()
        .into_iter()
        .collect();
    assert!(got.contains(&gw));
    assert!(active.iter().all(|(_, id)| got.contains(id)));
}

#[test]
fn relay_and_endpoint_config_parsing_is_total_and_enforces_security_bounds() {
    let mut rng = SplitMix64::new(0x10a1_10c5_0005);
    let keys = [
        "enabled",
        "helper_relay_url",
        "helper_relay_fallback",
        "helper_ws",
        "helper_relay_bridge",
        "helper_relay_command",
        "helper_relay_args",
        "helper_services",
        "helper_tcp",
        "helper_port",
        "door_port",
        "door_rtc_port",
        "door_page",
        "door_relay_host",
        "doors",
        "discovery",
        "relay_allowlist",
        "mcp_max_frame",
        "blobs_max_bytes",
        "delegate_max_live",
        "relay_access_listen",
        "relay_access_from",
        "key_custody",
        "sealer",
        "attest",
    ];

    for _ in 0..CASES {
        let mut toml = String::from("[reach]\n");
        let lines = 1 + rng.next_usize(6);
        for _ in 0..lines {
            let k = keys[rng.next_usize(keys.len())];
            let v = rng.adv_ascii(48).replace(['\n', '\r'], "");
            toml.push_str(&format!("{k} = {v}\n"));
        }
        if let Ok(settings) = HelperSettings::parse(&toml) {
            if let Some(ws) = settings.targets.ws {
                assert!(ws.ip().is_loopback());
            }
            if let Some(rb) = settings.targets.relay {
                assert!(rb.ip().is_loopback());
            }
            if let Some(bl) = settings.brain_link {
                assert!(bl.ip().is_loopback());
            }
            for addr in settings.targets.services.values() {
                assert!(addr.ip().is_loopback());
            }
            for addr in settings.targets.tcp.values() {
                assert!(addr.ip().is_loopback());
            }
            assert!(settings.door_port != 0 && settings.door_rtc_port != 0);
            assert!(settings.relay_command.is_none() || settings.targets.relay.is_none());
            if let Some(cmd) = &settings.relay_command {
                assert!(cmd.program.is_absolute());
            }
            if let Some(cmd) = &settings.mcp.command {
                assert!(cmd.program.is_absolute());
            }
        }
    }

    for bad_cfg in [
        "[reach]\nhelper_ws = \"192.0.2.5:8787\"\n",
        "[reach]\nhelper_relay_bridge = \"192.0.2.12:8799\"\n",
        "[reach]\nhelper_relay_url = \"http://relay.example.test\"\n",
        "[reach]\nhelper_relay_command = \"relative/bin\"\n",
        "[reach]\nhelper_mcp_command = \"relative/bin\"\n",
        "[reach]\nhelper_relay_bridge = \"127.0.0.1:8799\"\nhelper_relay_command = \"/usr/bin/true\"\n",
        "[reach]\ndoor_port = 0\n",
        "[reach]\ndoor_rtc_port = 0\n",
        "[reach]\nmcp_max_frame = 0\n",
        "[reach]\nblobs_max_bytes = 0\n",
        "[reach]\ndelegate_max_live = 0\n",
        "[reach]\nrelay_access_listen = \"127.0.0.1:7844\"\n",
    ] {
        assert!(HelperSettings::parse(bad_cfg).is_err(), "{bad_cfg}");
    }

    for _ in 0..CASES {
        let junk = rng.adv_ascii(128);
        let _ = junk.parse::<Invitation>();
        let _ = decode_direct(&junk);
        let _ = junk.parse::<Ipv4Net>();
        let _ = is_valid_access_url(&junk);
        let _ = Mode::from_word(&junk);
        let mut raw = vec![0u8; rng.next_usize(256)];
        rng.fill_bytes(&mut raw);
        let _ = parse_asked_key(&raw);
    }

    for _ in 0..CASES {
        let count = 1 + rng.next_usize(MAX_DIRECT);
        let addrs: Vec<SocketAddrV4> = (0..count)
            .map(|_| {
                let ip = Ipv4Addr::new(
                    10,
                    (rng.next_u64() & 0xff) as u8,
                    (rng.next_u64() & 0xff) as u8,
                    (rng.next_u64() & 0xff) as u8,
                );
                let port = 1 + (rng.next_u64() % 65535) as u16;
                SocketAddrV4::new(ip, port)
            })
            .collect();
        let encoded = encode_direct(&addrs);
        assert_eq!(decode_direct(&encoded), Some(addrs.clone()));
        for a in &addrs {
            assert!(is_lan(&SocketAddr::V4(*a)));
            assert!(is_nearby_addr(&SocketAddr::V4(*a)));
        }
        let mixed: Vec<SocketAddr> = addrs
            .iter()
            .map(|a| SocketAddr::V4(*a))
            .chain([
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 7843),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 0),
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                    7843,
                ),
            ])
            .collect();
        let filtered = filter_nearby_addrs(mixed, MAX_DIRECT);
        assert!(filtered.len() <= MAX_DIRECT);
        assert!(filtered.iter().all(is_nearby_addr));
        let net: Ipv4Net = concat!("10.0", ".0.0/8").parse().unwrap();
        assert!(is_dialable_from(&SocketAddr::V4(addrs[0]), &[net]));
    }
}

#[tokio::test]
async fn alpn_service_header_framing_and_per_key_limits_invariants() {
    let mut rng = SplitMix64::new(0x10a1_10c5_0006);
    const GOOD: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";

    for _ in 0..CASES {
        let len = 1 + rng.next_usize(MAX_SERVICE_NAME);
        let name: String = (0..len)
            .map(|_| GOOD[rng.next_usize(GOOD.len())] as char)
            .collect();
        let hdr = service_header(&name).unwrap();
        assert_eq!(hdr.len(), 1 + len);
        assert_eq!(usize::from(hdr[0]), len);
        assert_eq!(&hdr[1..], name.as_bytes());
    }

    for _ in 0..CASES {
        let adv = rng.adv_ascii(MAX_SERVICE_NAME + 16);
        let expected_ok = !adv.is_empty()
            && adv.len() <= MAX_SERVICE_NAME
            && adv
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        assert_eq!(service_header(&adv).is_ok(), expected_ok, "{adv:?}");
    }

    for _ in 0..CASES {
        let max = rng.next_usize(512);
        let len = rng.next_usize(max + 1);
        let mut payload = vec![0u8; len];
        rng.fill_bytes(&mut payload);

        let mut wire = Vec::new();
        write_len32(&mut wire, &payload, max).await.unwrap();
        let mut rdr = wire.as_slice();
        assert_eq!(read_len32(&mut rdr, max).await, Ok(Some(payload.clone())));
        assert_eq!(read_len32(&mut rdr, max).await, Ok(None));

        let oversize = vec![0u8; max + 1];
        assert_eq!(
            write_len32(&mut Vec::new(), &oversize, max).await,
            Err(FrameError::TooLarge(max + 1))
        );

        let claimed = ((max as u32).saturating_add(1)).max(u32::MAX - (rng.next_u64() as u32 % 16));
        let hdr_bytes = claimed.to_be_bytes();
        let mut hdr_only = hdr_bytes.as_slice();
        assert_eq!(
            read_len32(&mut hdr_only, max).await,
            Err(FrameError::TooLarge(claimed as usize))
        );

        let cut_at = 1 + rng.next_usize(wire.len().saturating_sub(1).max(1));
        if cut_at < wire.len() {
            let mut cut = &wire[..cut_at];
            assert_eq!(read_len32(&mut cut, max).await, Err(FrameError::Cut));
        }

        let line_bytes: Vec<u8> = payload
            .iter()
            .map(|&b| if b == b'\n' { b'x' } else { b })
            .collect();
        let mut line_wire = Vec::new();
        write_line(&mut line_wire, &line_bytes).await.unwrap();
        let cap = 1 + rng.next_usize(16);
        let mut br = tokio::io::BufReader::with_capacity(cap, line_wire.as_slice());
        assert_eq!(read_line(&mut br, max).await, Ok(Some(line_bytes)));
        assert_eq!(read_line(&mut br, max).await, Ok(None));

        let long_line = vec![b'a'; max + 1];
        let mut br_over = tokio::io::BufReader::with_capacity(cap, long_line.as_slice());
        assert!(matches!(
            read_line(&mut br_over, max).await,
            Err(FrameError::TooLarge(_))
        ));
    }

    let limit = 4;
    let per_key = PerKey::new(limit);
    let keys: Vec<_> = (0..6).map(|_| SecretKey::generate().public()).collect();
    let mut held: Vec<(usize, tokio::sync::OwnedSemaphorePermit)> = Vec::new();
    for _ in 0..CASES {
        let idx = rng.next_usize(keys.len());
        let open_for_key = held.iter().filter(|(k, _)| *k == idx).count();
        if rng.next_bool() || held.is_empty() {
            let arrival = per_key.arrive(keys[idx]);
            if open_for_key >= limit {
                assert!(arrival.is_none());
            } else {
                let sem = arrival.expect("under limit must be admitted");
                let permit = sem.try_acquire_owned().expect("permit available");
                held.push((idx, permit));
            }
        } else {
            let drop_idx = rng.next_usize(held.len());
            let _dropped = held.swap_remove(drop_idx);
        }
    }
    held.clear();
    let _ = per_key.arrive(keys[0]);
    assert!(per_key.keys() <= 1);
}
