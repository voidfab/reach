use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::SecretKey;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use super::*;
use crate::allowlist::{sync_with, wanted_with, FileSink as StoreFileSink, Sink};
use crate::direct::{is_dialable_from, is_nearby_addr, Ipv4Net};
use crate::pairing::tests::scratch;
use crate::pairing::{now_secs, Grants, Role, Store};
use crate::relay_access::Answerer;

fn hex_id_for(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

async fn free_udp_port() -> u16 {
    let sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    sock.local_addr().unwrap().port()
}

async fn http_access_ask(addr: SocketAddr, method: &str, key: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n");
    if let Some(k) = key {
        req.push_str(&format!("X-Iroh-Endpoint-Id: {k}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply).await;
    let status = reply
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = reply.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

#[test]
fn reads_all_versioned_paired_shapes_and_fails_closed() {
    let dir = scratch("ras-shapes");
    let gateway_id = hex_id_for(0xaa);
    let laptop_id = hex_id_for(0x12);
    let phone_t5_id = hex_id_for(0xfe);
    let phone_t6_id = hex_id_for(0x11);
    let relay_door_id = hex_id_for(0x99);
    let brain_id = hex_id_for(0x77);
    let passkey_id = hex_id_for(0x66);
    let future_id = hex_id_for(0x55);

    let v1_paired = json!({
        "version": 1,
        "paired": [{"label": "laptop", "endpoint_id": laptop_id.to_uppercase(), "paired_at": 10, "last_seen": 20}]
    });
    let v1_rows = json!({
        "version": 1,
        "rows": [{"label": "phone", "endpointId": phone_t5_id}]
    });
    let v2 = json!({
        "version": 2,
        "rows": [{
            "label": "laptop",
            "endpoint_id": laptop_id,
            "role": "client",
            "grants": {"ws": true, "relay": true, "quic": [], "tcp": []},
            "paired_at": 10,
            "last_seen": 20
        }]
    });
    let v3 = json!({
        "version": 3,
        "rows": [
            {
                "label": "phone-t6",
                "endpoint_id": phone_t6_id,
                "role": "client",
                "grants": {"ws": true, "relay": true, "quic": [], "tcp": []},
                "paired_at": 10,
                "last_seen": 20
            },
            {
                "label": "phone-old",
                "endpoint_id": phone_t5_id,
                "role": "client",
                "grants": {"ws": true, "relay": true, "quic": [], "tcp": []},
                "revoked": true,
                "paired_at": 10,
                "last_seen": 20
            },
            {
                "label": "door-passkey",
                "endpoint_id": passkey_id,
                "role": "client",
                "grants": {"ws": true, "relay": true, "quic": [], "tcp": []},
                "passkey": {"rp_id": "door.example.test", "origin": "https://door.example.test"},
                "paired_at": 10,
                "last_seen": 20
            },
            {
                "label": "brain-unattested",
                "endpoint_id": brain_id,
                "role": "brain",
                "grants": {"ws": false, "relay": false, "quic": [], "tcp": []},
                "paired_at": 10,
                "last_seen": 20
            },
            {
                "label": "future-role",
                "endpoint_id": future_id,
                "role": "future-v4-role",
                "grants": {},
                "paired_at": 10,
                "last_seen": 20
            }
        ]
    });
    let unversioned_devices = json!({
        "devices": [{"label": "laptop", "endpoint_id": laptop_id}, {"endpoint_id": phone_t5_id}]
    });
    let bare_list = json!([{"endpointId": laptop_id.to_uppercase()}]);

    assert_eq!(
        wanted_ids(
            &parse_paired_document(&v1_paired).unwrap(),
            Some(&gateway_id),
            &[],
            AttestMode::Off
        )
        .unwrap(),
        vec![gateway_id.clone(), laptop_id.clone()]
    );
    assert_eq!(
        wanted_ids(
            &parse_paired_document(&v1_rows).unwrap(),
            Some(&gateway_id),
            std::slice::from_ref(&relay_door_id),
            AttestMode::Off
        )
        .unwrap(),
        vec![gateway_id.clone(), relay_door_id, phone_t5_id.clone()]
    );
    assert_eq!(
        wanted_ids(
            &parse_paired_document(&v2).unwrap(),
            Some(&gateway_id),
            &[],
            AttestMode::Off
        )
        .unwrap(),
        vec![gateway_id.clone(), laptop_id.clone()]
    );
    let doc_v3 = parse_paired_document(&v3).unwrap();
    assert_eq!(
        wanted_ids(&doc_v3, Some(&gateway_id), &[], AttestMode::Sensitive).unwrap(),
        vec![gateway_id.clone(), phone_t6_id.clone()]
    );
    assert_eq!(
        wanted_ids(&doc_v3, Some(&gateway_id), &[], AttestMode::Off).unwrap(),
        vec![gateway_id.clone(), phone_t6_id, brain_id]
    );
    assert_eq!(
        wanted_ids(
            &parse_paired_document(&unversioned_devices).unwrap(),
            None,
            &[],
            AttestMode::Off
        )
        .unwrap(),
        vec![laptop_id.clone(), phone_t5_id]
    );
    assert_eq!(
        wanted_ids(
            &parse_paired_document(&bare_list).unwrap(),
            None,
            &[],
            AttestMode::Off
        )
        .unwrap(),
        vec![laptop_id]
    );

    for bad in [
        json!({"version": 99, "rows": []}),
        json!({"version": true, "rows": []}),
        json!({"version": 3, "rows": [], "unexpected": 1}),
        json!({"hosts": []}),
        json!([{"endpoint_id": "not-a-valid-key-value"}]),
    ] {
        let err = parse_paired_document(&bad).unwrap_err().to_string();
        assert!(!err.contains("not-a-valid-key-value"), "{err}");
    }

    let real_file = dir.join("paired.json");
    fs::write(&real_file, serde_json::to_string(&v3).unwrap()).unwrap();
    fs::set_permissions(&real_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_paired_file(&real_file, true).is_err());
    fs::set_permissions(&real_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(load_paired_file(&real_file, true).unwrap().entries.len(), 5);

    let link_file = dir.join("link.json");
    symlink(&real_file, &link_file).unwrap();
    assert!(load_paired_file(&link_file, false).is_err());
}

#[tokio::test]
async fn pairing_and_revoking_immediately_updates_allowlist_and_http_access_check() {
    let dir = scratch("ras-pair-revoke");
    let paired_path = dir.join(PAIRED_FILE);
    let allowlist_path = dir.join(LIST_FILE);
    let gateway_id = hex_id_for(0xaa);
    let laptop_id = hex_id_for(0x12);
    let phone_t5_id = hex_id_for(0xfe);
    let phone_t6_id = hex_id_for(0x11);
    let hand_listed_id = hex_id_for(0x88);

    fs::write(
        &paired_path,
        serde_json::to_string(&json!({
            "version": 3,
            "rows": [{
                "label": "laptop",
                "endpoint_id": laptop_id,
                "role": "client",
                "grants": {"ws": true, "relay": true},
                "paired_at": 1,
                "last_seen": 1
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &allowlist_path,
        format!("# hand-listed\n{hand_listed_id}\n"),
    )
    .unwrap();

    let hook_hits = Arc::new(AtomicUsize::new(0));
    let hook_counter = Arc::clone(&hook_hits);
    let mut cfg = RelayAllowlistSyncConfig::new(paired_path.clone(), allowlist_path.clone());
    cfg.gateway_id = Some(gateway_id.clone());
    cfg.on_sync = Some(Arc::new(move |_| {
        hook_counter.fetch_add(1, Ordering::Relaxed);
    }));
    let syncer = Arc::new(RelayAllowlistSync::new(cfg).unwrap());
    let initial = syncer.sync().unwrap();
    assert_eq!(initial.added, 2);
    assert_eq!(initial.removed, 0);
    assert_eq!(hook_hits.load(Ordering::Relaxed), 1);
    assert!(!syncer.sync_if_changed().unwrap().changed);

    let responder = Arc::new(RelayAccessResponder::new(
        Arc::clone(&syncer),
        [IpAddr::V4(Ipv4Addr::LOCALHOST)],
    ));
    let server = RelayAccessServer::bind(
        Arc::clone(&responder),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .await
    .unwrap();
    assert!(is_valid_access_url(&server.url()));
    let addr = server.local_addr();

    let before = fs::read_to_string(&allowlist_path).unwrap();
    assert!(!before.contains(&phone_t5_id));
    assert!(
        before.contains(&gateway_id)
            && before.contains(&laptop_id)
            && before.contains(&hand_listed_id)
    );
    assert_eq!(
        http_access_ask(addr, "POST", Some(&phone_t5_id)).await,
        (200, "false".to_string())
    );
    assert_eq!(
        http_access_ask(addr, "POST", Some(&gateway_id)).await,
        (200, "true".to_string())
    );

    let mut req = PairRequest::client("phonet5", &phone_t5_id);
    req.now = Some(100);
    let paired_outcome = syncer.pair(req).unwrap();
    assert_eq!(paired_outcome.added, 1);
    assert_eq!(paired_outcome.removed, 0);
    assert!(
        parse_allowlist(&fs::read_to_string(&allowlist_path).unwrap())
            .unwrap()
            .contains(&phone_t5_id)
    );
    assert_eq!(
        fs::metadata(&paired_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&allowlist_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        http_access_ask(addr, "POST", Some(&phone_t5_id.to_uppercase())).await,
        (200, "true".to_string())
    );

    let revoked = syncer.revoke("phonet5", false).unwrap();
    assert_eq!(revoked.removed, 1);
    let listed_after = parse_allowlist(&fs::read_to_string(&allowlist_path).unwrap()).unwrap();
    assert!(!listed_after.contains(&phone_t5_id));
    assert!(listed_after.contains(&hand_listed_id));
    assert!(listed_after.contains(&gateway_id) && listed_after.contains(&laptop_id));
    assert_eq!(
        http_access_ask(addr, "POST", Some(&phone_t5_id)).await,
        (200, "false".to_string())
    );

    let mut req6 = PairRequest::client("phonet6", &phone_t6_id);
    req6.now = Some(101);
    syncer.pair(req6).unwrap();
    assert_eq!(
        http_access_ask(addr, "POST", Some(&phone_t6_id)).await,
        (200, "true".to_string())
    );
    syncer.revoke("phonet6", true).unwrap();
    assert!(
        !parse_allowlist(&fs::read_to_string(&allowlist_path).unwrap())
            .unwrap()
            .contains(&phone_t6_id)
    );
    assert_eq!(
        http_access_ask(addr, "POST", Some(&phone_t6_id)).await,
        (200, "false".to_string())
    );

    assert_eq!(
        http_access_ask(addr, "GET", Some(&phone_t5_id)).await,
        (400, String::new())
    );
    assert_eq!(
        http_access_ask(addr, "POST", Some("not-a-hex-key")).await,
        (400, String::new())
    );
    assert_eq!(
        http_access_ask(addr, "POST", None).await,
        (400, String::new())
    );
    let head = format!("POST / HTTP/1.1\r\nX-Iroh-Endpoint-Id: {gateway_id}\r\n");
    assert_eq!(
        responder.evaluate_http_request("192.0.2.99".parse().unwrap(), head.as_bytes()),
        (403, "")
    );
    let lower_head = format!("POST / HTTP/1.1\r\nx-iroh-endpoint-id: {gateway_id}\r\n");
    assert_eq!(
        responder.evaluate_http_request("::ffff:127.0.0.1".parse().unwrap(), lower_head.as_bytes()),
        (200, "true")
    );
    let counts = responder.counts();
    assert_eq!(counts.allowed, 4);
    assert_eq!(counts.denied, 3);
    assert_eq!(counts.refused_callers, 1);
    assert_eq!(counts.malformed, 3);
    assert!(syncer.history().len() >= 5);
    server.shutdown();
}

#[tokio::test]
async fn configured_direct_port_and_discovery_refresh_survive_helper_restarts() {
    let dir = scratch("ras-direct-restart");
    let paired_path = dir.join(PAIRED_FILE);
    let allowlist_path = dir.join(LIST_FILE);
    let record_path = dir.join(GATEWAY_FILE);
    let gateway_id = hex_id_for(0xaa);
    let phone_t6_id = hex_id_for(0x11);

    let mut cfg = RelayAllowlistSyncConfig::new(paired_path, allowlist_path);
    cfg.gateway_id = Some(gateway_id.clone());
    let syncer = Arc::new(RelayAllowlistSync::new(cfg).unwrap());
    let mut req6 = PairRequest::client("phonet6", &phone_t6_id);
    req6.now = Some(200);
    syncer.pair(req6).unwrap();

    let responder = Arc::new(RelayAccessResponder::new(
        Arc::clone(&syncer),
        [IpAddr::V4(Ipv4Addr::LOCALHOST)],
    ));
    let discovery = Arc::new(RelayDiscoveryRegistry::new(Some(Arc::clone(&responder))));

    let random_cfg = HelperNetworkConfig {
        helper_port: Some(0),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        advertise_ips: Vec::new(),
        relay_url: Some("https://relay.example/".to_string()),
        fallback_to_random: true,
    };
    let mut helper = DirectUdpHelper::new(
        &gateway_id,
        Arc::clone(&syncer),
        random_cfg.clone(),
        Some(Arc::clone(&discovery)),
    )
    .unwrap();
    helper.start().await.unwrap();
    let old_port = helper.bound_port().unwrap();
    let old_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, old_port));
    let record = PhoneGatewayRecord {
        version: 1,
        label: "home".to_string(),
        endpoint_id: gateway_id.clone(),
        direct_addrs: vec![old_addr],
        relay_url: random_cfg.relay_url.clone(),
        kept_addr: Some(old_addr),
    };
    record.save(&record_path).unwrap();
    let mut phone = PhoneClient::new(
        &phone_t6_id,
        record,
        Some(record_path.clone()),
        Some(Arc::clone(&discovery)),
        Some(Arc::clone(&responder)),
    )
    .unwrap();
    assert_eq!(
        phone
            .dial(Duration::from_millis(200), &[], false)
            .await
            .path,
        DialPath::Direct
    );

    helper.restart(None).await.unwrap();
    let new_port = helper.bound_port().unwrap();
    assert_ne!(new_port, old_port);
    let stale = phone.dial(Duration::from_millis(50), &[], false).await;
    assert!(!stale.ok);

    let refreshed = phone.dial(Duration::from_millis(200), &[], true).await;
    assert!(refreshed.ok);
    assert_eq!(refreshed.path, DialPath::DirectRefreshed);
    assert!(refreshed.refreshed);
    let new_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, new_port));
    assert_eq!(refreshed.addr, Some(new_addr));
    let persisted = PhoneGatewayRecord::load(&record_path, true).unwrap();
    assert_eq!(persisted.direct_addrs, vec![new_addr]);
    assert_eq!(persisted.kept_addr, Some(new_addr));
    helper.stop().await;

    let pinned_port = free_udp_port().await;
    let pinned_cfg = HelperNetworkConfig {
        helper_port: Some(pinned_port),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        advertise_ips: Vec::new(),
        relay_url: None,
        fallback_to_random: true,
    };
    let mut pinned =
        DirectUdpHelper::new(&gateway_id, Arc::clone(&syncer), pinned_cfg.clone(), None).unwrap();
    pinned.start().await.unwrap();
    assert_eq!(pinned.bound_port().unwrap(), pinned_port);
    assert!(!pinned.fell_back_to_random());
    let pinned_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, pinned_port));
    let pinned_record = PhoneGatewayRecord {
        version: 1,
        label: "home".to_string(),
        endpoint_id: gateway_id.clone(),
        direct_addrs: vec![pinned_addr],
        relay_url: None,
        kept_addr: Some(pinned_addr),
    };
    let mut pinned_phone = PhoneClient::new(&phone_t6_id, pinned_record, None, None, None).unwrap();
    assert_eq!(
        pinned_phone
            .dial(Duration::from_millis(200), &[], false)
            .await
            .path,
        DialPath::Direct
    );
    pinned.restart(None).await.unwrap();
    assert_eq!(pinned.bound_port().unwrap(), pinned_port);
    let after_restart = pinned_phone
        .dial(Duration::from_millis(200), &[], false)
        .await;
    assert!(after_restart.ok);
    assert_eq!(after_restart.path, DialPath::Direct);
    assert!(!after_restart.refreshed);
    assert_eq!(after_restart.addr, Some(pinned_addr));

    let mut second =
        DirectUdpHelper::new(&gateway_id, Arc::clone(&syncer), pinned_cfg, None).unwrap();
    second.start().await.unwrap();
    assert!(second.fell_back_to_random());
    assert_ne!(second.bound_port().unwrap(), pinned_port);
    second.stop().await;
    pinned.stop().await;

    let mut rev_helper = DirectUdpHelper::new(
        &gateway_id,
        Arc::clone(&syncer),
        random_cfg,
        Some(Arc::clone(&discovery)),
    )
    .unwrap();
    rev_helper.start().await.unwrap();
    syncer.revoke("phonet6", false).unwrap();
    assert!(discovery
        .lookup(&gateway_id, Some(&phone_t6_id))
        .unwrap()
        .is_none());
    let revoked_record = PhoneGatewayRecord {
        version: 1,
        label: "home".to_string(),
        endpoint_id: gateway_id,
        direct_addrs: rev_helper.direct_addrs().unwrap(),
        relay_url: Some("https://relay.example/".to_string()),
        kept_addr: None,
    };
    let mut revoked_phone = PhoneClient::new(
        &phone_t6_id,
        revoked_record,
        None,
        Some(discovery),
        Some(responder),
    )
    .unwrap();
    assert!(
        !revoked_phone
            .dial(Duration::from_millis(200), &[], true)
            .await
            .ok
    );
    rev_helper.stop().await;
}

#[test]
fn discovery_filters_internet_hints_and_respects_home_subnets() {
    // Private fixtures are written as octets so no network number is spelled out.
    let v4 = |ip: [u8; 4], port: u16| std::net::SocketAddr::from((ip, port));
    assert!(is_nearby_addr(&v4([192, 168, 77, 20], 7843)));
    assert!(is_nearby_addr(&v4([10, 20, 30, 4], 7843)));
    assert!(is_nearby_addr(&v4([100, 64, 0, 2], 7843)));
    assert!(is_nearby_addr(&"127.0.0.1:7843".parse().unwrap()));
    assert!(!is_nearby_addr(&"8.8.8.8:7843".parse().unwrap()));
    assert!(!is_nearby_addr(&v4([192, 168, 77, 20], 0)));

    let cafe_net: Vec<Ipv4Net> = vec![Ipv4Net::new([192, 168, 88, 0].into(), 24).unwrap()];
    assert!(!is_dialable_from(&v4([10, 20, 30, 20], 7843), &cafe_net));
    assert!(is_dialable_from(&v4([100, 64, 0, 2], 7843), &cafe_net));
    assert!(is_dialable_from(
        &"127.0.0.1:7843".parse().unwrap(),
        &cafe_net
    ));

    let gateway_id = hex_id_for(0xaa);
    let registry = RelayDiscoveryRegistry::new(None);
    registry
        .publish(DiscoveryRecord {
            endpoint_id: gateway_id.clone(),
            direct_addrs: vec![
                "8.8.8.8:7843".parse().unwrap(),
                v4([192, 168, 77, 20], 7843),
                v4([10, 20, 30, 20], 7843),
            ],
            relay_url: Some("https://relay.example/".to_string()),
            epoch: 1,
            updated_at: 1,
        })
        .unwrap();
    let found = registry.lookup(&gateway_id, None).unwrap().unwrap();
    assert_eq!(
        found.direct_addrs,
        vec![v4([192, 168, 77, 20], 7843), v4([10, 20, 30, 20], 7843)]
    );
}

#[test]
fn allowlist_and_relay_access_wire_also_and_attest_mode() {
    let store = Store::open(&scratch("ras-store-wire")).unwrap();
    let gateway = SecretKey::generate().public();
    let door = SecretKey::generate().public();
    let client = SecretKey::generate().public();
    let brain = SecretKey::generate().public();

    let t_client = store.mint("phone", now_secs()).unwrap();
    store.redeem(&t_client, client, now_secs()).unwrap();
    let t_brain = store
        .mint_with(
            "brain",
            Role::Brain,
            Grants::for_role(Role::Brain),
            AttestMode::Off,
            now_secs(),
        )
        .unwrap();
    store
        .redeem_with(
            &t_brain,
            brain,
            &[],
            None,
            &crate::attest::AttestPolicy::off(),
            now_secs(),
        )
        .unwrap();

    let also = vec![door.to_string()];
    let sensitive =
        wanted_with(&store, &gateway.to_string(), &also, AttestMode::Sensitive).unwrap();
    assert!(sensitive.contains(&gateway.to_string()));
    assert!(sensitive.contains(&door.to_string()));
    assert!(sensitive.contains(&client.to_string()));
    assert!(!sensitive.contains(&brain.to_string()));

    let sink = StoreFileSink::in_store(&store);
    let notified = Arc::new(AtomicUsize::new(0));
    let notified_ref = Arc::clone(&notified);
    let hook: crate::allowlist::SyncHook = Arc::new(move |o| {
        notified_ref.fetch_add(o.added, Ordering::Relaxed);
    });
    let outcome = sync_with(
        &store,
        &gateway.to_string(),
        &also,
        AttestMode::Sensitive,
        &sink,
        Some(&hook),
    )
    .unwrap();
    assert_eq!(outcome.added, 3);
    assert_eq!(notified.load(Ordering::Relaxed), 3);
    assert_eq!(sink.read().unwrap(), sensitive);

    let answerer = Answerer::new(
        store,
        crate::attest::AttestPolicy::unpinned(),
        gateway,
        vec!["::ffff:127.0.0.1".parse().unwrap()],
    )
    .with_also(vec![door]);
    let head = format!("POST / HTTP/1.1\r\nX-Iroh-Endpoint-Id: {door}");
    assert_eq!(
        answerer.evaluate_head(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(&head)),
        (200, "true")
    );
    let brain_head = format!("POST / HTTP/1.1\r\nX-Iroh-Endpoint-Id: {brain}");
    assert_eq!(
        answerer.evaluate_head(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(&brain_head)),
        (200, "false")
    );
}

/// The sync document carries each row's attesting key, so the relay allow-list can hold a
/// sensitive row to today's pins as the admit does: a row attested by a key `attest_keys` no longer names is not
/// listed. A plain row, and `AttestMode::Off`, are never asked; a policy that takes any key lists every attested row.
#[test]
fn the_sync_document_carries_the_attesting_key_and_holds_it_to_the_pins() {
    let gateway_id = hex_id_for(0xaa);
    let (pinned, other) = (vec![0xA1u8; 32], vec![0xB2u8; 32]);
    let row = |label: &str, id: &str, role: &str, key: Option<&[u8]>| {
        let mut row = json!({
            "label": label, "endpoint_id": id, "role": role,
            "grants": {"ws": true, "relay": true, "quic": [], "tcp": []},
            "paired_at": 10, "last_seen": 20
        });
        if let Some(key) = key {
            row["attestation"] = json!({
                "kind": "ed25519", "public_key": reach_core::hex::hex(key).to_uppercase(),
                "signature": "00".repeat(64), "attested_at": 5
            });
        }
        row
    };
    let (kept, stranded, plain, bare) = (
        hex_id_for(0x01),
        hex_id_for(0x02),
        hex_id_for(0x03),
        hex_id_for(0x04),
    );
    let doc = parse_paired_document(&json!({"version": 3, "rows": [
        row("kept", &kept, "brain", Some(&pinned)),
        row("stranded", &stranded, "brain", Some(&other)),
        row("plain", &plain, "client", Some(&other)),
        row("bare", &bare, "brain", None),
    ]}))
    .unwrap();
    let by = |policy: &crate::attest::AttestPolicy| {
        wanted_ids_under(&doc, Some(&gateway_id), &[], policy).unwrap()
    };
    let pins = crate::attest::AttestPolicy {
        keys: vec![pinned.clone()],
        ..crate::attest::AttestPolicy::sensitive()
    };
    assert_eq!(
        by(&pins),
        vec![gateway_id.clone(), kept.clone(), plain.clone()],
        "the row attested by an unpinned key and the one with none are not listed; hex case is not asked"
    );
    assert_eq!(
        by(&crate::attest::AttestPolicy::sensitive()),
        vec![gateway_id.clone(), plain.clone()],
        "nothing pinned: an attestation proves nothing"
    );
    assert_eq!(
        by(&crate::attest::AttestPolicy::unpinned()),
        vec![
            gateway_id.clone(),
            kept.clone(),
            stranded.clone(),
            plain.clone()
        ]
    );
    assert_eq!(
        by(&crate::attest::AttestPolicy::off()),
        vec![gateway_id, kept, stranded, plain, bare],
        "off asks nothing"
    );
}
