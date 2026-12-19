#![no_main]
//! A DNS-SD TXT record from a browse (any device on the network can answer one): its rdata read
//! back into pairs, the gateway row it makes, and a record rebuilt from pairs that reads back as the same pairs.

use libfuzzer_sys::fuzz_target;
use reach_nearby::nearby::{NearbyGateway, Resolved};
use reach_nearby::txt::{
    address_shaped, parse_rdata, secret_shaped, ws_port_of, ServiceTxt, TxtRecord,
};

fuzz_target!(|data: &[u8]| {
    let pairs = parse_rdata(data);
    assert!(pairs.len() <= 32, "at most 32 strings are read");
    let _ = ws_port_of(&pairs);
    let _ = ServiceTxt::from_pairs(&pairs);
    for (key, value) in &pairs {
        let _ = (
            secret_shaped(value),
            address_shaped(value),
            secret_shaped(key),
        );
    }
    let resolved = Resolved {
        instance: "Vulpine gateway".to_string(),
        host: format!("gateway{}", ".local."),
        port: 18789,
        txt: pairs.clone(),
    };
    if let Some(row) = NearbyGateway::from_resolved(&resolved, 5) {
        let _ = (row.ws_url(), row.words());
    }
    let borrowed: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if let Ok(record) = TxtRecord::build(&borrowed) {
        assert_eq!(
            parse_rdata(&record.to_rdata()),
            record.pairs(),
            "a built record reads back as its pairs"
        );
    }
});
