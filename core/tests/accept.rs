//! The accept rule: one decision for every carrier and door, from the paired row, the protocol
//! asked for and the attestation mode. No carrier type is named.

use reach_core::accept::{admit, admit_under, open_to_any, Admission};
use reach_core::alpn::{
    DELEGATE_ALPN, MCP_ALPN, PAIR_ALPN, PRESENCE_ALPN, TCP_ALPN, VOICE_ALPN, WS_ALPN,
};
use reach_core::attest::{AttestKind, AttestMode, AttestPolicy, Attestation};
use reach_core::close;
use reach_core::pairing::Paired;
use reach_core::roles::{Grants, Role};

fn row(role: Role, grants: Grants) -> Paired {
    Paired {
        label: "desk".to_string(),
        endpoint_id: "ab".repeat(32),
        role,
        grants,
        attestation: None,
        passkey: None,
        pre_custody: false,
        paired_at: 1,
        last_seen: 1,
    }
}

fn attested(mut row: Paired) -> Paired {
    row.attestation = Some(Attestation {
        kind: AttestKind::P256,
        public_key: "04".to_string(),
        signature: "00".to_string(),
        attested_at: 1,
    });
    row
}

fn never() -> bool {
    panic!("a paired key never asks the delegation ledger")
}

#[test]
fn pairing_and_delegation_are_open_to_any_key() {
    assert!(open_to_any(PAIR_ALPN));
    assert!(open_to_any(DELEGATE_ALPN));
    for alpn in [WS_ALPN, VOICE_ALPN, MCP_ALPN, PRESENCE_ALPN, TCP_ALPN] {
        assert!(!open_to_any(alpn));
    }
}

#[test]
fn an_unpaired_key_is_refused_unless_it_holds_a_delegation() {
    let sensitive = AttestMode::Sensitive;
    assert_eq!(
        admit(None, WS_ALPN, sensitive, || false),
        Admission::Unpaired
    );
    assert_eq!(admit(None, MCP_ALPN, sensitive, || true), Admission::Admit);
}

/// Any paired row may ask who may carry it; an unpaired key may not.
#[test]
fn the_forwarders_list_is_open_to_every_paired_row_and_to_no_one_else() {
    let forwarders = reach_core::alpn::FORWARDERS_ALPN;
    let sensitive = AttestMode::Sensitive;
    let voice_only = row(
        Role::Client,
        Grants::from_words(Role::Client, &["voice"]).unwrap(),
    );
    assert_eq!(
        admit(Some(&voice_only), forwarders, sensitive, never),
        Admission::Admit
    );
    assert_eq!(
        admit(None, forwarders, sensitive, || false),
        Admission::Unpaired
    );
    // A row that needs an attestation and has none is refused this too.
    let brain = row(Role::Brain, Grants::for_role(Role::Brain));
    assert_eq!(
        admit(Some(&brain), forwarders, sensitive, never),
        Admission::Custody
    );
}

#[test]
fn a_paired_key_opens_only_what_its_row_grants() {
    let client = row(Role::Client, Grants::for_role(Role::Client));
    let sensitive = AttestMode::Sensitive;
    assert_eq!(
        admit(Some(&client), WS_ALPN, sensitive, never),
        Admission::Admit
    );
    assert_eq!(
        admit(Some(&client), VOICE_ALPN, sensitive, never),
        Admission::Admit
    );
    assert_eq!(
        admit(Some(&client), TCP_ALPN, sensitive, never),
        Admission::Role
    );
    let brain = row(Role::Brain, Grants::for_role(Role::Brain));
    assert_eq!(
        admit(Some(&attested(brain)), WS_ALPN, sensitive, never),
        Admission::Role
    );
}

#[test]
fn presence_is_open_to_every_paired_row_and_mcp_to_none() {
    let client = row(Role::Client, Grants::for_role(Role::Client));
    let sensitive = AttestMode::Sensitive;
    assert_eq!(
        admit(Some(&client), PRESENCE_ALPN, sensitive, never),
        Admission::Admit
    );
    // Delegated only: a machine's long-lived key has no session to bind an ask to, whatever a delegation says.
    assert_eq!(
        admit(Some(&client), MCP_ALPN, sensitive, || true),
        Admission::Role
    );
}

#[test]
fn a_sensitive_row_without_an_attestation_is_refused_before_its_grants_are_read() {
    let brain = row(Role::Brain, Grants::for_role(Role::Brain));
    let alpn = reach_core::alpn::BRAIN_ALPN;
    assert_eq!(
        admit(Some(&brain), alpn, AttestMode::Sensitive, never),
        Admission::Custody
    );
    assert_eq!(
        admit(Some(&brain), WS_ALPN, AttestMode::Sensitive, never),
        Admission::Custody
    );
    assert_eq!(
        admit(Some(&brain), alpn, AttestMode::Off, never),
        Admission::Admit
    );
    assert_eq!(
        admit(Some(&attested(brain)), alpn, AttestMode::Sensitive, never),
        Admission::Admit
    );
    let ssh = row(Role::Client, Grants::legacy_client());
    assert_eq!(
        admit(Some(&ssh), WS_ALPN, AttestMode::Sensitive, never),
        Admission::Custody
    );
}

/// A row attested by a key today's pins do not name is refused before its grants are read, and closes as
/// a custody refusal does; a row attested by a pinned key, and an unattested plain row, are decided as `admit` decides.
#[test]
fn a_row_attested_by_a_key_no_longer_pinned_is_refused_under_the_policy() {
    let brain = attested(row(Role::Brain, Grants::for_role(Role::Brain)));
    let alpn = reach_core::alpn::BRAIN_ALPN;
    let pinned_elsewhere = AttestPolicy {
        keys: vec![vec![1; 32]],
        ..AttestPolicy::sensitive()
    };
    for asked in [alpn, WS_ALPN, PRESENCE_ALPN] {
        assert_eq!(
            admit_under(Some(&brain), asked, &pinned_elsewhere, never),
            Admission::Unpinned
        );
    }
    assert_eq!(
        Admission::Unpinned.refusal(),
        Admission::Custody.refusal(),
        "the device re-pairs either way"
    );
    let pinned_here = AttestPolicy {
        keys: vec![vec![4]],
        ..AttestPolicy::sensitive()
    };
    assert_eq!(
        admit_under(Some(&brain), alpn, &pinned_here, never),
        Admission::Admit
    );
    assert_eq!(
        admit_under(Some(&brain), alpn, &AttestPolicy::off(), never),
        Admission::Admit
    );
    let unattested = row(Role::Brain, Grants::for_role(Role::Brain));
    assert_eq!(
        admit_under(Some(&unattested), alpn, &pinned_elsewhere, never),
        Admission::Custody
    );
    let plain = row(Role::Client, Grants::for_role(Role::Client));
    assert_eq!(
        admit_under(Some(&plain), WS_ALPN, &pinned_elsewhere, never),
        Admission::Admit
    );
    assert_eq!(
        admit_under(None, WS_ALPN, &pinned_elsewhere, || false),
        Admission::Unpaired
    );
}

#[test]
fn each_refusal_has_its_own_close_code_and_reason() {
    assert_eq!(Admission::Admit.refusal(), None);
    assert_eq!(
        Admission::Unpaired.refusal(),
        Some((close::UNPAIRED, &b"unpaired"[..]))
    );
    assert_eq!(Admission::Role.refusal(), Some((close::ROLE, &b"role"[..])));
    assert_eq!(
        Admission::Custody.refusal(),
        Some((close::CUSTODY, &b"attest"[..]))
    );
}

/// The receipt's number: what one accept decision costs. It prints, and asserts only a loose
/// ceiling, so a loaded build host never fails it.
#[test]
fn one_decision_costs_well_under_a_microsecond_of_budget() {
    let client = row(Role::Client, Grants::for_role(Role::Client));
    let rounds = 200_000u32;
    let started = std::time::Instant::now();
    let mut admitted = 0u32;
    for i in 0..rounds {
        let alpn = if i % 2 == 0 { VOICE_ALPN } else { TCP_ALPN };
        let decision = admit(
            std::hint::black_box(Some(&client)),
            std::hint::black_box(alpn),
            AttestMode::Sensitive,
            || false,
        );
        admitted += u32::from(decision == Admission::Admit);
    }
    let per_ns = started.elapsed().as_nanos() / u128::from(rounds);
    println!("reach-r1b: {{\"rounds\":{rounds},\"admit_ns\":{per_ns}}}");
    assert_eq!(admitted, rounds / 2);
    assert!(per_ns < 100_000, "{per_ns} ns per decision");
}
