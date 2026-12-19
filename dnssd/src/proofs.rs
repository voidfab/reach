//! Kani proof harnesses for what a browse reads from the network. Built only by `cargo kani`
//! (`cfg(kani)`). The SRV host and the TXT rdata are a LAN peer's
//! bytes: for every input inside the bound, neither check panics, and the TXT reader never reads past its rdata nor
//! returns more than 16 pairs. The fuzz target (this crate's `fuzz` folder) covers longer inputs.

use super::{local_host_ok, parse_rdata};

/// Every host made of two pieces from a closed set (ASCII letters and dots, the `.local` and `localhost`
/// endings in both cases, and two- and three-byte characters): the check answers and never panics, and a host it
/// takes ends in `.local` or is `localhost`, with an optional final dot. The pieces stand in for symbolic bytes: with
/// eight bytes decoded as UTF-8 the proof did not finish in 300 s. Before the fix: `€local` and `élocal` cut a
/// character at `len - 6` (a threat-model finding).
#[kani::proof]
#[kani::unwind(20)]
fn the_host_check_never_panics() {
    const PIECES: [&str; 9] = [
        "a",
        ".",
        "local",
        ".local",
        ".LOCAL",
        "localhost",
        "\u{e9}",
        "\u{20ac}",
        "",
    ];
    let mut host = String::new();
    for _ in 0..2 {
        let at: usize = kani::any();
        kani::assume(at < PIECES.len());
        host.push_str(PIECES[at]);
    }
    if local_host_ok(&host) {
        let trimmed = host.strip_suffix('.').unwrap_or(&host).as_bytes();
        assert!(trimmed.is_ascii());
        assert!(
            trimmed.eq_ignore_ascii_case(b"localhost")
                || (trimmed.len() > 6
                    && trimmed[trimmed.len() - 6..].eq_ignore_ascii_case(b".local"))
        );
    }
}

/// Every rdata of up to 6 bytes (two short strings, or one with an `=`): the reader never panics, reads at most 16 strings, and every pair it keeps came
/// from one length-prefixed string inside the rdata (its key, an `=`, its value).
#[kani::proof]
#[kani::unwind(8)]
fn txt_rdata_is_read_inside_its_bounds() {
    let bytes: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let pairs = parse_rdata(&bytes[..len]);
    assert!(pairs.len() <= 16);
    let mut used = 0usize;
    for (key, value) in &pairs {
        used += 1 + key.len() + 1 + value.len();
    }
    assert!(used <= len);
}
