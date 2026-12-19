//! The application close codes a reach session ends with. One number means one thing on every carrier and door.

/// A session or exchange that finished as intended.
pub const DONE: u32 = 0;
/// A stream the far side refused (reset or stopped).
pub const REFUSED: u32 = 1;
/// The key is not paired.
pub const UNPAIRED: u32 = 2;
/// A live session whose key was just revoked.
pub const REVOKED: u32 = 3;
/// A paired key asking for a protocol its row does not grant.
pub const ROLE: u32 = 4;
/// A paired row that needs a hardware attestation and has none (re-pair).
pub const CUSTODY: u32 = 5;
/// A delegated session that outlived its delegation.
pub const EXPIRED: u32 = 6;
/// A session closed because a limit was reached.
pub const LIMIT: u32 = 7;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_is_its_own_number() {
        let codes = [
            DONE, REFUSED, UNPAIRED, REVOKED, ROLE, CUSTODY, EXPIRED, LIMIT,
        ];
        for (i, code) in codes.iter().enumerate() {
            assert_eq!(*code, i as u32);
        }
    }
}
