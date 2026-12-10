//! The consensus branch id — the newtype and the pinned table of ZIP-225
//! epochs. Membership in the table is what a well-formed epoch means on the
//! wire; whether an epoch is still live on a network is operational.

/// The ZIP-225 consensus epoch a v5 transaction commits to, serialized
/// from v5 on (zcash/src/primitives/transaction.h:457-459).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConsensusBranchId(u32);

impl ConsensusBranchId {
    pub const fn new(id: u32) -> Self {
        ConsensusBranchId(id)
    }

    pub const fn value(self) -> u32 {
        self.0
    }
}

/// The pinned ZIP-225 epoch table
/// (zebra-chain/src/parameters/network_upgrade.rs:232-247).
pub const NU5: ConsensusBranchId = ConsensusBranchId::new(0xc2d6_d0b4);
pub const NU6: ConsensusBranchId = ConsensusBranchId::new(0xc8e7_1055);
pub const NU6_1: ConsensusBranchId = ConsensusBranchId::new(0x4dec_4df0);
pub const NU6_2: ConsensusBranchId = ConsensusBranchId::new(0x5437_f330);
pub const NU6_3: ConsensusBranchId = ConsensusBranchId::new(0x37a5_165b);
pub const NU7: ConsensusBranchId = ConsensusBranchId::new(0x7719_0ad9);

/// Returns `true` if the given consensus branch id is a known ZIP-225 epoch.
pub fn is_zip225_epoch(id: ConsensusBranchId) -> bool {
    matches!(id, NU5 | NU6 | NU6_1 | NU6_2 | NU6_3 | NU7)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every member admits, no two members collide, no ±1 neighbor does.
    #[test]
    fn the_epoch_table_is_the_pinned_set() {
        let table = [NU5, NU6, NU6_1, NU6_2, NU6_3, NU7];
        let mut values: Vec<u32> = table.iter().map(|id| id.value()).collect();
        values.sort();
        values.dedup();
        assert_eq!(values.len(), table.len());

        for id in table {
            assert!(is_zip225_epoch(id), "{id:?}");
            for neighbor in [id.value().wrapping_add(1), id.value().wrapping_sub(1)] {
                assert!(!is_zip225_epoch(ConsensusBranchId::new(neighbor)));
            }
        }
        assert!(!is_zip225_epoch(ConsensusBranchId::new(0)));
        assert!(!is_zip225_epoch(ConsensusBranchId::new(u32::MAX)));
    }
}
