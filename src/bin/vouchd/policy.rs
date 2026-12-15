//! The policy digests of a vouch key, as TPM2_PolicySigned and
//! TPM2_PolicyOR extend them (TPM 2.0 Part 3, 23.3 and 23.6).

use sha2::{Digest, Sha256};

/// TPM_CC_PolicySigned.
const POLICY_SIGNED: u32 = 0x160;
/// TPM_CC_PolicyOR.
const POLICY_OR: u32 = 0x171;

/// TPM2_PolicySigned by the object named `name`, with an empty policyRef,
/// from an empty policy.
pub fn signed(name: &[u8]) -> [u8; 32] {
    let digest = Sha256::new()
        .chain_update([0; 32])
        .chain_update(POLICY_SIGNED.to_be_bytes())
        .chain_update(name)
        .finalize();
    Sha256::digest(digest).into()
}

/// A key's policy: its one approver's branch, or TPM2_PolicyOR of all.
pub fn policy(branches: &[[u8; 32]]) -> [u8; 32] {
    if let [branch] = branches {
        return *branch;
    }
    let mut digest = Sha256::new()
        .chain_update([0; 32])
        .chain_update(POLICY_OR.to_be_bytes());
    for branch in branches {
        digest.update(branch);
    }
    digest.finalize().into()
}
