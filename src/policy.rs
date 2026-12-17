//! What the TPM sees of a vouch key: its template, under the policy its
//! approvers' names make as TPM2_PolicySigned and TPM2_PolicyOR extend it
//! (TPM 2.0 Part 3, 23.3 and 23.6), its storage key's template, and the
//! approvers' public areas, which make their names. Every key made already
//! depends on these bytes, so none may change: the tests pin them.

use p256::elliptic_curve::sec1::ToSec1Point;
use sha2::{Digest as _, Sha256};
use tss_esapi::{
    attributes::ObjectAttributesBuilder,
    interface_types::{
        algorithm::{HashingAlgorithm, PublicAlgorithm},
        ecc::EccCurve,
    },
    structures::{
        Digest, EccParameter, EccPoint, EccScheme, HashScheme, KeyDerivationFunctionScheme, Public,
        PublicBuilder, PublicEccParametersBuilder, SymmetricDefinitionObject,
    },
    traits::Marshall,
};

/// TPM_CC_PolicySigned.
const POLICY_SIGNED: u32 = 0x160;
/// TPM_CC_PolicyOR.
const POLICY_OR: u32 = 0x171;
/// TPM_ALG_SHA256, as a name begins with its algorithm.
const SHA256: [u8; 2] = [0, 0x0b];

fn failed(what: &str) -> impl FnOnce(tss_esapi::Error) -> String + '_ {
    move |e| format!("{what}: {e}")
}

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

/// The policy of a key that these approvers' signatures open.
pub fn of(approvers: &[p256::PublicKey]) -> Result<[u8; 32], String> {
    let branches = approvers
        .iter()
        .map(|approver| Ok(signed(&approver_name(approver)?)))
        .collect::<Result<Vec<_>, String>>()?;
    Ok(policy(&branches))
}

/// An approver's name, as TPM2_LoadExternal gives it for a public key
/// alone: its name algorithm, SHA-256, and the SHA-256 of its public area.
pub fn approver_name(approver: &p256::PublicKey) -> Result<[u8; 34], String> {
    let public = approver_public(approver)?
        .marshall()
        .map_err(failed("an approver's public area"))?;
    let mut name = [0; 34];
    name[..2].copy_from_slice(&SHA256);
    name[2..].copy_from_slice(&Sha256::digest(public));
    Ok(name)
}

/// The storage key's template.
pub fn srk_template() -> Result<Public, String> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_no_da(true)
        .with_restricted(true)
        .with_decrypt(true)
        .build()
        .map_err(failed("the storage key's attributes"))?;
    let parameters = PublicEccParametersBuilder::new_restricted_decryption_key(
        SymmetricDefinitionObject::AES_128_CFB,
        EccCurve::NistP256,
    )
    .build()
    .map_err(failed("the storage key's parameters"))?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_ecc_parameters(parameters)
        .with_ecc_unique_identifier(EccPoint::default())
        .build()
        .map_err(failed("the storage key's template"))
}

/// A key's public area, under the policy its approvers give it, with the
/// point the TPM gave it: none in the template TPM2_Create takes.
pub fn key_template(policy: &[u8; 32], point: EccPoint) -> Result<Public, String> {
    // No userWithAuth: the empty password authorises nothing, and only
    // the policy lets the TPM use the key.
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_decrypt(true)
        .with_admin_with_policy(true)
        .with_user_with_auth(false)
        .build()
        .map_err(failed("the key's attributes"))?;
    let parameters = PublicEccParametersBuilder::new()
        .with_ecc_scheme(EccScheme::EcDh(HashScheme::new(HashingAlgorithm::Sha256)))
        .with_curve(EccCurve::NistP256)
        .with_is_signing_key(false)
        .with_is_decryption_key(true)
        .with_restricted(false)
        .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null)
        .build()
        .map_err(failed("the key's parameters"))?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_auth_policy(Digest::from_bytes(policy).map_err(failed("the key's policy"))?)
        .with_ecc_parameters(parameters)
        .with_ecc_unique_identifier(point)
        .build()
        .map_err(failed("the key's template"))
}

/// An approver's public key, as the TPM checks its signatures. It loads in
/// the Owner hierarchy: a ticket takes its hierarchy from the approver, and
/// the TPM gives none for the Null hierarchy.
pub fn approver_public(approver: &p256::PublicKey) -> Result<Public, String> {
    let point = approver.to_sec1_point(false);
    let (x, y) = point.as_bytes()[1..].split_at(32);
    let attributes = ObjectAttributesBuilder::new()
        .with_sign_encrypt(true)
        .with_user_with_auth(true)
        .build()
        .map_err(failed("an approver's attributes"))?;
    let parameters = PublicEccParametersBuilder::new_unrestricted_signing_key(
        EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
        EccCurve::NistP256,
    )
    .build()
    .map_err(failed("an approver's parameters"))?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_ecc_parameters(parameters)
        .with_ecc_unique_identifier(EccPoint::new(
            EccParameter::from_bytes(x).map_err(failed("an approver's x"))?,
            EccParameter::from_bytes(y).map_err(failed("an approver's y"))?,
        ))
        .build()
        .map_err(failed("an approver's public key"))
}

/// Known answers: what the TPM sees of a vouch key, which no change may
/// alter, since every key made already depends on it through its policy.
/// The values are those vouchd sent swtpm and swtpm gave back, and
/// tpm2-tools gives the same names and digests: tpm2_loadexternal of each
/// approver's public area, and tpm2_policysigned and tpm2_policyor in a
/// trial session.
#[cfg(test)]
mod tests {
    use super::*;

    /// The approvers whose secret scalars are [1; 32] and [2; 32].
    fn approver(seed: u8) -> p256::PublicKey {
        p256::SecretKey::from_slice(&[seed; 32])
            .unwrap()
            .public_key()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn marshalled(public: Public) -> String {
        hex(&public.marshall().unwrap())
    }

    /// The approvers' names, as TPM2_LoadExternal gives them.
    const NAME_1: &str = "000bec359e0cffd8bddfc3c43ac1519d2a526530d3f3ba26ae35a3e85a707235ee3b";
    const NAME_2: &str = "000bb5527726f13339657056cbd27f8030e68a89a33cb39ecb13cadc3152a094eb9e";
    /// TPM2_PolicySigned by each approver.
    const BRANCH_1: &str = "6dae142a95393ee8454d0a05ab12e8c53e805ba89403b3eec37a8bc839085db8";
    const BRANCH_2: &str = "37d37aff0d35835b5da0bcef0417569bad619596aec578c3d3d3fd0469e3dc61";
    /// TPM2_PolicyOR over both branches.
    const EITHER: &str = "bcf54ea7f437490615be6ab198f0922c434279662acdf56ca8f3a3d73fc40b68";

    #[test]
    fn pins_an_approvers_public_area() {
        let expected = [
            "0023",     // TPM_ALG_ECC
            "000b",     // nameAlg: SHA-256
            "00040040", // userWithAuth, sign
            "0000",     // no authPolicy
            "0010",     // no symmetric algorithm
            "0018000b", // ECDSA with SHA-256
            "0003",     // NIST P-256
            "0010",     // no KDF
            "0020",
            "6ff03b949241ce1dadd43519e6960e0a85b41a69a05c328103aa2bce1594ca16",
            "0020",
            "3c4f753a55bf01dc53f6c0b0c7eee78b40c6ff7d25a96e2282b989cef71c144a",
        ];
        assert_eq!(
            marshalled(approver_public(&approver(1)).unwrap()),
            expected.concat()
        );
    }

    #[test]
    fn pins_each_approvers_branch() {
        assert_eq!(hex(&signed(&unhex(NAME_1))), BRANCH_1);
        assert_eq!(hex(&signed(&unhex(NAME_2))), BRANCH_2);
    }

    #[test]
    fn names_each_approver_as_the_tpm_does() {
        assert_eq!(hex(&approver_name(&approver(1)).unwrap()), NAME_1);
        assert_eq!(hex(&approver_name(&approver(2)).unwrap()), NAME_2);
    }

    #[test]
    fn pins_the_policy_of_one_approver_and_of_two() {
        let branch_1: [u8; 32] = unhex(BRANCH_1).try_into().unwrap();
        let branch_2: [u8; 32] = unhex(BRANCH_2).try_into().unwrap();
        assert_eq!(hex(&policy(&[branch_1])), BRANCH_1);
        assert_eq!(hex(&policy(&[branch_1, branch_2])), EITHER);
    }

    #[test]
    fn gives_approvers_the_policy_the_tpm_does() {
        assert_eq!(hex(&of(&[approver(1)]).unwrap()), BRANCH_1);
        assert_eq!(hex(&of(&[approver(1), approver(2)]).unwrap()), EITHER);
    }

    #[test]
    fn pins_the_storage_key_template() {
        // objectAttributes: fixedTPM, fixedParent, sensitiveDataOrigin,
        // userWithAuth, noDA, restricted, decrypt.
        let expected = [
            "0023",         // TPM_ALG_ECC
            "000b",         // nameAlg: SHA-256
            "00030472",     // objectAttributes
            "0000",         // no authPolicy
            "000600800043", // AES-128 in CFB mode
            "0010",         // no scheme
            "0003",         // NIST P-256
            "0010",         // no KDF
            "00000000",     // no point
        ];
        assert_eq!(marshalled(srk_template().unwrap()), expected.concat());
    }

    #[test]
    fn pins_the_key_template() {
        // objectAttributes: fixedTPM, fixedParent, sensitiveDataOrigin,
        // adminWithPolicy, decrypt, and no userWithAuth.
        let expected = [
            "0023",     // TPM_ALG_ECC
            "000b",     // nameAlg: SHA-256
            "000200b2", // objectAttributes
            "0020",     // authPolicy, of 32 bytes:
            BRANCH_1,   // TPM2_PolicySigned by approver 1
            "0010",     // no symmetric algorithm
            "0019000b", // ECDH with SHA-256
            "0003",     // NIST P-256
            "0010",     // no KDF
            "00000000", // no point
        ];
        let policy = unhex(BRANCH_1).try_into().unwrap();
        assert_eq!(
            marshalled(key_template(&policy, EccPoint::default()).unwrap()),
            expected.concat()
        );
    }
}
