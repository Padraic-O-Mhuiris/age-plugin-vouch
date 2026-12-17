//! The TPM's part: P-256 keys whose policy is TPM2_PolicySigned by an
//! approver, or TPM2_PolicyOR of several, ECDH with them, and the tickets
//! that keep an approval open.

use std::{env, str::FromStr};

use p256::elliptic_curve::sec1::ToSec1Point;
use tss_esapi::{
    Context, TctiNameConf,
    attributes::{ObjectAttributesBuilder, SessionAttributesBuilder},
    constants::SessionType,
    handles::{KeyHandle, SessionHandle},
    interface_types::{
        algorithm::{HashingAlgorithm, PublicAlgorithm},
        ecc::EccCurve,
        reserved_handles::Hierarchy,
        session_handles::{AuthSession, PolicySession},
    },
    structures::{
        AuthTicket, Digest, DigestList, EccParameter, EccPoint, EccScheme, EccSignature,
        HashScheme, KeyDerivationFunctionScheme, Name, Nonce, Private, Public, PublicBuilder,
        PublicEccParametersBuilder, Signature, SymmetricDefinition, SymmetricDefinitionObject,
        Timeout,
    },
};
use vouch::identity::{Identity, left_pad};

use crate::policy;

pub type Result<T, E = String> = std::result::Result<T, E>;

fn failed(what: &str) -> impl FnOnce(tss_esapi::Error) -> String + '_ {
    move |e| format!("{what}: {e}")
}

/// An approval the TPM will take again, in another session, until it
/// expires.
pub struct Ticket {
    pub timeout: Timeout,
    pub ticket: AuthTicket,
}

pub struct Tpm {
    ctx: Context,
    srk: KeyHandle,
}

impl Tpm {
    /// The TPM that the TCTI variable names, else /dev/tpmrm0, and its
    /// storage key.
    pub fn open() -> Result<Self> {
        let tcti = env::var("TCTI")
            .ok()
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "device:/dev/tpmrm0".to_owned());
        let conf =
            TctiNameConf::from_str(&tcti).map_err(|e| format!("invalid TCTI {tcti}: {e}"))?;
        let mut ctx =
            Context::new(conf).map_err(|e| format!("can't open the TPM at {tcti}: {e}"))?;
        let srk = srk(&mut ctx)?;
        Ok(Self { ctx, srk })
    }

    /// Loads an approver's public key, as the TPM checks its signatures.
    pub fn load_approver(&mut self, approver: &p256::PublicKey) -> Result<KeyHandle> {
        self.ctx
            .load_external(None, approver_public(approver)?, Hierarchy::Owner)
            .map_err(failed("the TPM didn't load an approver's public key"))
    }

    /// An approver's name, as its policy branch names it. The approver
    /// leaves the TPM again: a TPM holds only a few objects at once.
    pub fn approver_name(&mut self, approver: &p256::PublicKey) -> Result<Name> {
        let handle = self.load_approver(approver)?;
        let name = self
            .ctx
            .tr_get_name(handle.into())
            .map_err(failed("the TPM didn't name an approver's key"));
        let _ = self.ctx.flush_context(handle.into());
        name
    }

    /// Makes a key that only these approvers' signatures let the TPM use.
    pub fn create(&mut self, approvers: &[p256::PublicKey]) -> Result<(Public, Private)> {
        let mut branches = Vec::new();
        for approver in approvers {
            let name = self.approver_name(approver)?;
            branches.push(policy::signed(name.value()));
        }
        let public = key_template(&policy::policy(&branches))?;
        let srk = self.srk;
        let key = self
            .ctx
            .execute_with_nullauth_session(|ctx| ctx.create(srk, public, None, None, None, None))
            .map_err(failed("the TPM didn't make the key"))?;
        Ok((key.out_public, key.out_private))
    }

    pub fn load(&mut self, identity: &Identity) -> Result<KeyHandle> {
        let srk = self.srk;
        self.ctx
            .execute_with_nullauth_session(|ctx| {
                ctx.load(srk, identity.private.clone(), identity.public.clone())
            })
            .map_err(failed("the TPM didn't load the key"))
    }

    /// A policy session salted to the storage key, which encrypts the
    /// response, so the shared point comes back encrypted to it.
    pub fn session(&mut self) -> Result<(AuthSession, PolicySession)> {
        let session = self
            .ctx
            .start_auth_session(
                Some(self.srk),
                None,
                None,
                SessionType::Policy,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
            .map_err(failed("the TPM didn't start a session"))?
            .ok_or("the TPM didn't start a session")?;
        let (attributes, mask) = SessionAttributesBuilder::new().with_encrypt(true).build();
        self.ctx
            .tr_sess_set_attributes(session, attributes, mask)
            .map_err(failed("the session's attributes"))?;
        let policy = PolicySession::try_from(session).map_err(failed("the policy session"))?;
        Ok((session, policy))
    }

    pub fn flush(&mut self, session: AuthSession) {
        let _ = self.ctx.flush_context(SessionHandle::from(session).into());
    }

    pub fn nonce(&mut self, session: AuthSession) -> Result<Nonce> {
        self.ctx
            .tr_sess_get_nonce_tpm(session)
            .map_err(failed("the TPM didn't give the session's nonce"))
    }

    /// TPM2_PolicySigned with an approver's signature over the nonce and
    /// -window. Over a window, the TPM gives a ticket for the window.
    pub fn approve(
        &mut self,
        policy: PolicySession,
        approver: KeyHandle,
        nonce: Nonce,
        window: u32,
        r: &[u8; 32],
        s: &[u8; 32],
    ) -> Result<Ticket> {
        let signature = Signature::EcDsa(
            EccSignature::create(
                HashingAlgorithm::Sha256,
                EccParameter::from_bytes(r).map_err(failed("the approval's r"))?,
                EccParameter::from_bytes(s).map_err(failed("the approval's s"))?,
            )
            .map_err(failed("the approval"))?,
        );
        let (timeout, ticket) = self
            .ctx
            .policy_signed_with_expiration(
                policy,
                approver.into(),
                nonce,
                Digest::default(),
                Nonce::default(),
                -(window as i32),
                signature,
            )
            .map_err(failed("the TPM refused the approval"))?;
        Ok(Ticket { timeout, ticket })
    }

    /// TPM2_PolicyTicket: an approval still open, from another session.
    pub fn reuse(&mut self, policy: PolicySession, open: &Ticket, approver: &Name) -> Result<()> {
        self.ctx
            .policy_ticket(
                policy,
                open.timeout.clone(),
                Digest::default(),
                Nonce::default(),
                approver.clone(),
                open.ticket.clone(),
            )
            .map_err(failed("the TPM refused the open approval"))
    }

    /// TPM2_PolicyOR over each approver's branch, when there are several.
    pub fn or(&mut self, policy: PolicySession, branches: &[[u8; 32]]) -> Result<()> {
        if branches.len() < 2 {
            return Ok(());
        }
        let mut list = DigestList::default();
        for branch in branches {
            list.add(Digest::from_bytes(branch).map_err(failed("a policy branch"))?)
                .map_err(failed("the policy branches"))?;
        }
        self.ctx
            .policy_or(policy, list)
            .map_err(failed("the TPM refused the approvers' policy"))
    }

    /// The x coordinate of the key times `peer`, an uncompressed point,
    /// once the session's policy is the key's.
    pub fn ecdh(
        &mut self,
        session: AuthSession,
        key: KeyHandle,
        peer: &[u8; 65],
    ) -> Result<[u8; 32]> {
        let (x, y) = peer[1..].split_at(32);
        let peer = EccPoint::new(
            EccParameter::from_bytes(x).map_err(failed("the peer's x"))?,
            EccParameter::from_bytes(y).map_err(failed("the peer's y"))?,
        );
        let shared = self
            .ctx
            .execute_with_session(Some(session), |ctx| ctx.ecdh_z_gen(key, peer))
            .map_err(failed("the TPM refused to use the key"))?;
        left_pad(shared.x().as_bytes())
    }
}

/// The storage key, made afresh from a fixed template each time, so the TPM
/// gives the same key and nothing is persisted.
fn srk(ctx: &mut Context) -> Result<KeyHandle> {
    let public = srk_template()?;
    ctx.execute_with_nullauth_session(|ctx| {
        ctx.create_primary(Hierarchy::Owner, public, None, None, None, None)
    })
    .map(|primary| primary.key_handle)
    .map_err(failed("the TPM didn't make its storage key"))
}

/// The storage key's template.
fn srk_template() -> Result<Public> {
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

/// A key's template, for the policy its approvers give it.
fn key_template(policy: &[u8; 32]) -> Result<Public> {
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
        .with_ecc_unique_identifier(EccPoint::default())
        .build()
        .map_err(failed("the key's template"))
}

/// An approver's public key, as the TPM checks its signatures. It loads in
/// the Owner hierarchy: a ticket takes its hierarchy from the approver, and
/// the TPM gives none for the Null hierarchy.
fn approver_public(approver: &p256::PublicKey) -> Result<Public> {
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
    use tss_esapi::traits::Marshall;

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
        assert_eq!(hex(&policy::signed(&unhex(NAME_1))), BRANCH_1);
        assert_eq!(hex(&policy::signed(&unhex(NAME_2))), BRANCH_2);
    }

    #[test]
    fn pins_the_policy_of_one_approver_and_of_two() {
        let branch_1: [u8; 32] = unhex(BRANCH_1).try_into().unwrap();
        let branch_2: [u8; 32] = unhex(BRANCH_2).try_into().unwrap();
        assert_eq!(hex(&policy::policy(&[branch_1])), BRANCH_1);
        assert_eq!(hex(&policy::policy(&[branch_1, branch_2])), EITHER);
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
            marshalled(key_template(&policy).unwrap()),
            expected.concat()
        );
    }
}
