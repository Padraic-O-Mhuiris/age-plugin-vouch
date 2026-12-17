//! The TPM's part: P-256 keys whose policy is TPM2_PolicySigned by an
//! approver, or TPM2_PolicyOR of several, ECDH with them, and the tickets
//! that keep an approval open.

use std::{env, str::FromStr};

use tss_esapi::{
    Context, TctiNameConf,
    attributes::SessionAttributesBuilder,
    constants::SessionType,
    handles::{KeyHandle, SessionHandle},
    interface_types::{
        algorithm::HashingAlgorithm,
        reserved_handles::Hierarchy,
        session_handles::{AuthSession, PolicySession},
    },
    structures::{
        AuthTicket, Digest, DigestList, EccParameter, EccPoint, EccSignature, Name, Nonce, Private,
        Public, Signature, SymmetricDefinition, Timeout,
    },
};
use vouch::{
    identity::{Identity, left_pad},
    policy,
};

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
            .load_external(None, policy::approver_public(approver)?, Hierarchy::Owner)
            .map_err(failed("the TPM didn't load an approver's public key"))
    }

    /// Makes a key that only these approvers' signatures let the TPM use.
    pub fn create(&mut self, approvers: &[p256::PublicKey]) -> Result<(Public, Private)> {
        let public = policy::key_template(&policy::of(approvers)?, EccPoint::default())?;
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
    let public = policy::srk_template()?;
    ctx.execute_with_nullauth_session(|ctx| {
        ctx.create_primary(Hierarchy::Owner, public, None, None, None, None)
    })
    .map(|primary| primary.key_handle)
    .map_err(failed("the TPM didn't make its storage key"))
}

/// An approver's name, as its policy branch and its tickets name it.
pub fn approver_name(approver: &p256::PublicKey) -> Result<Name> {
    Name::try_from(policy::approver_name(approver)?.to_vec()).map_err(failed("an approver's name"))
}
