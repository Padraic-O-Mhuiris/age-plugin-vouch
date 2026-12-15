//! The p256tag stanza that age 1.3 writes for an age1tag1 recipient,
//! unwrapped with a key the plugin can use only for ECDH.
//!
//! Adapted from age-plugin-yubikey's src/native.rs and
//! src/native/p256tag.rs (https://github.com/str4d/age-plugin-yubikey),
//! Copyright (c) 2020 Jack Grigg, licensed MIT OR Apache-2.0 as this
//! crate is: see LICENSE-MIT and LICENSE-APACHE.

use std::{cell::RefCell, marker::PhantomData, rc::Rc};

use age_core::{
    format::{FileKey, Stanza},
    primitives::hpke_open,
    secrecy::ExposeSecret,
};
use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};
use hkdf::Hkdf;
use hpke::{Deserializable, HpkeError, Serializable, kem::SharedSecret};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const STANZA_TAG: &str = "p256tag";
pub const INVALID: &str = "invalid p256tag stanza";
const LABEL: &str = "age-encryption.org/p256tag";

type Kem = hpke::kem::DhP256HkdfSha256;
type EncappedKey = <Kem as hpke::Kem>::EncappedKey;

/// Why an [`Ecdh`] key gave no product.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The key can't be used here, so its identity steps aside.
    Absent(String),
    Failed(String),
}

/// A P-256 key that can only do ECDH.
pub trait Ecdh {
    /// The x coordinate of this key's product with `peer`, an uncompressed
    /// point.
    fn ecdh(&mut self, peer: &[u8; 65]) -> Result<[u8; 32], Refusal>;
    /// This key's public point, uncompressed.
    fn public(&self) -> &[u8; 65];
}

pub struct Line {
    tag: [u8; 4],
    enc: EncappedKey,
    body: [u8; 32],
}

impl Line {
    /// None for another plugin's stanza; an error for a p256tag stanza that
    /// isn't well formed.
    pub fn parse(stanza: &Stanza) -> Option<Result<Self, ()>> {
        (stanza.tag == STANZA_TAG).then(|| Self::parse_ours(stanza).ok_or(()))
    }

    fn parse_ours(stanza: &Stanza) -> Option<Self> {
        let [tag, enc] = &stanza.args[..] else {
            return None;
        };
        Some(Self {
            tag: decode(tag)?,
            enc: EncappedKey::from_bytes(&decode::<65>(enc)?).ok()?,
            // A body of exactly 32 bytes, checked before decrypting, as the
            // spec requires against partitioning oracles.
            body: stanza.body.as_slice().try_into().ok()?,
        })
    }

    /// Whether this stanza is addressed to the key with this compressed
    /// point.
    pub fn matches(&self, compressed: &[u8; 33]) -> bool {
        let expected = stanza_tag(&self.enc.to_bytes(), compressed);
        self.tag.ct_eq(&expected).into()
    }

    pub fn unwrap(&self, key: &mut dyn Ecdh) -> Result<FileKey, Refusal> {
        let handle = KeyHandle {
            inner: Rc::new(RefCell::new(Inner { key, error: None })),
        };
        match hpke_open::<TagKem>(&self.enc, &handle, LABEL.as_bytes(), &self.body) {
            Ok(file_key) => Ok(FileKey::init_with_mut(|k| {
                k.copy_from_slice(file_key.expose_secret())
            })),
            Err(_) => Err(handle
                .inner
                .borrow_mut()
                .error
                .take()
                .unwrap_or_else(|| Refusal::Failed("the file key didn't decrypt".to_owned()))),
        }
    }
}

fn decode<const N: usize>(arg: &str) -> Option<[u8; N]> {
    BASE64_STANDARD_NO_PAD.decode(arg).ok()?.try_into().ok()
}

/// The first 4 bytes of HKDF-Extract-SHA-256(salt = the label, input = enc
/// and the first 4 bytes of SHA-256 of the compressed recipient), as age's
/// tag.Recipient.Tag computes them.
pub fn stanza_tag(enc: &[u8], compressed: &[u8; 33]) -> [u8; 4] {
    let mut ikm = enc.to_vec();
    ikm.extend_from_slice(&Sha256::digest(compressed)[..4]);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(LABEL.as_bytes()), &ikm);
    prk[..4].try_into().expect("4 bytes")
}

struct Inner<'a> {
    key: &'a mut dyn Ecdh,
    /// Why the key gave no product, for the plugin to report.
    error: Option<Refusal>,
}

/// An [`Ecdh`] key posing as an HPKE private key.
struct KeyHandle<'a> {
    inner: Rc<RefCell<Inner<'a>>>,
}

impl Clone for KeyHandle<'_> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl ConstantTimeEq for KeyHandle<'_> {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        u8::from(Rc::ptr_eq(&self.inner, &other.inner)).into()
    }
}

impl Serializable for KeyHandle<'_> {
    type OutputSize = <<Kem as hpke::Kem>::PrivateKey as Serializable>::OutputSize;
    fn write_exact(&self, _: &mut [u8]) {
        unreachable!("never called")
    }
}

impl Deserializable for KeyHandle<'_> {
    fn from_bytes(_: &[u8]) -> Result<Self, HpkeError> {
        unreachable!("never called")
    }
}

/// DHKEM(P-256, HKDF-SHA256), decapsulation only, through a [`KeyHandle`].
struct TagKem<'a>(PhantomData<&'a ()>);

impl<'a> hpke::Kem for TagKem<'a> {
    type PublicKey = <Kem as hpke::Kem>::PublicKey;
    type PrivateKey = KeyHandle<'a>;
    type EncappedKey = EncappedKey;
    type NSecret = <Kem as hpke::Kem>::NSecret;
    const KEM_ID: u16 = <Kem as hpke::Kem>::KEM_ID;

    fn sk_to_pk(_: &Self::PrivateKey) -> Self::PublicKey {
        unreachable!("never called")
    }

    fn derive_keypair(_: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        unreachable!("never called")
    }

    fn decap(
        sk_recip: &Self::PrivateKey,
        pk_sender_id: Option<&Self::PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        // age opens in HPKE's base mode, which has no sender key.
        assert!(pk_sender_id.is_none());
        let enc = encapped_key.to_bytes();
        let enc: &[u8; 65] = enc.as_slice().try_into().expect("an uncompressed point");
        let mut inner = sk_recip.inner.borrow_mut();
        let dh = match inner.key.ecdh(enc) {
            Ok(dh) => dh,
            Err(e) => {
                inner.error = Some(e);
                return Err(HpkeError::DecapError);
            }
        };
        // kem_context = enc || pk_recip
        let kem_context = [&enc[..], inner.key.public()].concat();
        let mut shared_secret = SharedSecret::<Self>::default();
        <hpke::kdf::HkdfSha256 as hpke::kdf::Kdf>::extract_and_expand(
            &dh,
            b"KEM\x00\x10",
            &kem_context,
            shared_secret.0.as_mut_slice(),
        )
        .expect("a 32-byte output is in HKDF's range");
        Ok(shared_secret)
    }

    fn encap_with_rng(
        _: &Self::PublicKey,
        _: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        _: &mut impl hpke::rand_core::CryptoRng,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        unreachable!("never called")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use age_core::primitives::hpke_seal;
    use p256::elliptic_curve::sec1::ToSec1Point;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};

    struct Soft {
        secret: p256::SecretKey,
        public: [u8; 65],
    }

    impl Soft {
        fn new(seed: u8) -> Self {
            let secret = p256::SecretKey::from_slice(&[seed; 32]).unwrap();
            let public = secret
                .public_key()
                .to_sec1_point(false)
                .as_bytes()
                .try_into()
                .unwrap();
            Self { secret, public }
        }

        fn compressed(&self) -> [u8; 33] {
            self.secret
                .public_key()
                .to_sec1_point(true)
                .as_bytes()
                .try_into()
                .unwrap()
        }
    }

    impl Ecdh for Soft {
        fn ecdh(&mut self, peer: &[u8; 65]) -> Result<[u8; 32], Refusal> {
            let peer = p256::PublicKey::from_sec1_bytes(peer)
                .map_err(|e| Refusal::Failed(e.to_string()))?;
            let shared =
                p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
            Ok((*shared.raw_secret_bytes()).into())
        }

        fn public(&self) -> &[u8; 65] {
            &self.public
        }
    }

    /// A key whose approver can't be asked.
    struct Away([u8; 65]);

    impl Ecdh for Away {
        fn ecdh(&mut self, _: &[u8; 65]) -> Result<[u8; 32], Refusal> {
            Err(Refusal::Absent("no approver".to_owned()))
        }

        fn public(&self) -> &[u8; 65] {
            &self.0
        }
    }

    /// A stanza as age 1.3 writes it for `to`.
    fn seal(to: &Soft, file_key: &[u8; 16]) -> Stanza {
        let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(&to.public).unwrap();
        let (enc, body) =
            hpke_seal::<Kem, _>(&pk, LABEL.as_bytes(), file_key, &mut UnwrapErr(SysRng));
        let enc = enc.to_bytes();
        Stanza {
            tag: STANZA_TAG.to_owned(),
            args: vec![
                BASE64_STANDARD_NO_PAD.encode(stanza_tag(&enc, &to.compressed())),
                BASE64_STANDARD_NO_PAD.encode(enc),
            ],
            body,
        }
    }

    #[test]
    fn opens_a_sealed_file_key() {
        let mut key = Soft::new(3);
        let line = Line::parse(&seal(&key, &[9; 16])).unwrap().unwrap();
        assert!(line.matches(&key.compressed()));
        let file_key = line.unwrap(&mut key).unwrap();
        assert_eq!(file_key.expose_secret(), &[9; 16]);
    }

    #[test]
    fn a_key_that_steps_aside_says_so() {
        let key = Soft::new(3);
        let line = Line::parse(&seal(&key, &[9; 16])).unwrap().unwrap();
        let refusal = line.unwrap(&mut Away(key.public)).err().unwrap();
        assert_eq!(refusal, Refusal::Absent("no approver".to_owned()));
    }

    #[test]
    fn another_recipients_stanza_doesnt_match() {
        let line = Line::parse(&seal(&Soft::new(3), &[9; 16]))
            .unwrap()
            .unwrap();
        assert!(!line.matches(&Soft::new(4).compressed()));
    }

    #[test]
    fn opens_a_stanza_age_wrote() {
        // From the header of `age -r age1tag1qvrczr4fwn822ae7vwuf0um78056p8n6tl5mjudyf5gxttp282f3zeugqqv`,
        // age 1.3.2, that recipient being Soft::new(5)'s. HPKE's AEAD checks
        // the file key it opens.
        let stanza = Stanza {
            tag: STANZA_TAG.to_owned(),
            args: vec![
                "C18H1w".to_owned(),
                "BOCWL6Q8Hln2l2Qlpe14duBMSvxkINSVgKC3LafMtuuaiW9H5QNQV9Yy4FVH2Y5owgNCkX07wW2+9f0OTlkQXdY"
                    .to_owned(),
            ],
            body: BASE64_STANDARD_NO_PAD
                .decode("sYVjfM5UCfch5M50EW0CYSSS7xqLv1scbL5m9MVYYLw")
                .unwrap(),
        };
        let mut key = Soft::new(5);
        let line = Line::parse(&stanza).unwrap().unwrap();
        assert!(line.matches(&key.compressed()));
        assert!(!line.matches(&Soft::new(4).compressed()));
        line.unwrap(&mut key).unwrap();
    }

    #[test]
    fn refuses_malformed_stanzas() {
        let changed = |change: fn(&mut Stanza)| {
            let mut stanza = seal(&Soft::new(3), &[9; 16]);
            change(&mut stanza);
            stanza
        };
        for stanza in [
            changed(|s| {
                s.body.pop();
            }),
            changed(|s| {
                s.args.pop();
            }),
            changed(|s| s.args[0] = BASE64_STANDARD_NO_PAD.encode([1, 2, 3])),
            changed(|s| s.args[1] = BASE64_STANDARD_NO_PAD.encode([4; 64])),
        ] {
            assert!(Line::parse(&stanza).unwrap().is_err());
        }
        assert!(Line::parse(&changed(|s| s.tag = "X25519".to_owned())).is_none());
    }
}
