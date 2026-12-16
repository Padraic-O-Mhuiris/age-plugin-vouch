//! The stanzas age writes for an age1tag1 recipient, unwrapped with a key
//! the plugin can use only for ECDH: p256tagv2, which age 1.4 writes, and
//! p256tag, which age 1.3 wrote. c2sp.org/age specifies p256tag under "The
//! tagged recipient types", and C2SP pull request 402 adds p256tagv2 there.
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

type Kem = hpke::kem::DhP256HkdfSha256;
type EncappedKey = <Kem as hpke::Kem>::EncappedKey;

/// The two stanzas differ only in their names, their HPKE info, and how
/// much of the recipient's hash their tags take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Version {
    /// p256tag, which age 1.3 wrote. Its tag takes 4 bytes of the
    /// recipient's hash, so anyone can link the files encrypted to one
    /// recipient by brute force, and the spec keeps it for decryption alone.
    V1,
    /// p256tagv2, which age 1.4 writes, its tag taking the whole hash.
    V2,
}

impl Version {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "p256tag" => Some(Self::V1),
            "p256tagv2" => Some(Self::V2),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::V1 => "p256tag",
            Self::V2 => "p256tagv2",
        }
    }

    /// The HPKE info, which salts the stanza's tag too.
    fn label(self) -> &'static str {
        match self {
            Self::V1 => "age-encryption.org/p256tag",
            Self::V2 => "age-encryption.org/p256tagv2",
        }
    }
}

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
    version: Version,
    tag: [u8; 4],
    enc: EncappedKey,
    body: [u8; 32],
}

impl Line {
    /// None for another plugin's stanza; for a p256tag or p256tagv2 stanza
    /// that isn't well formed, an error saying so.
    pub fn parse(stanza: &Stanza) -> Option<Result<Self, String>> {
        let version = Version::from_name(&stanza.tag)?;
        Some(
            Self::parse_ours(version, stanza)
                .ok_or_else(|| format!("invalid {} stanza", version.name())),
        )
    }

    fn parse_ours(version: Version, stanza: &Stanza) -> Option<Self> {
        let [tag, enc] = &stanza.args[..] else {
            return None;
        };
        Some(Self {
            version,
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
        let expected = stanza_tag(self.version, &self.enc.to_bytes(), compressed);
        self.tag.ct_eq(&expected).into()
    }

    pub fn unwrap(&self, key: &mut dyn Ecdh) -> Result<FileKey, Refusal> {
        let handle = KeyHandle {
            inner: Rc::new(RefCell::new(Inner { key, error: None })),
        };
        let label = self.version.label().as_bytes();
        match hpke_open::<TagKem>(&self.enc, &handle, label, &self.body) {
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

/// Canonical base64 alone, as the spec requires: the engine refuses padding
/// and nonzero trailing bits.
fn decode<const N: usize>(arg: &str) -> Option<[u8; N]> {
    BASE64_STANDARD_NO_PAD.decode(arg).ok()?.try_into().ok()
}

/// The first 4 bytes of HKDF-Extract-SHA-256(salt = the label, input = enc
/// and SHA-256 of the compressed recipient), that hash cut to its first 4
/// bytes for p256tag, as age's tag.Recipient.TagV2 and tag.Recipient.Tag
/// compute them.
fn stanza_tag(version: Version, enc: &[u8], compressed: &[u8; 33]) -> [u8; 4] {
    let hash = Sha256::digest(compressed);
    let hash = match version {
        Version::V1 => &hash[..4],
        Version::V2 => &hash[..],
    };
    let (prk, _) = Hkdf::<Sha256>::extract(Some(version.label().as_bytes()), &[enc, hash].concat());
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

    const VERSIONS: [Version; 2] = [Version::V1, Version::V2];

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

    /// A stanza for `to` as age writes it: p256tagv2 as age 1.4 does, or
    /// p256tag as age 1.3 did.
    fn seal(version: Version, to: &Soft, file_key: &[u8; 16]) -> Stanza {
        let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(&to.public).unwrap();
        let (enc, body) = hpke_seal::<Kem, _>(
            &pk,
            version.label().as_bytes(),
            file_key,
            &mut UnwrapErr(SysRng),
        );
        let enc = enc.to_bytes();
        Stanza {
            tag: version.name().to_owned(),
            args: vec![
                BASE64_STANDARD_NO_PAD.encode(stanza_tag(version, &enc, &to.compressed())),
                BASE64_STANDARD_NO_PAD.encode(enc),
            ],
            body,
        }
    }

    /// A stanza from an age file's header.
    fn stanza(name: &str, tag: &str, enc: &str, body: &str) -> Stanza {
        Stanza {
            tag: name.to_owned(),
            args: vec![tag.to_owned(), enc.to_owned()],
            body: BASE64_STANDARD_NO_PAD.decode(body).unwrap(),
        }
    }

    /// From the headers of `age -r age1tag1qvrczr4fwn822ae7vwuf0um78056p8n6tl5mjudyf5gxttp282f3zeugqqv`,
    /// that recipient being Soft::new(5)'s: age 1.4.0 wrote the p256tagv2
    /// stanza, age 1.3.2 the p256tag one.
    fn written_by_age() -> [Stanza; 2] {
        [
            stanza(
                "p256tagv2",
                "DKGS2A",
                "BJmCYBqRKZ2mG0y00ZA5xEAAiwwJE9doI/mrCFH0/Tk7w99exXTxd6FzQQTynmhrpHtvzQejCoe48dpxyAm/SK0",
                "Pu9ug9Clww+J1wzaSto4q+/DNeXJKXteG8sk1zfqkeY",
            ),
            stanza(
                "p256tag",
                "C18H1w",
                "BOCWL6Q8Hln2l2Qlpe14duBMSvxkINSVgKC3LafMtuuaiW9H5QNQV9Yy4FVH2Y5owgNCkX07wW2+9f0OTlkQXdY",
                "sYVjfM5UCfch5M50EW0CYSSS7xqLv1scbL5m9MVYYLw",
            ),
        ]
    }

    #[test]
    fn opens_a_sealed_file_key() {
        for version in VERSIONS {
            let mut key = Soft::new(3);
            let line = Line::parse(&seal(version, &key, &[9; 16]))
                .unwrap()
                .unwrap();
            assert!(line.matches(&key.compressed()));
            let file_key = line.unwrap(&mut key).unwrap();
            assert_eq!(file_key.expose_secret(), &[9; 16]);
        }
    }

    #[test]
    fn a_key_that_steps_aside_says_so() {
        let key = Soft::new(3);
        let line = Line::parse(&seal(Version::V2, &key, &[9; 16]))
            .unwrap()
            .unwrap();
        let refusal = line.unwrap(&mut Away(key.public)).err().unwrap();
        assert_eq!(refusal, Refusal::Absent("no approver".to_owned()));
    }

    #[test]
    fn another_recipients_stanza_doesnt_match() {
        for version in VERSIONS {
            let line = Line::parse(&seal(version, &Soft::new(3), &[9; 16]))
                .unwrap()
                .unwrap();
            assert!(!line.matches(&Soft::new(4).compressed()));
        }
    }

    #[test]
    fn opens_the_stanzas_age_wrote() {
        // HPKE's AEAD checks the file key it opens, and so the label.
        for stanza in written_by_age() {
            let mut key = Soft::new(5);
            let line = Line::parse(&stanza).unwrap().unwrap();
            assert!(line.matches(&key.compressed()), "{}", stanza.tag);
            assert!(!line.matches(&Soft::new(4).compressed()), "{}", stanza.tag);
            line.unwrap(&mut key).unwrap();
        }
    }

    #[test]
    fn a_stanza_under_the_other_name_doesnt_match() {
        // Each version takes its own label and hash for the tag.
        for mut stanza in written_by_age() {
            stanza.tag = match stanza.tag.as_str() {
                "p256tagv2" => "p256tag",
                _ => "p256tagv2",
            }
            .to_owned();
            let line = Line::parse(&stanza).unwrap().unwrap();
            assert!(!line.matches(&Soft::new(5).compressed()), "{}", stanza.tag);
        }
    }

    #[test]
    fn the_tag_matches_the_specs_example() {
        // c2sp.org/age's example p256tagv2 stanza (C2SP pull request 402)
        // for its example recipient, whose private key isn't published.
        // v1.1.0's p256tag example is left out: age's own tag.Recipient.Tag
        // gives that enc another tag.
        let (_, recipient) =
            bech32::decode("age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e")
                .unwrap();
        let recipient: [u8; 33] = recipient.try_into().unwrap();
        let line = Line::parse(&stanza(
            "p256tagv2",
            "idJmVA",
            "BAoYvFAw3baxRfVmEsGXFQQDTWXQm+AoP36r8PPxWojy6MfRmVhDt8bnCCD7sq28S8RPaMzeILpNFwUHtjFygSo",
            "J5WmO5MSY55Y8xcdjcAwNlD1nKb/atUHmJhHLiJlzjE",
        ))
        .unwrap()
        .unwrap();
        assert!(line.matches(&recipient));
        assert!(!line.matches(&Soft::new(4).compressed()));
    }

    #[test]
    fn refuses_malformed_stanzas() {
        for version in VERSIONS {
            let changed = |change: fn(&mut Stanza)| {
                let mut stanza = seal(version, &Soft::new(3), &[9; 16]);
                change(&mut stanza);
                stanza
            };
            for stanza in [
                changed(|s| {
                    s.body.pop();
                }),
                changed(|s| s.body.push(0)),
                changed(|s| {
                    s.args.pop();
                }),
                changed(|s| s.args.push("AAAAAA".to_owned())),
                changed(|s| s.args[0] = BASE64_STANDARD_NO_PAD.encode([1, 2, 3])),
                changed(|s| s.args[0] = BASE64_STANDARD_NO_PAD.encode([1, 2, 3, 4, 5])),
                // Base64 that isn't canonical: padded, or with trailing bits.
                changed(|s| s.args[0] = "AAAAAA==".to_owned()),
                changed(|s| s.args[0] = "AAAAAB".to_owned()),
                changed(|s| s.args[1].push('=')),
                changed(|s| s.args[1] = BASE64_STANDARD_NO_PAD.encode([4; 64])),
                // 65 bytes, but not a point on the curve.
                changed(|s| s.args[1] = BASE64_STANDARD_NO_PAD.encode([4; 65])),
                changed(|s| s.args[1] = BASE64_STANDARD_NO_PAD.encode(Soft::new(4).compressed())),
            ] {
                let error = Line::parse(&stanza).unwrap().err();
                let expected = format!("invalid {} stanza", version.name());
                assert_eq!(
                    error.as_deref(),
                    Some(expected.as_str()),
                    "{:?}",
                    stanza.args
                );
            }
        }
        for name in ["X25519", "p256tagv3", "P256TAGV2", "mlkem768p256tagv2"] {
            let mut stanza = seal(Version::V2, &Soft::new(3), &[9; 16]);
            stanza.tag = name.to_owned();
            assert!(Line::parse(&stanza).is_none(), "{name}");
        }
    }
}
