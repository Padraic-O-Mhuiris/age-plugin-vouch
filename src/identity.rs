//! A vouch identity: its approvers' public keys and a TPM key that answers
//! to them. The TPM wraps the key's private part, so the identity holds no
//! secret while the TPM's state stays secret. Whoever extracts that state,
//! as fault injection has from AMD's firmware TPM (faulTPM), can unwrap the
//! key and decrypt offline, with no approval.
//!
//! Its bytes, version 2: 0x02, the number of approvers (1 to 8), each
//! approver's compressed SEC1 point (33 bytes), then the key's marshalled
//! TPMT_PUBLIC and its TPM2B_PRIVATE buffer, each after its length as a
//! big-endian u16.

use age_core::primitives::{bech32_decode, bech32_encode};
use bech32::Hrp;
use p256::elliptic_curve::sec1::ToSec1Point;
use ssh_key::{
    HashAlg, PublicKey,
    public::{EcdsaPublicKey, KeyData},
};
use tss_esapi::{
    structures::{Private, Public},
    traits::{Marshall, UnMarshall},
};

use crate::policy;

pub const PLUGIN_NAME: &str = "vouch";
pub const INVALID: &str = "invalid vouch identity";
pub const UNANSWERED: &str = "the TPM key doesn't answer to this identity's approvers";
/// TPM2_PolicyOR takes at most 8 branches.
pub const MAX_APPROVERS: usize = 8;
const IDENTITY_HRP: Hrp = Hrp::parse_unchecked("age-plugin-vouch-");
const RECIPIENT_HRP: Hrp = Hrp::parse_unchecked("age1tag");
const VERSION: u8 = 2;

#[derive(Debug)]
pub struct Identity {
    pub approvers: Vec<p256::PublicKey>,
    pub public: Public,
    pub private: Private,
    /// The TPM key's public point, uncompressed.
    pub point: [u8; 65],
}

impl Identity {
    /// The identity, if its key answers to its approvers alone: it must be
    /// the key vouchd makes for them, under their policy and with no
    /// userWithAuth, which would let the empty password use it. Only its
    /// point is its own.
    pub fn new(
        approvers: Vec<p256::PublicKey>,
        public: Public,
        private: Private,
    ) -> Result<Self, String> {
        if approvers.is_empty() || approvers.len() > MAX_APPROVERS {
            return Err(INVALID.to_owned());
        }
        let Public::Ecc { unique, .. } = &public else {
            return Err(UNANSWERED.to_owned());
        };
        if public != policy::key_template(&policy::of(&approvers)?, unique.clone())? {
            return Err(UNANSWERED.to_owned());
        }
        let mut point = [4; 65];
        point[1..33].copy_from_slice(&left_pad(unique.x())?);
        point[33..].copy_from_slice(&left_pad(unique.y())?);
        p256::PublicKey::from_sec1_bytes(&point).map_err(|_| INVALID)?;
        Ok(Self {
            approvers,
            public,
            private,
            point,
        })
    }

    /// The TPM key's public point, compressed.
    pub fn compressed(&self) -> [u8; 33] {
        let mut compressed = [0; 33];
        compressed[0] = 2 | (self.point[64] & 1);
        compressed[1..].copy_from_slice(&self.point[1..33]);
        compressed
    }

    /// The age1tag1 recipient that age encrypts to natively.
    pub fn recipient(&self) -> String {
        bech32_encode(RECIPIENT_HRP, &self.compressed())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let public = self
            .public
            .marshall()
            .map_err(|e| format!("can't encode the TPM key: {e}"))?;
        let mut bytes = vec![VERSION, self.approvers.len() as u8];
        for approver in &self.approvers {
            bytes.extend_from_slice(approver.to_sec1_point(true).as_bytes());
        }
        for field in [&public[..], self.private.as_bytes()] {
            let len = u16::try_from(field.len()).map_err(|_| "the TPM key is too large")?;
            bytes.extend_from_slice(&len.to_be_bytes());
            bytes.extend_from_slice(field);
        }
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let mut rest = bytes;
        if take(&mut rest, 1)? != [VERSION] {
            return Err(INVALID.to_owned());
        }
        let count = usize::from(take(&mut rest, 1)?[0]);
        let approvers = (0..count)
            .map(|_| {
                p256::PublicKey::from_sec1_bytes(take(&mut rest, 33)?)
                    .map_err(|_| INVALID.to_owned())
            })
            .collect::<Result<Vec<_>, String>>()?;
        let public = take_sized(&mut rest)?;
        let private = take_sized(&mut rest)?;
        if !rest.is_empty() {
            return Err(INVALID.to_owned());
        }
        let public = Public::unmarshall(public).map_err(|_| INVALID)?;
        let private = Private::from_bytes(private).map_err(|_| INVALID)?;
        Self::new(approvers, public, private)
    }

    /// The identity as age reads it: AGE-PLUGIN-VOUCH-1…
    pub fn encode(&self) -> Result<String, String> {
        Ok(bech32_encode(IDENTITY_HRP, &self.to_bytes()?).to_uppercase())
    }

    pub fn decode(s: &str) -> Result<Self, String> {
        let bytes = bech32_decode(
            s,
            |_| INVALID,
            |hrp| {
                hrp.as_str()
                    .eq_ignore_ascii_case(IDENTITY_HRP.as_str())
                    .then_some(())
                    .ok_or(INVALID)
            },
            |_, bytes| Ok(bytes.collect::<Vec<u8>>()),
        )?;
        Self::from_bytes(&bytes)
    }
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], String> {
    if rest.len() < n {
        return Err(INVALID.to_owned());
    }
    let (head, tail) = rest.split_at(n);
    *rest = tail;
    Ok(head)
}

fn take_sized<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], String> {
    let len = take(rest, 2)?;
    take(rest, usize::from(u16::from_be_bytes([len[0], len[1]])))
}

/// A TPM's coordinate, which may come without its leading zero bytes, as
/// 32 bytes.
pub fn left_pad(bytes: &[u8]) -> Result<[u8; 32], String> {
    if bytes.len() > 32 {
        return Err(INVALID.to_owned());
    }
    let mut padded = [0; 32];
    padded[32 - bytes.len()..].copy_from_slice(bytes);
    Ok(padded)
}

/// An approver's key in OpenSSH form, as an SSH agent lists it.
pub fn openssh(approver: &p256::PublicKey) -> PublicKey {
    let point = EcdsaPublicKey::from_sec1_bytes(approver.to_sec1_point(false).as_bytes())
        .expect("a P-256 point");
    PublicKey::new(KeyData::Ecdsa(point), "")
}

/// An approver's SHA256 fingerprint, as ssh-keygen -l shows it.
pub fn fingerprint(approver: &p256::PublicKey) -> String {
    openssh(approver).fingerprint(HashAlg::Sha256).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tss_esapi::{
        attributes::ObjectAttributes,
        interface_types::{algorithm::HashingAlgorithm, ecc::EccCurve},
        structures::{
            EccParameter, EccPoint, EccScheme, HashScheme, KeyDerivationFunctionScheme,
            PublicEccParameters, SymmetricDefinitionObject,
        },
    };

    fn point(seed: u8) -> p256::PublicKey {
        p256::SecretKey::from_slice(&[seed; 32])
            .unwrap()
            .public_key()
    }

    /// The key vouchd makes for these approvers, as the TPM gave point(9).
    fn key(approvers: &[p256::PublicKey]) -> Public {
        let key = point(9).to_sec1_point(false);
        let point = EccPoint::new(
            EccParameter::from_bytes(&key.as_bytes()[1..33]).unwrap(),
            EccParameter::from_bytes(&key.as_bytes()[33..]).unwrap(),
        );
        policy::key_template(&policy::of(approvers).unwrap(), point).unwrap()
    }

    fn private() -> Private {
        Private::from_bytes(&[7; 80]).unwrap()
    }

    fn identity(approvers: Vec<p256::PublicKey>) -> Result<Identity, String> {
        let public = key(&approvers);
        Identity::new(approvers, public, private())
    }

    /// The key for point(1), with one thing changed.
    fn altered(change: impl FnOnce(&mut Public)) -> Result<Identity, String> {
        let mut public = key(&[point(1)]);
        change(&mut public);
        Identity::new(vec![point(1)], public, private())
    }

    /// Identities that vouchd made on swtpm before the plugin checked
    /// keys: for point(1), and for point(1) and point(2).
    const MADE_FOR_1: &str = concat!(
        "AGE-PLUGIN-VOUCH-1QGQSYMLS8W2FYSWWRKKAGDGEU6TQUZ59KSDXNGZUX2QS823TEC2EFJSKQP",
        "UQQGCQPVQQYQ9JQQSXMTS5922NJ0HGG4XS5PDTZT5V205QTW5FGQANAMPH4Z7G8YY9MWQQZQQPJQ",
        "QTQQPSQYQQYRH62S3D7G9SD0H6TXGZ7XHJSDAR556URQ9AWNRD5K2VCRDSGLWKKQPQRHLCLV9N0C",
        "8NKKWSWL0AW3CR3N34KYASQ8QK40QU5YN98EV2CD4SQLSQYP9E54X0H9YSDLPK72YH2NWW2RP6MH",
        "6NZZG3UV48A2CLGUM6EJH2XQQSW0RQWYWUXPAS3TYT3APTNYZHYRVLA29FNLFH3PTLX9KQQH4V34",
        "8F5JHSPQ24DDLX96PRV5US6TWTT4SHD0SFCZM3JNF8L88R3T76TLE4R5Y52CJ4HS2HUX8FGPJ3M6",
        "TTY0TRQ7PNDCAMWDHHNY4MLM",
    );
    const MADE_FOR_1_2: &str = concat!(
        "AGE-PLUGIN-VOUCH-1QGPQYMLS8W2FYSWWRKKAGDGEU6TQUZ59KSDXNGZUX2QS823TEC2EFJSKQF",
        "2S73CSQ0EAL97RMAGX43UH7EEPLVDPLDAC7MUR6GJYNZN9EZ8ZGQRCQQ3SQZCQQGQTYQPQHN65AF",
        "L5XAYSV9D7D2CE3UYJ93P5Y7TX9TXL2M9G7W3AW07YPD5QQYQQRYQQKQQRQQGQQGZ55P2SRZ0L03",
        "YVXAUYFHXJLYSEYUYJ6LDR5H8MAJU83SM5Q7CZFSQZPNALF6TAYK24GE04QJWZPX7R2QWTYM24Q7",
        "YF6EPDSPD7KT69AR5XQPLQQGQFWYVVXHX67QA5VTJ44RN8KXL8FSEC4U9VA6R5Z6JCMZKAT28VSG",
        "QPPLLJQHUPEWJQQ4R2CSZUHY9FE8P3GCY5MVARMRHMZF3AAP3ZCL8LWP7YEGSQP8K6WG6VMTP6EE",
        "LJ3L3PEGM7C3XME8A2V4NE06G5U09RJZZ68XW0PDATWUAR94FRNT33HZ6E38WZ9HC7Y4M5XPRQQR",
        "W",
    );

    #[test]
    fn accepts_the_identities_vouchd_made() {
        for (identity, approvers, recipient) in [
            (
                MADE_FOR_1,
                vec![point(1)],
                "age1tag1q0h62s3d7g9sd0h6txgz7xhjsdar556urq9awnrd5k2vcrdsglwkkkcxgqr",
            ),
            (
                MADE_FOR_1_2,
                vec![point(1), point(2)],
                "age1tag1qf22q4gp38lhcjxrw7zymnf0jgvjwzfd0k36tna7ewrccd6q0vpyceeap9q",
            ),
        ] {
            let identity = Identity::decode(identity).unwrap();
            assert_eq!(identity.approvers, approvers);
            assert_eq!(identity.recipient(), recipient);
        }
    }

    #[test]
    fn refuses_a_key_under_other_approvers() {
        for (approvers, under) in [
            (vec![point(1)], vec![point(2)]),
            (vec![point(1), point(2)], vec![point(1)]),
            (vec![point(1), point(2)], vec![point(2), point(1)]),
        ] {
            let public = key(&under);
            let refused = Identity::new(approvers, public, private());
            assert_eq!(refused.unwrap_err(), UNANSWERED);
        }
    }

    #[test]
    fn refuses_a_key_the_empty_password_opens() {
        let refused = altered(|public| {
            let Public::Ecc {
                object_attributes, ..
            } = public
            else {
                unreachable!()
            };
            // TPMA_OBJECT's userWithAuth.
            *object_attributes = ObjectAttributes::from(u32::from(*object_attributes) | 1 << 6);
            assert!(object_attributes.user_with_auth());
        });
        assert_eq!(refused.unwrap_err(), UNANSWERED);
    }

    #[test]
    fn refuses_a_key_on_another_curve_or_name_algorithm() {
        let refused = altered(|public| {
            let Public::Ecc { parameters, .. } = public else {
                unreachable!()
            };
            *parameters = PublicEccParameters::new(
                SymmetricDefinitionObject::Null,
                EccScheme::EcDh(HashScheme::new(HashingAlgorithm::Sha256)),
                EccCurve::NistP384,
                KeyDerivationFunctionScheme::Null,
            );
        });
        assert_eq!(refused.unwrap_err(), UNANSWERED);
        let refused = altered(|public| {
            let Public::Ecc {
                name_hashing_algorithm,
                ..
            } = public
            else {
                unreachable!()
            };
            *name_hashing_algorithm = HashingAlgorithm::Sha384;
        });
        assert_eq!(refused.unwrap_err(), UNANSWERED);
    }

    #[test]
    fn round_trips() {
        let identity = identity(vec![point(1), point(2)]).unwrap();
        let encoded = identity.encode().unwrap();
        assert!(encoded.starts_with("AGE-PLUGIN-VOUCH-1"));
        let decoded = Identity::decode(&encoded).unwrap();
        assert_eq!(decoded.approvers, vec![point(1), point(2)]);
        assert_eq!(decoded.public, identity.public);
        assert_eq!(decoded.private, identity.private);
        assert_eq!(decoded.point, point(9).to_sec1_point(false).as_bytes());
        assert_eq!(
            decoded.compressed(),
            point(9).to_sec1_point(true).as_bytes()
        );
        assert_eq!(decoded.to_bytes().unwrap(), identity.to_bytes().unwrap());
    }

    #[test]
    fn refuses_no_approver_or_more_than_eight() {
        assert_eq!(identity(vec![]).unwrap_err(), INVALID);
        let nine = (1..=9).map(point).collect();
        assert_eq!(identity(nine).unwrap_err(), INVALID);
    }

    #[test]
    fn refuses_other_versions() {
        let mut bytes = identity(vec![point(1)]).unwrap().to_bytes().unwrap();
        bytes[0] = 1;
        assert_eq!(Identity::from_bytes(&bytes).unwrap_err(), INVALID);
    }

    #[test]
    fn refuses_short_buffers() {
        let bytes = identity(vec![point(1)]).unwrap().to_bytes().unwrap();
        for len in [0, 1, 2, 35, 36, bytes.len() - 1] {
            assert_eq!(Identity::from_bytes(&bytes[..len]).unwrap_err(), INVALID);
        }
    }

    #[test]
    fn refuses_a_count_beyond_its_approvers() {
        let mut bytes = identity(vec![point(1)]).unwrap().to_bytes().unwrap();
        bytes[1] = 2;
        assert_eq!(Identity::from_bytes(&bytes).unwrap_err(), INVALID);
    }

    #[test]
    fn refuses_trailing_bytes() {
        let mut bytes = identity(vec![point(1)]).unwrap().to_bytes().unwrap();
        bytes.push(0);
        assert_eq!(Identity::from_bytes(&bytes).unwrap_err(), INVALID);
    }

    #[test]
    fn refuses_other_plugins_identities() {
        let bytes = identity(vec![point(1)]).unwrap().to_bytes().unwrap();
        let other = bech32_encode(Hrp::parse_unchecked("age-plugin-tpm-"), &bytes).to_uppercase();
        assert_eq!(Identity::decode(&other).unwrap_err(), INVALID);
    }
}
