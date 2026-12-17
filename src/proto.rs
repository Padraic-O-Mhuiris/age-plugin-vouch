//! What age-plugin-vouch and vouchd say over vouchd's Unix socket.
//!
//! A frame is a type byte, the payload's length as a big-endian u32, then
//! the payload: fields, each after its length as a big-endian u32.
//!
//! A client sends Create or Unwrap. To Unwrap, vouchd answers Shared from
//! an approval still open, or sends Sign, which the client answers with
//! Signature, Absent, Refused or Unsigned; vouchd then answers Shared or
//! Error, or nothing after Absent or Refused.

use std::io::{self, Read, Write};

/// Where systemd puts vouchd's socket, unless VOUCH_SOCKET names another.
pub const SOCKET: &str = "/run/vouchd.sock";
const MAX_FRAME: usize = 64 * 1024;
/// The longest window the client signs for: an hour.
pub const MAX_WINDOW: u32 = 3600;
/// Where the NixOS module writes vouchd's window, root's file and readable
/// by every user: the only window the client signs an approval for.
pub const WINDOW_FILE: &str = "/etc/vouch/window";

#[derive(Debug, PartialEq, Eq)]
pub enum Message {
    /// Make a key that these approvers' signatures open (compressed points).
    Create {
        approvers: Vec<[u8; 33]>,
    },
    /// The x coordinate of this identity's key times `peer`.
    Unwrap {
        identity: Vec<u8>,
        peer: [u8; 65],
    },
    /// The approval: ECDSA P-256 with SHA-256 over Sign's data.
    Signature {
        approver: u8,
        r: [u8; 32],
        s: [u8; 32],
    },
    /// No approver can be asked, so this identity steps aside.
    Absent,
    /// The approver was asked and didn't sign.
    Refused(String),
    /// For tests: no signature, to show the TPM refusing the key.
    Unsigned,
    Created {
        public: Vec<u8>,
        private: Vec<u8>,
    },
    /// Data for an approver to sign: the session's nonce, then the
    /// expiration, a negative big-endian INT32 in seconds, or 0.
    Sign {
        data: Vec<u8>,
    },
    /// The shared point's x coordinate, and the approval's window, in Unix
    /// seconds: when it was asked for and when it closes.
    Shared {
        x: [u8; 32],
        approved_at: i64,
        until: i64,
    },
    Error(String),
}

const CREATE: u8 = 1;
const UNWRAP: u8 = 2;
const SIGNATURE: u8 = 3;
const ABSENT: u8 = 4;
const REFUSED: u8 = 5;
const UNSIGNED: u8 = 6;
const CREATED: u8 = 0x81;
const SIGN: u8 = 0x82;
const SHARED: u8 = 0x83;
const ERROR: u8 = 0x84;

impl Message {
    pub fn write_to(&self, w: &mut impl Write) -> io::Result<()> {
        let (kind, fields): (u8, Vec<Vec<u8>>) = match self {
            Self::Create { approvers } => (CREATE, approvers.iter().map(|a| a.to_vec()).collect()),
            Self::Unwrap { identity, peer } => (UNWRAP, vec![identity.clone(), peer.to_vec()]),
            Self::Signature { approver, r, s } => {
                (SIGNATURE, vec![vec![*approver], r.to_vec(), s.to_vec()])
            }
            Self::Absent => (ABSENT, vec![]),
            Self::Refused(message) => (REFUSED, vec![message.clone().into_bytes()]),
            Self::Unsigned => (UNSIGNED, vec![]),
            Self::Created { public, private } => (CREATED, vec![public.clone(), private.clone()]),
            Self::Sign { data } => (SIGN, vec![data.clone()]),
            Self::Shared {
                x,
                approved_at,
                until,
            } => (
                SHARED,
                vec![
                    x.to_vec(),
                    approved_at.to_be_bytes().to_vec(),
                    until.to_be_bytes().to_vec(),
                ],
            ),
            Self::Error(message) => (ERROR, vec![message.clone().into_bytes()]),
        };
        let mut frame = vec![kind, 0, 0, 0, 0];
        for field in &fields {
            frame.extend_from_slice(&(field.len() as u32).to_be_bytes());
            frame.extend_from_slice(field);
        }
        let len = (frame.len() - 5) as u32;
        frame[1..5].copy_from_slice(&len.to_be_bytes());
        w.write_all(&frame)?;
        w.flush()
    }

    pub fn read_from(r: &mut impl Read) -> io::Result<Self> {
        let mut head = [0; 5];
        r.read_exact(&mut head)?;
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if len > MAX_FRAME {
            return Err(invalid("frame too large"));
        }
        let mut payload = vec![0; len];
        r.read_exact(&mut payload)?;
        let mut fields = Vec::new();
        let mut rest = &payload[..];
        while !rest.is_empty() {
            if rest.len() < 4 {
                return Err(invalid("truncated field"));
            }
            let n = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            if rest.len() - 4 < n {
                return Err(invalid("truncated field"));
            }
            fields.push(rest[4..4 + n].to_vec());
            rest = &rest[4 + n..];
        }
        Ok(match (head[0], &fields[..]) {
            (CREATE, approvers) if !approvers.is_empty() => Self::Create {
                approvers: approvers
                    .iter()
                    .map(|a| fixed(a))
                    .collect::<io::Result<_>>()?,
            },
            (UNWRAP, [identity, peer]) => Self::Unwrap {
                identity: identity.clone(),
                peer: fixed(peer)?,
            },
            (SIGNATURE, [approver, r, s]) if approver.len() == 1 => Self::Signature {
                approver: approver[0],
                r: fixed(r)?,
                s: fixed(s)?,
            },
            (ABSENT, []) => Self::Absent,
            (REFUSED, [message]) => Self::Refused(text(message)?),
            (UNSIGNED, []) => Self::Unsigned,
            (CREATED, [public, private]) => Self::Created {
                public: public.clone(),
                private: private.clone(),
            },
            (SIGN, [data]) => Self::Sign { data: data.clone() },
            (SHARED, [x, approved_at, until]) => Self::Shared {
                x: fixed(x)?,
                approved_at: i64::from_be_bytes(fixed(approved_at)?),
                until: i64::from_be_bytes(fixed(until)?),
            },
            (ERROR, [message]) => Self::Error(text(message)?),
            _ => return Err(invalid("unexpected message")),
        })
    }
}

fn fixed<const N: usize>(field: &[u8]) -> io::Result<[u8; N]> {
    field
        .try_into()
        .map_err(|_| invalid("field of the wrong size"))
}

fn text(field: &[u8]) -> io::Result<String> {
    String::from_utf8(field.to_vec()).map_err(|_| invalid("text that isn't UTF-8"))
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("vouch protocol: {what}"),
    )
}

/// What an approver signs for TPM2_PolicySigned: the session's nonce, then
/// the expiration, negative so that the TPM returns a ticket. cpHashA and
/// policyRef are empty.
pub fn approval_data(nonce: &[u8], window: u32) -> Vec<u8> {
    let mut data = nonce.to_vec();
    data.extend_from_slice(&(-(window as i32)).to_be_bytes());
    data
}

/// Whether `data` is an approval for `window` seconds and nothing else: a
/// 32-byte nonce, the size vouchd's SHA-256 sessions give, then the
/// expiration -window, for a window of at most MAX_WINDOW. The approver's
/// key also logs in over SSH and could sign for ssh-keygen -Y, so it
/// mustn't sign what vouchd could pass off as anything else: those blobs
/// are 61 bytes or more, an approval 36. The window must be the one vouchd
/// was configured with, so that whoever answers on the socket can't have
/// an approval that lasts longer.
pub fn is_approval(data: &[u8], window: u32) -> bool {
    let Some((nonce, expiration)) = data.split_last_chunk::<4>() else {
        return false;
    };
    window <= MAX_WINDOW && nonce.len() == 32 && i32::from_be_bytes(*expiration) == -(window as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(message: Message) {
        let mut wire = Vec::new();
        message.write_to(&mut wire).unwrap();
        assert_eq!(Message::read_from(&mut &wire[..]).unwrap(), message);
    }

    #[test]
    fn every_message_round_trips() {
        round_trip(Message::Create {
            approvers: vec![[2; 33], [3; 33]],
        });
        round_trip(Message::Unwrap {
            identity: vec![1, 2, 3],
            peer: [4; 65],
        });
        round_trip(Message::Signature {
            approver: 1,
            r: [5; 32],
            s: [6; 32],
        });
        round_trip(Message::Absent);
        round_trip(Message::Refused("Face ID cancelled".to_owned()));
        round_trip(Message::Unsigned);
        round_trip(Message::Created {
            public: vec![7; 90],
            private: vec![8; 120],
        });
        round_trip(Message::Sign {
            data: approval_data(&[9; 32], 60),
        });
        round_trip(Message::Shared {
            x: [10; 32],
            approved_at: 1_797_000_000,
            until: 1_797_000_060,
        });
        round_trip(Message::Error("the TPM refused".to_owned()));
    }

    #[test]
    fn refuses_frames_out_of_shape() {
        let frame = |kind: u8, fields: &[&[u8]]| {
            let mut payload = Vec::new();
            for field in fields {
                payload.extend_from_slice(&(field.len() as u32).to_be_bytes());
                payload.extend_from_slice(field);
            }
            let mut frame = vec![kind];
            frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            frame.extend_from_slice(&payload);
            frame
        };
        let mut too_large = vec![SIGN];
        too_large.extend_from_slice(&(MAX_FRAME as u32 + 1).to_be_bytes());
        let mut truncated = frame(SIGN, &[&[1; 8]]);
        truncated[8] = 9;
        for wire in [
            too_large,
            truncated,
            frame(UNWRAP, &[&[1], &[4; 64]]),
            frame(ABSENT, &[&[0]]),
            frame(CREATE, &[]),
            frame(REFUSED, &[&[0xff]]),
            frame(0x7f, &[]),
        ] {
            assert!(Message::read_from(&mut &wire[..]).is_err());
        }
    }

    #[test]
    fn the_approval_vouchd_sends_is_one() {
        assert!(is_approval(&approval_data(&[1; 32], 60), 60));
        assert!(is_approval(&approval_data(&[1; 32], 0), 0));
        assert!(is_approval(
            &approval_data(&[1; 32], MAX_WINDOW),
            MAX_WINDOW
        ));
    }

    #[test]
    fn refuses_an_approval_for_another_window() {
        for (asked, configured) in [(61, 60), (MAX_WINDOW, 60), (59, 60), (0, 60), (1, 0)] {
            assert!(!is_approval(&approval_data(&[1; 32], asked), configured));
        }
    }

    #[test]
    fn refuses_a_window_over_an_hour() {
        for window in [MAX_WINDOW + 1, u32::MAX] {
            assert!(!is_approval(&approval_data(&[1; 32], window), window));
        }
    }

    #[test]
    fn refuses_to_sign_anything_else() {
        let mut positive = [1; 32].to_vec();
        positive.extend_from_slice(&60i32.to_be_bytes());
        // The start of an SSH userauth request: the session ID's length,
        // then the session ID.
        let mut userauth = 32u32.to_be_bytes().to_vec();
        userauth.extend_from_slice(&[1; 32]);
        userauth.push(50);
        userauth.extend_from_slice(b"\0\0\0\x05alice\0\0\0\x0essh-connection");
        // What ssh-keygen -Y sign signs for namespace git: the magic, then
        // strings for the namespace, a reserved field, the hash algorithm
        // and a message hash, here one ending in a valid expiration.
        let mut sshsig = b"SSHSIG\0\0\0\x03git\0\0\0\0\0\0\0\x06sha256\0\0\0\x20".to_vec();
        sshsig.extend_from_slice(&[1; 28]);
        sshsig.extend_from_slice(&(-60i32).to_be_bytes());
        for data in [
            positive,
            approval_data(&[1; 32], MAX_WINDOW + 1),
            approval_data(&[1; 31], 60),
            approval_data(&[1; 33], 60),
            approval_data(&[1; 64], 60),
            userauth,
            sshsig,
            vec![1, 2, 3],
        ] {
            assert!(!is_approval(&data, 60));
        }
    }
}
