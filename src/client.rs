//! The plugin's side of vouchd's socket. vouchd does the TPM's part;
//! the plugin signs the approvals it asks for.

use std::{env, fs, io, os::unix::net::UnixStream, path::PathBuf, time::Duration};

use p256::elliptic_curve::sec1::ToSec1Point;
use tss_esapi::{
    structures::{Private, Public},
    traits::UnMarshall,
};
use vouch::{
    identity::Identity,
    proto::{self, MAX_WINDOW, Message, WINDOW_FILE},
};

use crate::tag::Refusal;

/// How long vouchd may take to answer, the approver's own prompt included.
const PATIENCE: Duration = Duration::from_secs(120);

fn connect() -> Result<UnixStream, String> {
    let path = env::var_os("VOUCH_SOCKET")
        .filter(|s| !s.is_empty())
        .map_or_else(|| PathBuf::from(proto::SOCKET), PathBuf::from);
    let stream = UnixStream::connect(&path)
        .map_err(|e| format!("can't reach vouchd at {}: {e}", path.display()))?;
    stream
        .set_read_timeout(Some(PATIENCE))
        .map_err(|e| e.to_string())?;
    Ok(stream)
}

fn broken(e: io::Error) -> String {
    format!("vouchd's socket: {e}")
}

/// The window vouchd was configured with, which the module writes to
/// WINDOW_FILE. No environment variable names another file: the
/// environment can name another socket too, whose listener this guards
/// against.
fn configured_window() -> Result<u32, String> {
    let text = fs::read_to_string(WINDOW_FILE)
        .map_err(|e| format!("can't read the approval window from {WINDOW_FILE}: {e}"))?;
    text.trim()
        .parse::<u32>()
        .ok()
        .filter(|window| *window <= MAX_WINDOW)
        .ok_or_else(|| format!("{WINDOW_FILE} holds no window of 0 to {MAX_WINDOW} seconds"))
}

/// Has vouchd make a key that these approvers' signatures open.
pub fn create(approvers: &[p256::PublicKey]) -> Result<(Public, Private), String> {
    let mut stream = connect()?;
    let approvers = approvers
        .iter()
        .map(|a| {
            a.to_sec1_point(true)
                .as_bytes()
                .try_into()
                .expect("a compressed point")
        })
        .collect();
    Message::Create { approvers }
        .write_to(&mut stream)
        .map_err(broken)?;
    match Message::read_from(&mut stream).map_err(broken)? {
        Message::Created { public, private } => Ok((
            Public::unmarshall(&public).map_err(|e| format!("vouchd's key: {e}"))?,
            Private::from_bytes(&private).map_err(|e| format!("vouchd's key: {e}"))?,
        )),
        Message::Error(message) => Err(message),
        _ => Err("vouchd answered out of turn".to_owned()),
    }
}

/// The shared point's x coordinate, and the approval's window in Unix
/// seconds. `asked` says whether this unwrap asked for the approval or
/// found it open.
pub struct Shared {
    pub x: [u8; 32],
    pub approved_at: i64,
    pub until: i64,
    pub asked: bool,
}

/// Has vouchd multiply the identity's key by `peer`, an uncompressed
/// point. `approve` answers a request to sign, with Signature, Absent,
/// Refused or Unsigned.
pub fn unwrap(
    identity: &Identity,
    peer: &[u8; 65],
    approve: &mut dyn FnMut(&[u8]) -> Message,
) -> Result<Shared, Refusal> {
    let failed = |e: String| Refusal::Failed(e);
    let mut stream = connect().map_err(failed)?;
    Message::Unwrap {
        identity: identity.to_bytes().map_err(failed)?,
        peer: *peer,
    }
    .write_to(&mut stream)
    .map_err(|e| failed(broken(e)))?;
    let mut asked = false;
    loop {
        match Message::read_from(&mut stream).map_err(|e| failed(broken(e)))? {
            Message::Shared {
                x,
                approved_at,
                until,
            } => {
                return Ok(Shared {
                    x,
                    approved_at,
                    until,
                    asked,
                });
            }
            Message::Sign { data } if !asked => {
                asked = true;
                let reply = match configured_window() {
                    Ok(window) if proto::is_approval(&data, window) => approve(&data),
                    Ok(window) => Message::Refused(format!(
                        "vouchd asked for a signature on something other than an approval \
                         for {window} seconds, the window {WINDOW_FILE} sets"
                    )),
                    Err(message) => Message::Refused(message),
                };
                // vouchd may have given up first, as when the approval
                // came after the window: its reason waits to be read.
                if let Err(e) = reply.write_to(&mut stream) {
                    return Err(failed(match Message::read_from(&mut stream) {
                        Ok(Message::Error(message)) => message,
                        _ => broken(e),
                    }));
                }
                match reply {
                    Message::Absent => {
                        return Err(Refusal::Absent(
                            "no approver in this login's SSH agent".to_owned(),
                        ));
                    }
                    Message::Refused(message) => return Err(failed(message)),
                    _ => {}
                }
            }
            Message::Error(message) => return Err(failed(message)),
            _ => return Err(failed("vouchd answered out of turn".to_owned())),
        }
    }
}
