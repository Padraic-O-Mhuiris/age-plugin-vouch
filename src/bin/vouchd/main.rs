//! vouchd: the TPM's side of age-plugin-vouch, for the one user its
//! systemd socket admits. It makes keys whose use needs an approver's
//! signature over the TPM's nonce, uses them once one has signed, and keeps
//! each approval open for a window, through the TPM's ticket.

mod tpm;

use std::{
    collections::HashMap,
    env,
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::net::{UnixListener, UnixStream},
    },
    process::{self, ExitCode},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tss_esapi::traits::Marshall;
use vouch::{
    identity::{Identity, MAX_APPROVERS, fingerprint},
    policy,
    proto::{self, MAX_WINDOW, Message},
};

use crate::tpm::{Result, Ticket, Tpm, approver_name};

/// How long a client may take to send its request.
const REQUEST: Duration = Duration::from_secs(10);
/// How long the approver may take to sign, its owner's approval included, at most:
/// within a window, the TPM refuses a signature that comes after it.
const PATIENCE: Duration = Duration::from_secs(120);

/// An approval the TPM keeps open, and when it was asked for and closes.
struct Open {
    ticket: Ticket,
    approved_at: SystemTime,
    until: SystemTime,
}

struct Service {
    window: u32,
    /// By approver name: an approval opens every key of its approver.
    open: HashMap<Vec<u8>, Open>,
}

fn unix(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The stream, read by a deadline however slowly the peer sends.
struct ByDeadline<'a>(&'a mut UnixStream, Instant);

impl Read for ByDeadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.1.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.0.set_read_timeout(Some(left))?;
        self.0.read(buf)
    }
}

fn read_by(stream: &mut UnixStream, deadline: Instant) -> Result<Message> {
    Message::read_from(&mut ByDeadline(stream, deadline)).map_err(|e| e.to_string())
}

fn clock(time: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(time)
        .format("%H:%M:%S")
        .to_string()
}

/// The peer's uid and pid, for the journal.
fn peer(stream: &UnixStream) -> String {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED fills a ucred of the length given.
    let ok = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    } == 0;
    if ok {
        format!("uid {} pid {}", cred.uid, cred.pid)
    } else {
        "an unknown peer".to_owned()
    }
}

impl Service {
    fn serve(&mut self, mut stream: UnixStream) -> Result<()> {
        let who = peer(&stream);
        let answer = match read_by(&mut stream, Instant::now() + REQUEST)? {
            Message::Create { approvers } => Some(self.create(&approvers, &who)),
            Message::Unwrap { identity, peer } => {
                self.unwrap(&mut stream, &identity, &peer, &who).transpose()
            }
            _ => Some(Err("a request out of turn".to_owned())),
        };
        let answer = match answer {
            None => return Ok(()),
            Some(Ok(answer)) => answer,
            Some(Err(e)) => {
                eprintln!("refused {who}: {e}");
                Message::Error(e)
            }
        };
        answer.write_to(&mut stream).map_err(|e| e.to_string())
    }

    fn create(&mut self, approvers: &[[u8; 33]], who: &str) -> Result<Message> {
        if approvers.len() > MAX_APPROVERS {
            return Err(format!("at most {MAX_APPROVERS} approvers"));
        }
        let approvers = approvers
            .iter()
            .map(|a| p256::PublicKey::from_sec1_bytes(a).map_err(|_| "an invalid approver"))
            .collect::<Result<Vec<_>, _>>()?;
        let (public, private) = Tpm::open()?.create(&approvers)?;
        let names: Vec<_> = approvers.iter().map(fingerprint).collect();
        eprintln!("made a key for {who}, approved by {}", names.join(", "));
        Ok(Message::Created {
            public: public
                .marshall()
                .map_err(|e| format!("can't encode the key: {e}"))?,
            private: private.as_bytes().to_vec(),
        })
    }

    /// Shared, or None when the client found no approver or its approver
    /// refused, which the client already knows.
    fn unwrap(
        &mut self,
        stream: &mut UnixStream,
        identity: &[u8],
        peer: &[u8; 65],
        who: &str,
    ) -> Result<Option<Message>> {
        let identity = Identity::from_bytes(identity)?;
        let mut tpm = Tpm::open()?;
        let key = tpm.load(&identity)?;
        let names = identity
            .approvers
            .iter()
            .map(approver_name)
            .collect::<Result<Vec<_>>>()?;
        let branches: Vec<_> = names
            .iter()
            .map(|name| policy::signed(name.value()))
            .collect();

        // The TPM decides whether an approval is still open: it refuses a
        // ticket past its timeout, which is then dropped.
        for (index, name) in names.iter().enumerate() {
            let Some(open) = self.open.get(name.value()) else {
                continue;
            };
            let (session, policy) = tpm.session()?;
            match tpm.reuse(policy, &open.ticket, name) {
                Ok(()) => {
                    tpm.or(policy, &branches)?;
                    let x = tpm.ecdh(session, key, peer)?;
                    eprintln!(
                        "used {}'s approval from {} for {who}",
                        fingerprint(&identity.approvers[index]),
                        clock(open.approved_at)
                    );
                    return Ok(Some(Message::Shared {
                        x,
                        approved_at: unix(open.approved_at),
                        until: unix(open.until),
                    }));
                }
                Err(e) => {
                    eprintln!("asking again: {e}");
                    self.open.remove(name.value());
                    tpm.flush(session);
                }
            }
        }

        let approved_at = SystemTime::now();
        let deadline = Instant::now()
            + match self.window {
                0 => PATIENCE,
                window => PATIENCE.min(Duration::from_secs(window.into())),
            };
        let (session, policy) = tpm.session()?;
        let nonce = tpm.nonce(session)?;
        Message::Sign {
            data: proto::approval_data(nonce.as_bytes(), self.window),
        }
        .write_to(stream)
        .map_err(|e| e.to_string())?;
        match read_by(stream, deadline).map_err(|e| format!("no approval in time: {e}"))? {
            Message::Signature { approver, r, s } => {
                let index = usize::from(approver);
                let (approver, name) = identity
                    .approvers
                    .get(index)
                    .zip(names.get(index))
                    .ok_or("no such approver")?;
                let handle = tpm.load_approver(approver)?;
                let ticket = tpm.approve(policy, handle, nonce, self.window, &r, &s)?;
                tpm.or(policy, &branches)?;
                let x = tpm.ecdh(session, key, peer)?;
                let until = approved_at + Duration::from_secs(self.window.into());
                eprintln!(
                    "{} approved {who}, open for {} s",
                    fingerprint(approver),
                    self.window
                );
                if self.window > 0 {
                    self.open.insert(
                        name.value().to_vec(),
                        Open {
                            ticket,
                            approved_at,
                            until,
                        },
                    );
                }
                Ok(Some(Message::Shared {
                    x,
                    approved_at: unix(approved_at),
                    until: unix(until),
                }))
            }
            // For the tests: the TPM must refuse the key.
            Message::Unsigned => {
                let x = tpm.ecdh(session, key, peer)?;
                eprintln!("the TPM used a key for {who} with no approval");
                Ok(Some(Message::Shared {
                    x,
                    approved_at: unix(approved_at),
                    until: unix(approved_at),
                }))
            }
            Message::Absent => {
                eprintln!("no approver for {who}");
                Ok(None)
            }
            Message::Refused(message) => {
                eprintln!("not approved for {who}: {message}");
                Ok(None)
            }
            _ => Err("an answer out of turn".to_owned()),
        }
    }
}

/// The listening socket systemd passes, as fd 3.
fn listener() -> Result<UnixListener> {
    let ours = env::var("LISTEN_PID")
        .ok()
        .and_then(|p| p.parse::<u32>().ok())
        == Some(process::id());
    if !ours || env::var("LISTEN_FDS").as_deref() != Ok("1") {
        return Err("vouchd runs from its systemd socket, which passes it one listener".to_owned());
    }
    // SAFETY: systemd passed fd 3, a listening Unix socket, to this process.
    Ok(unsafe { UnixListener::from_raw_fd(3) })
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let window = match &args[..] {
        [] => 60,
        [flag, seconds] if flag == "--window" => match seconds.parse::<u32>() {
            Ok(window) if window <= MAX_WINDOW => window,
            _ => {
                eprintln!("vouchd: --window takes 0 to {MAX_WINDOW} seconds");
                return ExitCode::from(2);
            }
        },
        _ => {
            eprintln!("usage: vouchd [--window SECONDS]");
            return ExitCode::from(2);
        }
    };
    let listener = match listener() {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("vouchd: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut service = Service {
        window,
        open: HashMap::new(),
    };
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if let Err(e) = service.serve(stream) {
                    eprintln!("{e}");
                }
            }
            Err(e) => eprintln!("accept: {e}"),
        }
    }
    ExitCode::SUCCESS
}
