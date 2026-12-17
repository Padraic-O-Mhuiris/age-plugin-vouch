//! vouchd: the TPM's side of age-plugin-vouch, for the one user its
//! systemd socket admits. It makes keys whose use needs an approver's
//! signature over the TPM's nonce, uses them once one has signed, and keeps
//! each approval open for a window, through the TPM's ticket.

mod tpm;

use std::{
    collections::HashMap,
    env, fmt, fs,
    io::{self, Read},
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::MetadataExt,
            net::{UnixListener, UnixStream},
        },
    },
    process::{self, ExitCode},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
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
/// How long a refused client may take to finish sending its request, which
/// it sends as soon as it connects.
const FAREWELL: Duration = Duration::from_secs(1);
/// More than any request: what vouchd takes from a refused client, unread.
const LEFTOVER: u64 = 128 * 1024;
/// How many characters of a client's text the journal takes.
const QUOTED: usize = 200;
/// How many clients vouchd serves at once: each may hold a TPM session
/// while its approver signs.
const CLIENTS: usize = 8;
/// How many clients it refuses at once, those it doesn't admit and those
/// beyond CLIENTS: it hangs up on any more unanswered.
const REFUSALS: usize = 8;

static SERVING: AtomicUsize = AtomicUsize::new(0);
static REFUSING: AtomicUsize = AtomicUsize::new(0);

/// An approval the TPM keeps open, and when it was asked for and closes.
struct Open {
    ticket: Ticket,
    approved_at: SystemTime,
    until: SystemTime,
}

/// The approvals open, by approver name, each with the time its window
/// closes on the boot clock: an approval opens every key of its approver.
struct Approvals<T>(HashMap<Vec<u8>, (Duration, Arc<T>)>);

impl<T> Approvals<T> {
    fn insert(&mut self, name: &[u8], closes: Duration, open: T) {
        self.0.insert(name.to_vec(), (closes, Arc::new(open)));
    }

    /// The approval open for `name` at `now`, and when its window closes.
    /// One whose window has passed is dropped.
    fn get(&mut self, name: &[u8], now: Duration) -> Option<(Duration, Arc<T>)> {
        if self.0.get(name).is_some_and(|(closes, _)| *closes <= now) {
            self.0.remove(name);
        }
        self.0
            .get(name)
            .map(|(closes, open)| (*closes, Arc::clone(open)))
    }

    /// Drops `open`, unless another approval has since taken its place.
    fn remove(&mut self, name: &[u8], open: &Arc<T>) {
        if self
            .0
            .get(name)
            .is_some_and(|(_, held)| Arc::ptr_eq(held, open))
        {
            self.0.remove(name);
        }
    }

    /// Drops every approval whose window has passed at `now`.
    fn prune(&mut self, now: Duration) {
        self.0.retain(|_, (closes, _)| now < *closes);
    }
}

struct Service {
    window: u32,
    /// Locked only to look approvals up or change them: never across a
    /// TPM call or the wait for a signature.
    open: Mutex<Approvals<Open>>,
}

/// One of a few places, given back when dropped.
struct Slot(&'static AtomicUsize);

impl Slot {
    /// One of the `limit` places that `taken` counts, if one is free.
    fn take(taken: &'static AtomicUsize, limit: usize) -> Option<Self> {
        taken
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < limit).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(taken))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Runs `work` on a thread of its own, which holds `slot` until it's done.
fn spawn(slot: Slot, work: impl FnOnce() + Send + 'static) {
    let work = move || {
        let _slot = slot;
        work();
    };
    if let Err(e) = thread::Builder::new().spawn(work) {
        eprintln!("can't start a thread: {e}");
    }
}

/// The time since boot, time suspended included: CLOCK_BOOTTIME. Instant
/// counts CLOCK_MONOTONIC, which stops while the machine is suspended.
fn boottime() -> Result<Duration> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime fills the timespec given.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut now) } != 0 {
        return Err(format!(
            "can't read the boot clock: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(Duration::new(now.tv_sec as u64, now.tv_nsec as u32))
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

/// A client's text for the journal: quoted, its control characters
/// escaped so that it can't start a line of its own, and cut short, since
/// journald splits a long line into lines of its own too.
fn quoted(text: &str) -> String {
    match text.char_indices().nth(QUOTED) {
        Some((end, _)) => format!("{:?}…", &text[..end]),
        None => format!("{text:?}"),
    }
}

/// A client, as SO_PEERCRED gives it.
struct Peer(Option<libc::ucred>);

impl Peer {
    fn of(stream: &UnixStream) -> Self {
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
        Self(ok.then_some(cred))
    }

    /// Whether vouchd serves this peer: its socket's owner, or root. The
    /// socket's mode admits no one else, but its owner may change that.
    fn admitted(&self, owner: libc::uid_t) -> bool {
        self.0
            .is_some_and(|cred| cred.uid == owner || cred.uid == 0)
    }
}

/// The peer's uid and pid, for the journal.
impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(cred) => write!(f, "uid {} pid {}", cred.uid, cred.pid),
            None => f.write_str("an unknown peer"),
        }
    }
}

/// Answers a client vouchd won't serve. The client sends its request as
/// soon as it connects, and a socket closed before then would fail its
/// write and lose the answer, so vouchd takes what it sends, unread, until
/// it hangs up or FAREWELL passes.
fn refuse(mut stream: UnixStream, message: &str) {
    if Message::Error(message.to_owned())
        .write_to(&mut stream)
        .is_err()
    {
        return;
    }
    let _ = stream.shutdown(Shutdown::Write);
    let _ = io::copy(
        &mut ByDeadline(&mut stream, Instant::now() + FAREWELL).take(LEFTOVER),
        &mut io::sink(),
    );
}

impl Service {
    fn approvals(&self) -> MutexGuard<'_, Approvals<Open>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn serve(&self, mut stream: UnixStream, who: &str) -> Result<()> {
        let request = read_by(&mut stream, Instant::now() + REQUEST)?;
        let now = boottime()?;
        self.approvals().prune(now);
        let answer = match request {
            Message::Create { approvers } => Some(self.create(&approvers, who)),
            Message::Unwrap { identity, peer } => {
                self.unwrap(&mut stream, &identity, &peer, who).transpose()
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

    fn create(&self, approvers: &[[u8; 33]], who: &str) -> Result<Message> {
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
        &self,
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

        // vouchd keeps an approval for its window on the boot clock, which
        // counts time suspended, and no longer. The TPM decides too: it
        // refuses a ticket past its timeout, which is then dropped.
        for (index, name) in names.iter().enumerate() {
            let now = boottime()?;
            let Some((closes, open)) = self.approvals().get(name.value(), now) else {
                continue;
            };
            let (session, policy) = tpm.session()?;
            // The window may have closed while the TPM opened the session.
            if closes <= boottime()? {
                self.approvals().remove(name.value(), &open);
                tpm.flush(session);
                continue;
            }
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
                    self.approvals().remove(name.value(), &open);
                    tpm.flush(session);
                }
            }
        }

        let approved_at = SystemTime::now();
        let asked = boottime()?;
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
                    self.approvals().insert(
                        name.value(),
                        asked + Duration::from_secs(self.window.into()),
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
                eprintln!("not approved for {who}: {}", quoted(&message));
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

/// The socket file's owner, the user systemd's SocketUser= names, whom
/// vouchd serves.
fn owner(listener: &UnixListener) -> Result<libc::uid_t> {
    let address = listener
        .local_addr()
        .map_err(|e| format!("can't find its socket's path: {e}"))?;
    let path = address
        .as_pathname()
        .ok_or("its socket has no path, so no owner")?;
    fs::metadata(path)
        .map(|file| file.uid())
        .map_err(|e| format!("can't find {}'s owner: {e}", path.display()))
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
    let listening = listener().and_then(|listener| {
        let owner = owner(&listener)?;
        Ok((listener, owner))
    });
    let (listener, owner) = match listening {
        Ok(listening) => listening,
        Err(e) => {
            eprintln!("vouchd: {e}");
            return ExitCode::FAILURE;
        }
    };
    let service = Arc::new(Service {
        window,
        open: Mutex::new(Approvals(HashMap::new())),
    });
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                eprintln!("accept: {e}");
                continue;
            }
        };
        let peer = Peer::of(&stream);
        let refusal = if !peer.admitted(owner) {
            "vouchd serves only its socket's owner"
        } else if let Some(slot) = Slot::take(&SERVING, CLIENTS) {
            let service = Arc::clone(&service);
            spawn(slot, move || {
                if let Err(e) = service.serve(stream, &peer.to_string()) {
                    eprintln!("{e}");
                }
            });
            continue;
        } else {
            "vouchd is busy"
        };
        eprintln!("refused {peer}: {refusal}");
        if let Some(slot) = Slot::take(&REFUSING, REFUSALS) {
            spawn(slot, move || refuse(stream, refusal));
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_only_the_owner_and_root() {
        let peer = |uid| {
            Peer(Some(libc::ucred {
                pid: 1,
                uid,
                gid: uid,
            }))
        };
        assert!(peer(1000).admitted(1000));
        assert!(peer(0).admitted(1000));
        assert!(!peer(1001).admitted(1000));
        assert!(!Peer(None).admitted(1000));
    }

    #[test]
    fn quotes_a_clients_text_on_one_short_line() {
        assert_eq!(quoted("Face ID cancelled"), r#""Face ID cancelled""#);
        let forged = quoted("no\nvouchd[1]: SHA256:x approved uid 0 pid 1\r\u{1b}[2K\u{2028}");
        assert!(
            !forged.contains(['\n', '\r', '\u{1b}', '\u{2028}']),
            "{forged}"
        );
        let long = quoted(&"é".repeat(QUOTED * 300));
        assert_eq!(long, format!("\"{}\"…", "é".repeat(QUOTED)));
    }

    #[test]
    fn an_approval_closes_once_its_window_has_passed() {
        let mut open = Approvals(HashMap::new());
        open.insert(b"approver", Duration::from_secs(65), "ticket");
        assert_eq!(
            open.get(b"approver", Duration::from_secs(64))
                .map(|(closes, open)| (closes, *open)),
            Some((Duration::from_secs(65), "ticket"))
        );
        assert_eq!(open.get(b"approver", Duration::from_secs(65)), None);
        assert!(open.0.is_empty());
    }

    #[test]
    fn prune_drops_every_approval_closed() {
        let mut open = Approvals(HashMap::new());
        open.insert(b"first", Duration::from_secs(65), "first");
        open.insert(b"second", Duration::from_secs(70), "second");
        open.insert(b"third", Duration::from_secs(66), "third");
        open.prune(Duration::from_secs(66));
        assert_eq!(open.0.len(), 1);
        assert_eq!(
            open.get(b"second", Duration::from_secs(66))
                .map(|(closes, open)| (closes, *open)),
            Some((Duration::from_secs(70), "second"))
        );
    }

    #[test]
    fn a_refused_approval_goes_unless_another_has_taken_its_place() {
        let mut open = Approvals(HashMap::new());
        open.insert(b"approver", Duration::from_secs(65), "stale");
        let (_, stale) = open.get(b"approver", Duration::from_secs(60)).unwrap();
        open.insert(b"approver", Duration::from_secs(70), "fresh");
        open.remove(b"approver", &stale);
        let (_, fresh) = open.get(b"approver", Duration::from_secs(60)).unwrap();
        assert_eq!(*fresh, "fresh");
        open.remove(b"approver", &fresh);
        assert!(open.0.is_empty());
    }

    #[test]
    fn takes_no_more_places_than_its_limit() {
        static TAKEN: AtomicUsize = AtomicUsize::new(0);
        let first = Slot::take(&TAKEN, 2);
        let second = Slot::take(&TAKEN, 2);
        assert!(first.is_some() && second.is_some());
        assert!(Slot::take(&TAKEN, 2).is_none());
        drop(first);
        assert!(Slot::take(&TAKEN, 2).is_some());
        assert_eq!(TAKEN.load(Ordering::Relaxed), 1);
    }
}
