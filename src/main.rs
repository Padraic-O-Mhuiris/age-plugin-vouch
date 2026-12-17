//! age-plugin-vouch: an age identity whose key the TPM uses only once one
//! of its approvers, an SSH agent key, has signed the TPM's nonce. vouchd
//! does the TPM's part.

mod approval;
mod client;
mod plugin;
mod tag;

use std::{
    convert::Infallible,
    env,
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
};

use ssh_key::public::{EcdsaPublicKey, KeyData};
use vouch::identity::{Identity, MAX_APPROVERS, fingerprint};

type Result<T, E = String> = std::result::Result<T, E>;

const USAGE: &str = "\
Usage:
  age-plugin-vouch --generate --approver FILE... [-o OUTPUT]
  age-plugin-vouch -y [INPUT]

Options:
  --generate         Have vouchd make a TPM key that decrypts only once an
                     approver has signed, and print its identity and
                     recipient.
  --approver FILE    An approver's SSH public key, ecdsa-sha2-nistp256: up to
                     8, each given with its own --approver.
  -o, --output FILE  Write the identity to FILE, which must not exist.
  -y, --convert      Print the recipient of each identity in INPUT, or stdin.
  -h, --help         Print this help.
  --version          Print the version.

Encrypt to the age1tag1 recipient with age itself. age runs this plugin to
decrypt with an AGE-PLUGIN-VOUCH-1 identity, which needs an approver's key
in the SSH agent that SSH_AUTH_SOCK names, or an approval still open.
";

struct Handler;

impl age_plugin::PluginHandler for Handler {
    type RecipientV1 = Infallible;
    type IdentityV1 = plugin::Plugin;

    fn recipient_v1(self) -> io::Result<Infallible> {
        Err(io::Error::other(
            "vouch has no recipients of its own: encrypt to the age1tag1 recipient",
        ))
    }

    fn identity_v1(self) -> io::Result<plugin::Plugin> {
        Ok(plugin::Plugin::default())
    }
}

enum Command {
    Plugin(String),
    Generate {
        approvers: Vec<PathBuf>,
        output: Option<PathBuf>,
    },
    Convert(Option<PathBuf>),
    Version,
    Help,
}

enum Mode {
    Plugin(String),
    Generate,
    Convert,
    Version,
    Help,
}

fn parse(args: impl IntoIterator<Item = String>) -> Option<Command> {
    let mut args = args.into_iter();
    let (mut mode, mut approvers, mut output, mut input) = (None, Vec::new(), None, None);
    while let Some(arg) = args.next() {
        let this = match arg.as_str() {
            "--generate" => Mode::Generate,
            "-y" | "--convert" => Mode::Convert,
            "--version" => Mode::Version,
            "-h" | "--help" => Mode::Help,
            "--approver" => {
                approvers.push(PathBuf::from(args.next()?));
                continue;
            }
            "-o" | "--output" => {
                if output.replace(PathBuf::from(args.next()?)).is_some() {
                    return None;
                }
                continue;
            }
            arg => {
                if let Some(state) = arg.strip_prefix("--age-plugin=") {
                    Mode::Plugin(state.to_owned())
                } else if !arg.starts_with('-') && input.is_none() {
                    input = Some(PathBuf::from(arg));
                    continue;
                } else {
                    return None;
                }
            }
        };
        if mode.replace(this).is_some() {
            return None;
        }
    }
    match (mode?, approvers.is_empty(), output, input) {
        (Mode::Plugin(state), true, None, None) => Some(Command::Plugin(state)),
        (Mode::Generate, false, output, None) => Some(Command::Generate { approvers, output }),
        (Mode::Convert, true, None, input) => Some(Command::Convert(input)),
        (Mode::Version, true, None, None) => Some(Command::Version),
        (Mode::Help, true, None, None) => Some(Command::Help),
        _ => None,
    }
}

fn read_approver(file: &Path) -> Result<p256::PublicKey> {
    let key = ssh_key::PublicKey::read_openssh_file(file)
        .map_err(|e| format!("can't read {}: {e}", file.display()))?;
    let KeyData::Ecdsa(EcdsaPublicKey::NistP256(point)) = key.key_data() else {
        return Err(format!(
            "{}: an approver must be an ecdsa-sha2-nistp256 public key, not {}",
            file.display(),
            key.algorithm()
        ));
    };
    p256::PublicKey::from_sec1_bytes(point.as_bytes())
        .map_err(|e| format!("{}: invalid P-256 point: {e}", file.display()))
}

fn generate(files: &[PathBuf], output: Option<&Path>) -> Result<()> {
    let approvers = files
        .iter()
        .map(|file| read_approver(file))
        .collect::<Result<Vec<_>>>()?;
    if approvers.len() > MAX_APPROVERS {
        return Err(format!("at most {MAX_APPROVERS} approvers"));
    }
    if (1..approvers.len()).any(|i| approvers[..i].contains(&approvers[i])) {
        return Err("an approver is given twice".to_owned());
    }
    let (public, private) = client::create(&approvers)?;
    let identity = Identity::new(approvers, public, private)
        .map_err(|e| format!("refusing vouchd's key: {e}"))?;
    let mut text = String::new();
    for approver in &identity.approvers {
        text += &format!("# approver: {}\n", fingerprint(approver));
    }
    text += &format!(
        "# recipient: {}\n{}\n",
        identity.recipient(),
        identity.encode()?
    );
    match output {
        Some(path) => OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .map_err(|e| format!("can't write {}: {e}", path.display())),
        None => io::stdout()
            .write_all(text.as_bytes())
            .map_err(|e| format!("can't write the identity: {e}")),
    }
}

fn convert(input: Option<&Path>) -> Result<()> {
    let text = match input {
        Some(path) => {
            fs::read_to_string(path).map_err(|e| format!("can't read {}: {e}", path.display()))?
        }
        None => io::read_to_string(io::stdin()).map_err(|e| format!("can't read stdin: {e}"))?,
    };
    let mut identities = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .peekable();
    if identities.peek().is_none() {
        return Err("no identity in the input".to_owned());
    }
    for line in identities {
        println!("{}", Identity::decode(line)?.recipient());
    }
    Ok(())
}

fn main() -> ExitCode {
    let Some(command) = parse(env::args().skip(1)) else {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    };
    let result = match command {
        Command::Plugin(state) => {
            age_plugin::run_state_machine(&state, Handler).map_err(|e| e.to_string())
        }
        Command::Generate { approvers, output } => generate(&approvers, output.as_deref()),
        Command::Convert(input) => convert(input.as_deref()),
        Command::Version => {
            println!("age-plugin-vouch {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Help => {
            print!("{USAGE}");
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("age-plugin-vouch: {e}");
            ExitCode::FAILURE
        }
    }
}
