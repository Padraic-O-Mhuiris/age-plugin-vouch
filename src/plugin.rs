//! age's identity-v1 state machine: unwraps p256tag stanzas with the TPM
//! key through vouchd, once an approver has signed, or while an approval
//! is still open.

use std::{collections::HashMap, env, io};

use age_core::format::{FileKey, Stanza};
use age_plugin::{
    Callbacks,
    identity::{Error, IdentityPluginV1},
};
use chrono::{Local, TimeZone};
use vouch::{
    identity::{INVALID, Identity, PLUGIN_NAME},
    proto::Message,
};

use crate::{
    approval, client,
    tag::{self, Ecdh, Line, Refusal},
};

#[derive(Default)]
pub struct Plugin {
    identities: Vec<Identity>,
}

/// An identity's TPM key, used through vouchd, which tells age's user
/// what it asks of them.
struct TpmKey<'a, C: Callbacks<Error>> {
    identity: &'a Identity,
    callbacks: &'a mut C,
}

fn clock(unix: i64) -> String {
    Local
        .timestamp_opt(unix, 0)
        .single()
        .map_or_else(|| unix.to_string(), |t| t.format("%H:%M:%S").to_string())
}

impl<C: Callbacks<Error>> Ecdh for TpmKey<'_, C> {
    fn ecdh(&mut self, peer: &[u8; 65]) -> Result<[u8; 32], Refusal> {
        let identity = self.identity;
        let callbacks = &mut *self.callbacks;
        let shared = client::unwrap(identity, peer, &mut |data| {
            // For the tests alone: shows the TPM refusing a key used with no
            // signature. It can only make a decryption fail.
            if env::var_os("AGE_PLUGIN_VOUCH_SKIP_APPROVAL").is_some() {
                return Message::Unsigned;
            }
            approval::sign(&identity.approvers, data, &mut || {
                let _ = callbacks.message("vouch: approve the signature on the approver's device.");
            })
        })?;
        let notice = if shared.asked {
            format!("vouch: approved, open until {}.", clock(shared.until))
        } else {
            format!(
                "vouch: using the approval from {}, open until {}.",
                clock(shared.approved_at),
                clock(shared.until)
            )
        };
        let _ = self.callbacks.message(&notice);
        Ok(shared.x)
    }

    fn public(&self) -> &[u8; 65] {
        &self.identity.point
    }
}

impl IdentityPluginV1 for Plugin {
    fn add_identity(&mut self, index: usize, plugin_name: &str, bytes: &[u8]) -> Result<(), Error> {
        let identity = (plugin_name == PLUGIN_NAME)
            .then(|| Identity::from_bytes(bytes).ok())
            .flatten()
            .ok_or_else(|| Error::Identity {
                index,
                message: INVALID.to_owned(),
            })?;
        self.identities.push(identity);
        Ok(())
    }

    fn unwrap_file_keys(
        &mut self,
        files: Vec<Vec<Stanza>>,
        mut callbacks: impl Callbacks<Error>,
    ) -> io::Result<HashMap<usize, Result<FileKey, Vec<Error>>>> {
        let mut file_keys = HashMap::new();
        for (file_index, stanzas) in files.iter().enumerate() {
            let mut invalid = Vec::new();
            let mut found = None;
            for (stanza_index, stanza) in stanzas.iter().enumerate() {
                match Line::parse(stanza) {
                    None => {}
                    Some(Err(())) => invalid.push(Error::Stanza {
                        file_index,
                        stanza_index,
                        message: tag::INVALID.to_owned(),
                    }),
                    Some(Ok(line)) if found.is_none() => {
                        found = self
                            .identities
                            .iter()
                            .find(|identity| line.matches(&identity.compressed()))
                            .map(|identity| (stanza_index, line, identity));
                    }
                    Some(Ok(_)) => {}
                }
            }
            if !invalid.is_empty() {
                file_keys.insert(file_index, Err(invalid));
                continue;
            }
            let Some((stanza_index, line, identity)) = found else {
                continue;
            };
            let mut key = TpmKey {
                identity,
                callbacks: &mut callbacks,
            };
            match line.unwrap(&mut key) {
                Ok(file_key) => {
                    file_keys.insert(file_index, Ok(file_key));
                }
                // No file key, so age goes on to its other identities.
                Err(Refusal::Absent(why)) => {
                    let _ = callbacks
                        .message(&format!("vouch: {why}, so trying the other identities."));
                }
                Err(Refusal::Failed(message)) => {
                    file_keys.insert(
                        file_index,
                        Err(vec![Error::Stanza {
                            file_index,
                            stanza_index,
                            message,
                        }]),
                    );
                }
            }
        }
        Ok(file_keys)
    }
}
