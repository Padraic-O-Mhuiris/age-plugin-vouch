//! The approval, from an approver's key in the SSH agent, which may ask its
//! owner first: Termius on a phone asks for Face ID each time.

use std::{env, path::Path};

use ssh_agent_client_rs::{Client, Identity};
use vouch::{identity::openssh, proto::Message};

/// Has the SSH agent sign `data` with the first approver it holds, ECDSA
/// with SHA-256, calling `asking` just before: Signature, or Absent when no
/// agent or no approver is there to ask, or Refused.
pub fn sign(approvers: &[p256::PublicKey], data: &[u8], asking: &mut dyn FnMut()) -> Message {
    let Some(socket) = env::var_os("SSH_AUTH_SOCK").filter(|s| !s.is_empty()) else {
        return Message::Absent;
    };
    let Ok(mut client) = Client::connect(Path::new(&socket)) else {
        return Message::Absent;
    };
    let Ok(held) = client.list_all_identities() else {
        return Message::Absent;
    };
    let wanted: Vec<_> = approvers.iter().map(openssh).collect();
    let Some((index, key)) = held.into_iter().find_map(|identity| match identity {
        Identity::PublicKey(key) => wanted
            .iter()
            .position(|w| w.key_data() == key.key_data())
            .map(|index| (index, Identity::PublicKey(key))),
        Identity::Certificate(_) => None,
    }) else {
        return Message::Absent;
    };
    asking();
    let signature = match client.sign(key, data) {
        Ok(signature) => signature,
        Err(e) => return Message::Refused(format!("the SSH agent didn't sign the approval: {e}")),
    };
    match p256::ecdsa::Signature::try_from(&signature) {
        Ok(signature) => {
            let (r, s) = signature.split_bytes();
            Message::Signature {
                approver: index as u8,
                r: r.into(),
                s: s.into(),
            }
        }
        Err(e) => Message::Refused(format!(
            "the SSH agent's signature isn't ecdsa-sha2-nistp256: {e}"
        )),
    }
}
