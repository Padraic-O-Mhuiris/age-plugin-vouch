# Architecture

## Overview

age-plugin-vouch gives age an identity whose P-256 key lives in the TPM, and the TPM uses that key only after one of the identity's approvers has signed the TPM's nonce. An approver is an ECDSA P-256 key in an SSH agent, such as a phone's key that signs after Face ID through an agent forwarded over SSH. The user decrypts with age on the machine that holds the TPM. Whoever encrypts needs only stock age and the identity's `age1tag1` recipient.

vouch is a library and two programs: the plugin, `age-plugin-vouch`, which age runs, and vouchd, a sandboxed systemd service that runs the TPM's policy sessions. vouchd keeps each approval open for a window that the NixOS module sets, so one signature serves every decryption within it. Both programs run on the user's machine, and vouch ends there: it doesn't encrypt, never holds an approver's private key, and doesn't prove that its key is in a TPM.

Access shapes the design, as the drawing below shows: the user's processes reach vouchd's socket, the module gives the TPM's device to vouchd alone, and root reaches all of it, the SSH agent included.

![On the user's machine, age and age-plugin-vouch, among the user's processes and files, read the identity file, exchange Create, Unwrap, Sign, Signature and Shared with vouchd in its sandbox, and send data to sign to the SSH agent, on the approver's device with its agent forwarded over SSH, or on the same machine. vouchd alone runs policy sessions and ECDH on the TPM. Whoever encrypts sends an age file for the age1tag1 recipient from anywhere. Dashed red arrows show root reaching vouchd, the TPM and the agent. A key gives the colour of each kind: the user's, vouchd, the TPM, the approver, whoever encrypts and root.](docs/diagrams/context.excalidraw.svg)

## How it works

vouchd does everything that needs the TPM, and the plugin does the rest: it reads the approvers' keys, asks the SSH agent to sign, and opens the file key.

### Making a key needs no approval

vouchd has the TPM make the key under its storage key, the TPM's primary key that wraps every vouch key, with a policy computed from the approvers' names. The plugin checks the key before it writes the identity.

![The plugin reads the approvers' public keys and sends Create to vouchd. vouchd has the TPM make the storage key with CreatePrimary, computes the policy from the approvers' names, and has the TPM Create the key under it. The TPM returns the public area and the private part wrapped to the storage key, which vouchd returns as Created. The plugin checks the key against the approvers' template, then writes the identity with its recipient. A key gives each party's colour and the arrows' styles.](docs/diagrams/making-a-key.excalidraw.svg)

An approver's name is the hash of the public area the TPM would load for it, so vouchd computes the policy digest that `TPM2_PolicySigned` and `TPM2_PolicyOR` would give, and no approver signs or loads here. The TPM makes the storage key afresh from a fixed template under the owner hierarchy for each request, gives the same key each time, and keeps nothing for vouch.

The identity holds the approvers' public keys, the key's public area and its wrapped private part. The plugin's check compares that public area with the template for these approvers, so it refuses a key under another policy or one that a password opens. It doesn't prove that the key is in a TPM. Only attestation would: `TPM2_Certify` by an attestation key that the TPM's endorsement key and its certificate vouch for.

### Decrypting needs a signature or an open approval

The TPM runs ECDH only in a session that has met the key's policy, with an approver's signature over the session's nonce or with a ticket. A ticket is the TPM's receipt for an earlier signature, which later sessions present until it expires. The drawing follows one decryption, from age to the file key, through both cases.

![age gives the plugin its identities and stanzas. The plugin matches a stanza to an identity and sends vouchd Unwrap with the stanza's ephemeral point, and vouchd loads the key under the storage key. If an approval is open, vouchd starts a salted session and presents its ticket with PolicyTicket. If none is, vouchd starts a salted session, takes its nonce and sends Sign with the nonce and minus the window. The plugin checks that it's an approval for the configured window, the SSH agent signs with an approver's key, and the plugin sends Signature. vouchd loads the approver with LoadExternal and passes the signature to PolicySigned, and the TPM returns a ticket. With several approvers, vouchd adds PolicyOR. vouchd has the TPM run ECDH_ZGen on the ephemeral point, gets the shared point back encrypted to the session, and returns its x coordinate and the approval's times in Shared. The plugin finishes HPKE and gives age the file key. A key gives each party's colour and the arrows' styles.](docs/diagrams/decrypting.excalidraw.svg)

The TPM, not vouchd, judges the signature: `TPM2_PolicySigned` verifies it with the approver's public key, and ECDH fails unless the session's policy digest is the key's. Unless the window is 0, the approver signs a negative expiration, which makes the TPM return the ticket. tss-esapi can't pass a negative one, so `nix/package.nix` patches it.

With several approvers, vouchd tries each one's open approval before it asks, and the plugin has the agent sign with the first approver it holds.

### An approval stays open for its window

An approval belongs to an approver, not a key. vouchd holds it in memory and uses it only until its window passes on the boot clock, which counts time suspended, so a suspend doesn't stretch it. The drawing shows how an approval opens and what closes it.

![With no approval, an Unwrap leaves vouchd asking. If the approver signs and the TPM gives a ticket, the approval is open, its ticket in vouchd's memory, and an Unwrap of any key of that approver uses it. A refusal, or no approver in the agent, leaves no approval. An open approval closes when its window passes on the boot clock, when the TPM refuses the ticket, or when vouchd stops or the machine reboots.](docs/diagrams/approval-life.excalidraw.svg)

vouchd's memory bounds only the tickets vouchd holds. A ticket that root saves lasts until it expires or the TPM's timer stops: the TCG reference implementation binds a ticket to the TPM's time epoch, which changes only when the timer stops, as when the TPM loses power. So a suspend, or a reboot that keeps the TPM powered, may leave such a ticket open, and a TPM that doesn't follow the reference implementation may differ.

### Exceptions

- With no approver in the SSH agent, the identity steps aside, so age tries its other identities. A refused signature is an error instead.
- A window of 0 keeps no approval, so every use asks.
- The window bounds the approvals vouchd asks for, but not root, which can have the approver sign a longer one: see [What an approval opens](README.md#what-an-approval-opens).

## Invariants

- Only the TPM holds the key's private part: the identity carries it wrapped to the storage key, and `fixedTPM` and `fixedParent` forbid duplicating it.
- No password opens the key: `userWithAuth` is clear and `adminWithPolicy` set, so only its policy authorises its use.
- Only an approver's signature, or a ticket from one, meets the policy, so neither vouchd nor root can use the key alone.
- An approval opens every key of its approver, because the ticket names the approver, not the key.
- vouchd never sees the file key: it gets the stanza's ephemeral point but not its body, and returns the shared point's x coordinate.
- The shared point leaves the TPM encrypted in a session salted to the storage key, hidden from a passive bus listener. vouchd doesn't pin that key, so a chip that alters bus traffic could swap it and read the point.
- The templates and policy digests never change, because every key made depends on their bytes. The known-answer tests in `src/policy.rs` pin them.
- The plugin and vouchd refuse an identity whose key isn't its approvers' template (`Identity::new`), so no identity carries a key that something else opens.
- The plugin has the agent sign only a 32-byte nonce and minus the configured window, so whoever answers on its socket can't get a login, an `ssh-keygen -Y` signature or a longer approval signed.
- vouchd serves only its socket's owner and root: it checks each client's uid, whatever the socket's mode, so no other user reaches the user's approvals.
- vouchd holds approvals in memory alone and uses none past its window, so a restart or reboot ends them.
- Encrypting needs neither the plugin nor vouchd, because the recipient is age's own `age1tag1` type, which stock age 1.3 or later encrypts to.
- The module's unit gives vouchd no network, and no device but the TPM and the standard pseudo-devices, so a flaw in vouchd reaches neither.

## Code map

The library sits under both programs, which share no other code. Only vouchd calls the TPM, and the plugin and the library use tss-esapi only for the TPM's data structures, as the drawing shows.

![The plugin's modules in src/: main.rs uses plugin.rs and client.rs, and plugin.rs uses tag.rs, approval.rs and client.rs. The plugin uses the age-plugin crate for age's plugin protocol, tag.rs uses hpke, approval.rs uses ssh-agent-client-rs, and client.rs uses tss-esapi for Public and Private. vouchd's main.rs uses tpm.rs, which makes ESAPI calls through the patched tss-esapi. Both programs use the library's identity.rs, policy.rs and proto.rs, which use tss-esapi for the TPM's structures. A key gives the colours of the plugin, vouchd, the library and other crates.](docs/diagrams/modules.excalidraw.svg)

- `src/main.rs`: the plugin's command line: `generate` makes a key, `convert` prints a recipient, and age's calls go to `plugin::Plugin`.
- `src/plugin.rs`: `Plugin`, age's identity-v1 state machine, which matches stanzas to identities; `TpmKey`, the key used through vouchd.
- `src/tag.rs`: `Line`, a p256tag or p256tagv2 stanza, opened with HPKE through the `Ecdh` trait; `Refusal`.
- `src/client.rs`: the plugin's side of vouchd's socket: `create`, `unwrap`, and the check of what vouchd asks it to sign.
- `src/approval.rs`: `sign`, which finds an approver in the SSH agent and has it sign.
- `src/lib.rs`: the library `vouch`.
- `src/identity.rs`: `Identity`: its encoding, its recipient, and the template check in `Identity::new`.
- `src/policy.rs`: the templates, approver names and policy digests, and their known-answer tests.
- `src/proto.rs`: `Message`, the socket's frames; `approval_data` and `is_approval`, what an approver signs.
- `src/bin/vouchd/main.rs`: the service: socket activation, `Peer` admission, `Service::create` and `Service::unwrap`, and `Approvals`.
- `src/bin/vouchd/tpm.rs`: `Tpm`: the storage key, `create`, `session`, `approve`, `reuse`, `or` and `ecdh`.
- `nix/package.nix`: the package, with tss-esapi's vendored crate patched.
- `nix/tss-esapi-policy-signed-expiration.patch`: `policy_signed_with_expiration`, which asks the TPM for a ticket.
- `nix/module.nix`: `services.vouchd`: the socket, the sandboxed service, the window file and `vouch-generate`.
- `nix/test.nix`: the VM test, which runs vouchd and the plugin against swtpm.

## Boundaries

| Interface | Shared with | Defined in |
|---|---|---|
| age's plugin protocol | age | the age-plugin crate; `src/plugin.rs` |
| The `p256tag` stanza age 1.3 writes, and the `p256tagv2` one age 1.4 writes | whoever encrypts, through age | [c2sp.org/age](https://c2sp.org/age)'s tagged recipient types, and for `p256tagv2` the change `src/tag.rs` cites; `src/tag.rs` |
| vouchd's socket protocol | the plugin and vouchd, and any client of the user's or root's | `src/proto.rs` |
| The identity's encoding | age, which reads it from the identity file | `src/identity.rs` |
| The SSH agent protocol | the approver's SSH agent | the ssh-agent-client-rs crate; `src/approval.rs` |
| TPM 2.0 | the TPM | tss-esapi, patched in `nix/package.nix`; `src/bin/vouchd/tpm.rs`, `src/policy.rs` |
| The NixOS module and its window file | the system's configuration, and the plugin, which reads the window | `nix/module.nix`; `WINDOW_FILE` in `src/proto.rs` |
| Socket activation | systemd | `listener` and `owner` in `src/bin/vouchd/main.rs`; the socket unit in `nix/module.nix` |
