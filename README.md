# age-plugin-vouch

An [age](https://age-encryption.org) plugin whose key lives in the TPM and decrypts only after one of its approvers' SSH keys has signed for it.

Root on the machine can't use the key alone: the TPM itself checks the approver's signature. The approver can be any ECDSA P-256 key an SSH agent holds, such as a phone's Secure Enclave key that signs, after Face ID, through an agent forwarded over SSH. One approval keeps every key of that approver open for as long as the approver signed for: the short window vouchd asks for, or far longer if root asks, as [What an approval opens](#what-an-approval-opens) explains.

## How it works

The key is a P-256 key the TPM made and wrapped, under the policy `TPM2_PolicySigned` by its approvers' keys, or `TPM2_PolicyOR` over up to 8 of them. vouchd, a small service with access to the TPM and nothing else, runs each policy session. The plugin asks the SSH agent for the signature.

The identity holds the approvers' public keys and the wrapped key. Before the plugin writes or uses an identity, it checks that the key answers to those approvers alone: that its policy is theirs, and that no password opens it. That doesn't prove the key is in a TPM: only attestation would, `TPM2_Certify` by an attestation key that the TPM's endorsement key and its certificate vouch for.

```mermaid
sequenceDiagram
  participant age as age and age-plugin-vouch
  participant d as vouchd
  participant tpm as TPM
  participant agent as SSH agent
  age->>d: use this key
  d->>tpm: start a policy session
  tpm-->>d: nonce
  d->>age: sign the nonce
  age->>agent: sign
  agent-->>age: signature
  age->>d: signature
  d->>tpm: PolicySigned
  tpm-->>d: a ticket
  d->>tpm: ECDH
  tpm-->>d: shared point
  d-->>age: shared point
```

With the signature, the TPM returns a ticket that opens every key of that approver in later sessions until the approval expires. vouchd keeps its tickets in memory, so a reboot ends every approval vouchd holds. A ticket that root saves lasts until it expires or the TPM's timer stops: the TCG reference implementation binds a ticket to the TPM's time epoch, which changes only when the timer stops, as when the TPM loses power. So a suspend, or a reboot that keeps the TPM powered, may leave such a ticket open, and a TPM that doesn't follow the reference implementation may differ.

With no approver in the SSH agent, the plugin steps aside, so age tries its other identities.

The recipient is age's own `age1tag1…` (a P-256 key), so stock age 1.3 or later encrypts to it without the plugin. The plugin decrypts both stanzas age writes for it: `p256tagv2` from age 1.4 on, and `p256tag` from age 1.3.

## What an approval opens

An approval opens every key of its approver, and so every file encrypted to any of them, to every process of the user and to root, until it expires.

Such a process uses an open approval with no prompt: vouchd answers from it before it asks for a signature. It can also wait for the next approval without making the approver's device prompt, by asking vouchd again and again and answering each request to sign with no approver. So run a program that mustn't read the user's secrets as another user, or in a sandbox without `/run/vouchd.sock` and the SSH agent's socket.

The window bounds only the approvals vouchd asks for. The TPM keeps an approval open for the expiration the approver signed, and an SSH agent signs whatever it's given. Root reaches both the TPM and the agent, so it can start a session of its own and have the approver sign an expiration of up to 2³¹ − 1 seconds, about 68 years: that ticket opens every key of the approver until the TPM's timer stops. Root can do this while the user decrypts, and answer the user's request with the same approval, so the user sees the one prompt they expected. Only an approver that reads what it signs and refuses a long expiration would prevent it.

The approver's prompt doesn't say what it approves. An SSH agent's prompt names no TPM, vouch key or window, so a request from vouch looks like any other use of the approver's key. Give vouch an approver key of its own, not one that also logs in or signs commits, so that its prompt means vouch, and never approve a prompt you didn't cause.

## Set it up on NixOS

1. Add the flake as an input: `age-plugin-vouch.url = "github:Padraic-O-Mhuiris/age-plugin-vouch";`.
2. Import `age-plugin-vouch.nixosModules.default`, and set its options:

   ```nix
   services.vouchd = {
     enable = true;
     user = "alice";
     # The approver's OpenSSH public key, such as the one Termius shows.
     approvers = [(lib.fileContents ./phone.pub)];
   };
   ```

3. Switch to the new configuration.
4. As that user, run `vouch-generate`. It writes the identity to `$XDG_DATA_HOME/vouch/identity`, `~/.local/share/vouch/identity` by default, and prints its `age1tag1…` recipient.
5. Encrypt to the recipient: `age -r age1tag1… -o secret.age secret`.
6. Decrypt with the identity from step 4, with an approver in the SSH agent that `SSH_AUTH_SOCK` names: `age -d -i ~/.local/share/vouch/identity secret.age`.

The approver signs at step 6, and the plugin prints until when the approval stays open. `age-plugin-vouch --help` lists the command's options, and `nix/module.nix` the module's.

## What to know before relying on it

- **The key can't be backed up.** Clearing the TPM loses it. Encrypt to another recipient as well, a classic one: age 1.4 won't mix the `age1tag1` recipient with a post-quantum one, such as `age-keygen` now makes by default. `age-keygen -pq=false` makes a classic key.
- **Set the TPM's lockout password.** While it's empty, anyone who reaches the TPM, such as root, can clear the TPM and so lose the key. `tpm2_changeauth -c lockout file:-` sets one, read from standard input. Leave the owner hierarchy's password empty: vouchd makes its storage key under the owner hierarchy with the empty password.
- **Keep the identity private, on encrypted storage.** The TPM wraps its key, but fault injection has extracted the whole state of AMD's firmware TPM in a few hours of physical access ([faulTPM](https://arxiv.org/abs/2304.14717)). With that state, the identity decrypts offline, with no approval.
- **The approvers are fixed when the key is made.** A new approver needs a new key, and the files re-encrypted to it.
- **Only ECDSA P-256 keys approve,** because TPM 2.0 verifies no Ed25519 signature.
- **The window is per approver.** `services.vouchd.window` sets it, 60 seconds by default; the approver must also sign within it. 0 asks for every use. The module writes it to `/etc/vouch/window`, and the plugin signs an approval for that window alone.
- **tss-esapi is patched.** Its `policy_signed` can't ask the TPM for a ticket, so `nix/package.nix` adds one method to the vendored crate.
- **It is tested against a software TPM** (`nix/test.nix`), not yet across TPM makers.

## Develop

`nix develop` gives cargo, clippy and rustfmt, with crates from the package's patched vendor directory. `nix flake check` builds the package, which runs the unit tests, and runs the VM test.

## License

MIT or Apache-2.0, at your option. `src/tag.rs` is adapted from [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey), which is licensed the same way.
