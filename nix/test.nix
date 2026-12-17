# vouchd and age-plugin-vouch against a software TPM: a key opens with an
# approver's signature from alice's SSH agent, stays open for the window and
# no longer, which vouchd enforces before the TPM has to, steps aside for
# age's other identities with no approver to ask, and is refused by the TPM
# itself with no signature. It opens the stanzas both age 1.4 and age 1.3
# write for its recipient. Only alice reaches vouchd, even once she opens its
# socket to all. A client that sends nothing holds up no other, and beyond 8
# clients at once vouchd is busy.
# The plugin signs an approval only for the window the module writes.
{
  pkgs,
  module,
}:
pkgs.testers.runNixOSTest {
  name = "vouch";

  nodes.machine = {pkgs, ...}: {
    imports = [module];
    virtualisation.tpm.enable = true;
    services.vouchd = {
      enable = true;
      user = "alice";
      window = 5;
      # A throwaway key made for this test, whose private half was deleted:
      # vouch-generate needs only a valid public key.
      approvers = ["ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBENDkViATFmARNOy494yXoMSVM2TCjra2SjV5Br4bYyANX6RXlHOZMAL8lvCmQ2XdlA7l3zOfH+f/JNco4B/dd4= test approver"];
    };
    users.users = {
      alice.isNormalUser = true;
      bob.isNormalUser = true;
    };
    environment.systemPackages = [pkgs.age pkgs.openssh];
  };

  testScript = let
    # age 1.4's age-keygen makes a post-quantum key unless told not to,
    # which age 1.4 won't mix with the classic age1tag1 recipient; age
    # 1.3's knows no -pq.
    classic = pkgs.lib.optionalString (pkgs.lib.versionAtLeast pkgs.age.version "1.4") " -pq=false";
    # age as released, whatever nixpkgs' age is: for an age1tag1 recipient,
    # 1.4 writes a p256tagv2 stanza and 1.3 a p256tag one. Both tags vendor
    # the same Go modules, so they share a vendorHash.
    ageAt = version: hash:
      pkgs.age.overrideAttrs {
        inherit version;
        src = pkgs.fetchFromGitHub {
          owner = "FiloSottile";
          repo = "age";
          tag = "v${version}";
          inherit hash;
        };
        vendorHash = "sha256-cNh9U7OjoxewskX/+Ezln+U7p44g2h+Zx1dVKAaK6Ww=";
        doCheck = false;
      };
    age13 = ageAt "1.3.2" "sha256-A1VUzovKWxwelSc9/xofBwTfbRil9t75fRavb5p2JlA=";
    age14 = ageAt "1.4.0" "sha256-nigbTdhVWlG9Hc6zuMg2Fdxub3AxMul9YIlV1yGhKtA=";
  in ''
    import shlex
    import time

    def alice(command, ok=True):
        run = f"su -l alice -c {shlex.quote(command)} 2>&1"
        return machine.succeed(run) if ok else machine.fail(run)

    machine.wait_for_unit("sockets.target")

    for name in ["approver", "other", "second"]:
        alice(f'ssh-keygen -q -t ecdsa -b 256 -N "" -f ~/{name}')
        machine.succeed(f"systemd-run --uid=alice --unit=agent-{name} ssh-agent -D -a /home/alice/{name}.sock")
        machine.wait_for_file(f"/home/alice/{name}.sock")
        alice(f"SSH_AUTH_SOCK=~/{name}.sock ssh-add ~/{name}")
    alice('ssh-keygen -q -t ed25519 -N "" -f ~/ed')
    alice("age-keygen${classic} -o ~/plain 2>/dev/null; age-keygen -y ~/plain >~/plain.pub")

    with subtest("only alice reaches vouchd"):
        machine.succeed("cp /home/alice/approver.pub /tmp/approver.pub")
        generate = "su -l bob -c 'age-plugin-vouch --generate --approver /tmp/approver.pub' 2>&1"
        out = machine.fail(generate)
        assert "Permission denied" in out, out

    with subtest("with its socket open to all, vouchd itself refuses bob"):
        alice("chmod 666 /run/vouchd.sock")
        out = machine.fail(generate)
        alice("chmod 600 /run/vouchd.sock")
        assert "vouchd serves only its socket's owner" in out, out
        bob = machine.succeed("id -u bob").strip()
        machine.wait_until_succeeds(f"journalctl -u vouchd | grep -q 'refused uid {bob} pid '")

    with subtest("vouch-generate makes a key for the configured approvers"):
        out = alice("vouch-generate")
        assert out.strip().splitlines()[-1].startswith("age1tag1"), out
        alice("test -f ~/.local/share/vouch/identity")

    alice("age-plugin-vouch --generate --approver ~/approver.pub -o ~/id")
    alice("age-plugin-vouch -y ~/id >~/recipient")
    alice("echo -n it-works | age -R ~/recipient -o ~/x.age")
    alice("echo -n both | age -R ~/plain.pub -R ~/recipient -o ~/both.age")
    decrypt = "age -d -i ~/id ~/x.age"

    with subtest("no signature: the TPM itself refuses the key"):
        out = alice(f"AGE_PLUGIN_VOUCH_SKIP_APPROVAL=1 SSH_AUTH_SOCK=~/approver.sock {decrypt}", ok=False)
        assert "the TPM refused to use the key" in out, out

    with subtest("the approver's signature opens the key, and keeps it open"):
        out = alice(f"SSH_AUTH_SOCK=~/approver.sock {decrypt}")
        assert "it-works" in out and "approved, open until" in out, out
        out = alice(decrypt)
        assert "it-works" in out and "using the approval from" in out, out

    with subtest("past the window vouchd drops the approval, and with no approver the key steps aside"):
        time.sleep(6)
        out = alice(decrypt, ok=False)
        assert "no approver in this login's SSH agent" in out, out
        assert "no identity matched" in out, out
        out = alice("cat ~/id ~/plain >~/ids; age -d -i ~/ids ~/both.age")
        assert "both" in out, out

    with subtest("another key's agent can't approve"):
        out = alice(f"SSH_AUTH_SOCK=~/other.sock {decrypt}", ok=False)
        assert "no approver in this login's SSH agent" in out, out

    with subtest("the plugin signs an approval only for the window /etc/vouch/window sets"):
        out = alice("cat /etc/vouch/window")
        assert out.strip() == "5", out
        # The module's file is a symlink into the store: set it aside and
        # write another, as vouchd's window stays 5 seconds.
        machine.succeed("mv /etc/vouch/window /etc/vouch/window.module")
        for content, refusal in [
            (None, "can't read the approval window from /etc/vouch/window"),
            ("x", "/etc/vouch/window holds no window of 0 to 3600 seconds"),
            ("3601", "/etc/vouch/window holds no window of 0 to 3600 seconds"),
            ("4", "something other than an approval for 4 seconds, the window /etc/vouch/window sets"),
            ("60", "something other than an approval for 60 seconds, the window /etc/vouch/window sets"),
        ]:
            if content is not None:
                machine.succeed(f"echo {content} >/etc/vouch/window")
            out = alice(f"SSH_AUTH_SOCK=~/approver.sock {decrypt}", ok=False)
            assert refusal in out, out
            assert "approve the signature" not in out, out
        machine.succeed("mv -f /etc/vouch/window.module /etc/vouch/window")

    with subtest("with two approvers, either opens the key"):
        alice("age-plugin-vouch --generate --approver ~/approver.pub --approver ~/second.pub -o ~/id2")
        alice("age-plugin-vouch -y ~/id2 >~/recipient2; echo -n two | age -R ~/recipient2 -o ~/y.age")
        out = alice("SSH_AUTH_SOCK=~/second.sock age -d -i ~/id2 ~/y.age")
        assert "two" in out and "approved, open until" in out, out
        time.sleep(6)
        out = alice("SSH_AUTH_SOCK=~/approver.sock age -d -i ~/id2 ~/y.age")
        assert "two" in out and "approved, open until" in out, out

    with subtest("only an ECDSA P-256 key approves"):
        alice("age-plugin-vouch --generate --approver ~/ed.pub", ok=False)

    with subtest("an approval opens the p256tagv2 stanza age 1.4 writes, and the p256tag one age 1.3 wrote"):
        for age, stanza in [("${age14}/bin/age", "p256tagv2"), ("${age13}/bin/age", "p256tag")]:
            alice(f"echo -n {stanza}-opens | {age} -R ~/recipient -o ~/{stanza}.age")
            header = alice(f"head -2 ~/{stanza}.age").splitlines()
            assert header[1].startswith(f"-> {stanza} "), header
        time.sleep(6)
        out = alice("SSH_AUTH_SOCK=~/approver.sock ${age14}/bin/age -d -i ~/id ~/p256tagv2.age")
        assert "p256tagv2-opens" in out and "approved, open until" in out, out
        out = alice("${age13}/bin/age -d -i ~/id ~/p256tag.age")
        assert "p256tag-opens" in out and "using the approval from" in out, out

    with subtest("the journal names each approval and each use of one"):
        journal = machine.succeed("journalctl -u vouchd")
        assert journal.count(" approved uid ") == 4, journal
        assert "used " in journal, journal

    # Clients of alice's that connect to vouchd and send nothing, until
    # vouchd hangs up on them.
    def idle(*names):
        for name in names:
            hold = f"${pkgs.coreutils}/bin/touch /tmp/{name}; ${pkgs.coreutils}/bin/cat >/dev/null; ${pkgs.coreutils}/bin/touch /tmp/{name}.gone"
            machine.succeed(f"systemd-run --uid=alice ${pkgs.socat}/bin/socat UNIX-CONNECT:/run/vouchd.sock SYSTEM:{shlex.quote(hold)}")
        for name in names:
            machine.wait_for_file(f"/tmp/{name}")

    def gone(*names):
        for name in names:
            machine.wait_for_file(f"/tmp/{name}.gone")

    with subtest("a client that sends nothing holds up no other"):
        time.sleep(6)
        idle("idle")
        for command, says in [(f"SSH_AUTH_SOCK=~/approver.sock {decrypt}", "approved, open until"), (decrypt, "using the approval from")]:
            start = time.monotonic()
            out = alice(command)
            took = time.monotonic() - start
            assert "it-works" in out and says in out, out
            assert took < 5, f"{command} took {took:.1f} s"
        gone("idle")

    with subtest("beyond 8 clients at once vouchd is busy, until they go"):
        busy = [f"busy-{i}" for i in range(8)]
        idle(*busy)
        approve = f"SSH_AUTH_SOCK=~/approver.sock {decrypt}"
        out = alice(approve, ok=False)
        assert "vouchd is busy" in out, out
        gone(*busy)
        alice(approve)

    with subtest("the TPM never refused a ticket: vouchd dropped each approval past its window first"):
        machine.fail("journalctl -u vouchd | grep -q 'asking again'")
  '';
}
