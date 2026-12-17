# vouchd: one user's way to the TPM for age keys that open only once an
# approver's SSH key has signed. Its socket admits that user and root, and
# it runs as a user of its own whose only access is /dev/tpmrm0, through
# the tss group. An approver's signature over the TPM's nonce opens a key,
# and the TPM's ticket keeps every key of that approver open for the
# expiration the approver signed: `window` seconds when vouchd asks, and
# longer if root has the approver sign a longer one (README.md, "What an
# approval opens").
{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.vouchd;

  approvers = lib.imap0 (i: key: pkgs.writeText "approver-${toString i}.pub" "${key}\n") cfg.approvers;
  generate = pkgs.writeShellApplication {
    name = "vouch-generate";
    runtimeInputs = [cfg.package pkgs.coreutils];
    text = ''
      identity=''${XDG_DATA_HOME:-$HOME/.local/share}/vouch/identity
      mkdir -p "''${identity%/*}"
      age-plugin-vouch --generate ${lib.concatMapStringsSep " " (a: "--approver ${a}") approvers} -o "$identity"
      age-plugin-vouch -y "$identity"
    '';
  };
in {
  options.services.vouchd = {
    enable = lib.mkEnableOption "vouchd, the TPM's side of age-plugin-vouch";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The package that provides age-plugin-vouch and vouchd.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      example = "alice";
      description = "The one user whose keys vouchd keeps: its socket admits this user, and root.";
    };

    window = lib.mkOption {
      type = lib.types.ints.between 0 3600;
      default = 60;
      description = "Seconds from an approval's request within which the approver must sign, and the expiration vouchd has the approver sign, which keeps every key of that approver open that long; 0 asks for each use. It doesn't bound root, which can have the approver sign a longer expiration.";
    };

    approvers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      example = lib.literalExpression "[(lib.fileContents ./phone.pub)]";
      description = "OpenSSH public keys, ecdsa-sha2-nistp256, any of which opens the key that `vouch-generate` makes, in `$XDG_DATA_HOME/vouch/identity`. With none, `vouch-generate` isn't installed.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.length cfg.approvers <= 8;
        message = "services.vouchd.approvers: a key takes at most 8 approvers.";
      }
      {
        assertion = config.security.tpm2.tssGroup != null;
        message = "services.vouchd: vouchd reaches /dev/tpmrm0 through security.tpm2.tssGroup, which is null.";
      }
    ];

    # /dev/tpmrm0 to security.tpm2's group, which only vouchd's user joins.
    security.tpm2.enable = true;

    environment.systemPackages = [cfg.package] ++ lib.optional (cfg.approvers != []) generate;

    # The window the plugin signs an approval for, and no other.
    environment.etc."vouch/window".text = "${toString cfg.window}\n";

    systemd.sockets.vouchd = {
      description = "vouchd's socket, ${cfg.user}'s alone";
      wantedBy = ["sockets.target"];
      socketConfig = {
        ListenStream = "/run/vouchd.sock";
        SocketUser = cfg.user;
        SocketMode = "0600";
      };
    };

    systemd.services.vouchd = {
      description = "The TPM's side of age-plugin-vouch";
      serviceConfig = {
        ExecStart = "${cfg.package}/bin/vouchd --window ${toString cfg.window}";
        DynamicUser = true;
        SupplementaryGroups = [config.security.tpm2.tssGroup];
        DevicePolicy = "closed";
        DeviceAllow = ["/dev/tpmrm0 rw"];
        CapabilityBoundingSet = "";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateNetwork = true;
        RestrictAddressFamilies = ["AF_UNIX"];
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        ProtectProc = "invisible";
        RestrictNamespaces = true;
        RestrictRealtime = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = ["@system-service"];
        UMask = "0077";
      };
    };
  };
}
