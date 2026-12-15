{
  lib,
  rustPlatform,
  runCommand,
  jq,
  pkg-config,
  tpm2-tss,
}: let
  # tss-esapi gives TPM2_PolicySigned only an unsigned expiration, so it
  # can't ask the TPM for the ticket that keeps an approval open. The patch
  # adds a method that passes the TPM's signed one; drop it once tss-esapi
  # takes one. The patched crate's files go unchecked, its package checksum
  # stays. The name is the one the vendor directory's .cargo/config.toml
  # gives.
  vendor = rustPlatform.importCargoLock {lockFile = ../Cargo.lock;};
  cargoDeps = runCommand "cargo-vendor-dir" {nativeBuildInputs = [jq];} ''
    cp -rL ${vendor} $out
    chmod -R u+w $out
    crate=$out/tss-esapi-8.0.0-alpha.4
    patch -d $crate -p1 < ${./tss-esapi-policy-signed-expiration.patch}
    jq '.files = {}' $crate/.cargo-checksum.json > checksum.json
    mv checksum.json $crate/.cargo-checksum.json
  '';
in
  # age-plugin-vouch, an age identity whose TPM key decrypts only once one of
  # its approvers' SSH keys has signed, and vouchd, which does the TPM's part
  # and keeps an approval open for a window.
  rustPlatform.buildRustPackage {
    pname = "age-plugin-vouch";
    version = "0.1.0";

    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [../Cargo.toml ../Cargo.lock ../src];
    };

    inherit cargoDeps;

    nativeBuildInputs = [pkg-config];
    buildInputs = [tpm2-tss];

    meta = {
      description = "age plugin whose TPM key decrypts only once an SSH key has signed for it";
      homepage = "https://github.com/Padraic-O-Mhuiris/age-plugin-vouch";
      license = with lib.licenses; [mit asl20];
      platforms = lib.platforms.linux;
      mainProgram = "age-plugin-vouch";
    };
  }
