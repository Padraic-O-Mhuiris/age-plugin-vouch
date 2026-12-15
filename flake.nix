{
  description = "age plugin whose TPM key decrypts only once an SSH key has signed for it";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    systems = ["x86_64-linux" "aarch64-linux"];
    forEach = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
  in {
    packages = forEach (pkgs: {
      default = pkgs.callPackage ./nix/package.nix {};
    });

    # services.vouchd, with this flake's package.
    nixosModules.default = {
      lib,
      pkgs,
      ...
    }: {
      imports = [./nix/module.nix];
      services.vouchd.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.default;
    };

    # The package's build runs the unit tests; vm runs vouchd against a
    # software TPM.
    checks = forEach (pkgs: {
      package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      vm = import ./nix/test.nix {
        inherit pkgs;
        module = self.nixosModules.default;
      };
    });

    devShells = forEach (pkgs: let
      package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
    in {
      # cargo builds offline from the package's vendored crates, tss-esapi
      # patched as nix/package.nix says, through a .cargo/config.toml that
      # git ignores.
      default = pkgs.mkShell {
        inputsFrom = [package];
        packages = [pkgs.clippy pkgs.rustfmt];
        shellHook = ''
          mkdir -p .cargo
          cat >.cargo/config.toml <<EOF
          [source.crates-io]
          replace-with = "vendored"
          [source.vendored]
          directory = "${package.cargoDeps}"
          EOF
        '';
      };
    });

    formatter = forEach (pkgs: pkgs.alejandra);
  };
}
