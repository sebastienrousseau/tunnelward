# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Builds tunnelward from this source with Nix, the crates pinned by
# Cargo.lock:
#
#   nix run github:sebastienrousseau/tunnelward -- --version
#   nix profile install github:sebastienrousseau/tunnelward
#
# The tests run in the gate (cargo xtask ci), not here.
# scripts/packages.sh nix builds it in the nixos/nix image.
{
  description = "Serve AI agents from behind a firewall with no inbound port";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forEach = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
    in
    {
      packages = forEach (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "tunnelward";
          inherit version;
          src = pkgs.lib.cleanSource self;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "tunnelward" ];
          nativeBuildInputs = [ pkgs.installShellFiles ];
          doCheck = false;
          # AWS-LC from the crate's bundled source, as the release
          # binaries build it: nixpkgs' cargo setup hook exports
          # AWS_LC_SYS_USE_SYSTEM=1, which would link its own copy.
          preBuild = "unset AWS_LC_SYS_USE_SYSTEM";
          postInstall = ''
            $out/bin/tunnelward man >tunnelward.1
            installManPage tunnelward.1
            installShellCompletion --cmd tunnelward \
              --bash <($out/bin/tunnelward completions bash) \
              --zsh <($out/bin/tunnelward completions zsh) \
              --fish <($out/bin/tunnelward completions fish)
          '';
          meta = {
            description = "Serve AI agents from behind a firewall with no inbound port";
            homepage = "https://github.com/sebastienrousseau/tunnelward";
            license = pkgs.lib.licenses.gpl3Only;
            mainProgram = "tunnelward";
          };
        };
      });
    };
}
