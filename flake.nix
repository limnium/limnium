# Limnium CLI + daemon as a Nix package (#213).
#
#   nix build .                 # builds limnium + limniumd, installs man pages
#   nix run . -- --version      # and bash/zsh/fish completions
#   nix develop                 # cargo toolchain for hacking on the workspace
#
# The workspace's own test suite (sockets, daemon lifecycle, GPUI) runs in
# CI; it is not re-run inside the Nix sandbox.
{
  description = "Limnium — backup and multi-tier access CLI and daemon";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        workspace = builtins.fromTOML (builtins.readFile ./Cargo.toml);
        limnium = pkgs.rustPlatform.buildRustPackage {
          pname = "limnium";
          version = workspace.workspace.package.version;
          src = self;
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = [ pkgs.installShellFiles pkgs.pkg-config ];
          cargoBuildFlags = [ "-p" "limnium-cli" "--bins" ];
          doCheck = false;
          postInstall = ''
            # Completions and man pages come from the binary's own clap
            # tree, so they never drift from `--help`.
            for cmd in limnium limniumd; do
              installShellCompletion --cmd $cmd \
                --bash <($out/bin/limnium completions --shell bash) \
                --zsh <($out/bin/limnium completions --shell zsh) \
                --fish <($out/bin/limnium completions --shell fish)
            done
            mkdir -p man1
            $out/bin/limnium man --out man1 >/dev/null
            installManPage man1/*.1
          '';
          meta = with pkgs.lib; {
            description = "Backup and multi-tier access CLI and resident daemon";
            longDescription = ''
              Limnium is a backup and multi-tier access system with
              content-addressed deduplication, verified integrity,
              client-side encryption, and random-access restore. This
              package ships the limnium CLI and the limniumd daemon.
            '';
            homepage = "https://limnium.org/";
            license = licenses.asl20;
            mainProgram = "limnium";
            platforms = platforms.unix ++ platforms.windows;
          };
        };
      in {
        packages = {
          inherit limnium;
          default = limnium;
        };
        devShells.default = pkgs.mkShell {
          packages = with pkgs; [ rustc cargo clippy rustfmt rust-analyzer ];
        };
      });
}
