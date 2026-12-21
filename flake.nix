{
  description = "Private tailnet URLs for local development servers";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-darwin"
        "x86_64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      packageFor =
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        pkgs.callPackage ./nix/package.nix {
          buildRustPackage = pkgs.rustPlatform.buildRustPackage;
        };
    in
    {
      packages = forAllSystems (system: {
        default = packageFor system;
        porthmeus = packageFor system;
      });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/porthmeus";
          meta.description = "Expose a localhost development server over Tailscale";
        };
      });

      checks = forAllSystems (system: {
        default = self.packages.${system}.default;
        publisher-module =
          let
            pkgs = nixpkgs.legacyPackages.${system};
            valid = import ./nix/publisher-eval.nix {
              inherit self pkgs;
              inherit (nixpkgs) lib;
            };
          in
          assert valid;
          pkgs.runCommand "porthmeus-publisher-module-eval" { } ''touch "$out"'';
      });

      formatter = forAllSystems (system: nixpkgs.legacyPackages.${system}.nixfmt-tree);

      overlays.default = final: _previous: {
        porthmeus = final.callPackage ./nix/package.nix {
          buildRustPackage = final.rustPlatform.buildRustPackage;
        };
      };

      nixosModules.default =
        { config, pkgs, ... }:
        {
          imports = [
            (import ./nix/module.nix {
              package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
              sudo = "${config.security.wrapperDir}/sudo";
            })
          ];
        };

      darwinModules.default =
        { pkgs, ... }:
        {
          imports = [
            (import ./nix/module.nix {
              package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
              sudo = "/usr/bin/sudo";
            })
          ];
        };

      homeManagerModules.default =
        { pkgs, ... }:
        {
          home.packages = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default ];
        };
    };
}
