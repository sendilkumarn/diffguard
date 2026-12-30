{
  description = "Catches common dangerous actions by coding agents before they run";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs:
        let
          cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
        in
        {
          default = pkgs.rustPlatform.buildRustPackage {
            pname = "diffguard";
            version = cargoToml.workspace.package.version;
            src = self;

            cargoLock.lockFile = ./Cargo.lock;
            cargoBuildFlags = [ "-p" "diffguard-cli" ];
            cargoTestFlags = [ "--workspace" ];

            meta = with pkgs.lib; {
              description = "Catches common dangerous actions by coding agents before they run";
              homepage = "https://github.com/sendilkumarn/diffguard";
              license = licenses.asl20;
              mainProgram = "diffguard";
              platforms = platforms.unix;
            };
          };
          diffguard = self.packages.${pkgs.system}.default;
        });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.system}.default}/bin/diffguard";
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.system}.default ];
          packages = with pkgs; [
            clippy
            rustfmt
            shellcheck
          ];
        };
      });
    };
}
