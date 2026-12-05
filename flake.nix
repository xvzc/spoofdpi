{
  description = "spoofdpi - Simple and fast anti-censorship tool to bypass DPI";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    devenv.url = "github:cachix/devenv";
    devenv.inputs.nixpkgs.follows = "nixpkgs";
    nixpkgs-multiverse.url = "github:fzakaria/nixpkgs-multiverse";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
      devenv,
      ...
    }@inputs:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        manifest = builtins.fromJSON (builtins.readFile ./.manifest.json);
        version = manifest.".";
        go = pkgs.go_1_27;
      in
      {
        packages.default = pkgs.buildGoModule {
          inherit version go;
          pname = "spoofdpi";
          src = self;
          vendorHash = "sha256-I6/zhRFNFhb0uFOPOFUrKYarKQQBUvgq4nO14JyKiFU=";
          subPackages = [ "cmd/spoofdpi" ];
          buildInputs = pkgs.lib.optionals pkgs.stdenv.isDarwin [ pkgs.libpcap ];
          env.CGO_ENABLED = if pkgs.stdenv.isDarwin then "1" else "0";
          ldflags = [
            "-s"
            "-w"
            "-X main.version=${version}"
            "-X main.build=flake"
            "-X main.commit=${self.shortRev or "dirty"}"
          ];
          meta = {
            description = "Simple and fast anti-censorship tool written in Go";
            homepage = "https://github.com/xvzc/spoofdpi";
            license = pkgs.lib.licenses.asl20;
          };
        };

        devShells.default = devenv.lib.mkShell {
          inherit inputs pkgs;
          modules = [ ./devenv.nix ];
        };
      }
    );
}
