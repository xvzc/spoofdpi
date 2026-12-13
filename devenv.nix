{ pkgs, lib, multiverse, ... }:

let
  docsPython = pkgs.python312.withPackages (pyPkgs: with pyPkgs; [ mkdocs-material mike ]);
in
{
  enterShell = # sh
    ''
      export name="devenv:spoofdpi"
    '';
  packages = with pkgs; [
    libpcap
    go_1_27
    goreleaser
    gopls
    golangci-lint-langserver
    multiverse.golangci-lint."2.14.0"
    (pkgs.writeShellScriptBin "run" ''go build ./cmd/... && sudo ./spoofdpi "$@"'')
    docsPython
    # The mike executable from nixpkgs puts its own mkdocs, which lacks the
    # material theme, first on PATH. Run mike from the docs Python instead.
    (lib.hiPrio (pkgs.writeShellScriptBin "mike" ''
      exec ${docsPython}/bin/python -c 'import sys; from mike.driver import main; sys.argv[0] = "mike"; sys.exit(main())' "$@"
    ''))
    commitlint
  ];
}
