{
  description = "elev: run commands as another user under a short policy";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
      pkgsFor = system: import nixpkgs { inherit system; };
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = pkgsFor system;
        in
        {
          default = pkgs.stdenv.mkDerivation {
            pname = "elev";
            version = "1.0.0";

            src = ./.;

            nativeBuildInputs = [ pkgs.gnumake pkgs.stdenv.cc pkgs.zig ];
            buildInputs = pkgs.lib.optionals (!pkgs.stdenv.isDarwin) [ pkgs.pam ];

            buildPhase = ''
              runHook preBuild
              make
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              make install PREFIX="$out" PAMDIR="$out/etc/pam.d"
              runHook postInstall
            '';
          };
        });

      devShells = forAllSystems (system:
        let
          pkgs = pkgsFor system;
        in
        {
          default = pkgs.mkShell {
            nativeBuildInputs = [ pkgs.gnumake pkgs.stdenv.cc pkgs.zig ];
            buildInputs = pkgs.lib.optionals (!pkgs.stdenv.isDarwin) [ pkgs.pam ];
          };
        });

      nixosModules.default = { pkgs, ... }: {
        security.wrappers.elev = {
          source = "${self.packages.${pkgs.system}.default}/bin/elev";
          owner = "root";
          group = "root";
          setuid = true;
        };
        # Without a PAM service NixOS has no /etc/pam.d/elev and every
        # authentication falls through to the deny-all "other" service.
        security.pam.services.elev = { };
      };
    };
}
