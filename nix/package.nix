{
  lib,
  buildRustPackage,
  darwin,
  lsof,
  makeBinaryWrapper,
  stdenv,
}:

let
  processTools = [
    darwin.ps
    lsof
  ];
in
buildRustPackage (
  {
    pname = "porthmeus";
    # One version: Cargo.toml's, which the binary prints and the release tag carries.
    inherit ((lib.importTOML ../Cargo.toml).package) version;

    src = lib.cleanSource ../.;

    cargoLock.lockFile = ../Cargo.lock;

    # `p` is the short command, as in the release archives.
    postInstall = ''
      ln -s porthmeus "$out/bin/p"
    '';

    meta = {
      description = "Expose local development servers privately over Tailscale";
      homepage = "https://porthmeus.com";
      license = lib.licenses.mit;
      mainProgram = "porthmeus";
      platforms = lib.platforms.unix;
    };
  }
  // lib.optionalAttrs stdenv.hostPlatform.isDarwin {
    # The same inspection tools are needed in checks and after installation.
    nativeBuildInputs = [ makeBinaryWrapper ];
    nativeCheckInputs = processTools;
    postFixup = ''
      wrapProgram "$out/bin/porthmeus" \
        --prefix PATH : ${lib.makeBinPath processTools}
    '';
  }
)
