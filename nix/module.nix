{ package, sudo }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.porthmeus.publisher;
  helper = "${package}/bin/porthmeus-publisher";
  launcher = pkgs.writeShellScriptBin "porthmeus-publish" ''
    if [ "$#" -ne 0 ]; then
      echo 'porthmeus-publish accepts no arguments' >&2
      exit 2
    fi
    exec ${sudo} -n -u root -- ${helper}
  '';
in
{
  options.programs.porthmeus.publisher = {
    enable = lib.mkEnableOption "restricted, passwordless Tailscale route publication";
    users = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "[a-z_][a-zA-Z0-9_-]*[$]?");
      default = [ ];
      example = [ "alice" ];
      description = ''
        Explicit account names allowed to publish loopback HTTP routes as root.
        Names must start with a lowercase letter or underscore, followed by letters,
        digits, underscores or hyphens, with an optional final dollar sign.
        Enabling the publisher requires at least one account.
      '';
    };
  };

  config = lib.mkMerge [
    { environment.systemPackages = [ package ]; }
    (lib.mkIf cfg.enable {
      assertions = [
        {
          assertion = cfg.users != [ ];
          message = "programs.porthmeus.publisher.users must explicitly allow at least one account";
        }
      ];
      environment.systemPackages = [ launcher ];
      environment.variables.PORTHMEUS_PUBLISHER = "${launcher}/bin/porthmeus-publish";
      security.sudo.extraConfig = ''
        Defaults!${helper} !requiretty, !use_pty, env_reset
        ${lib.concatStringsSep "," cfg.users} ALL=(root) NOPASSWD: NOSETENV: ${helper} ""
      '';
    })
  ];
}
