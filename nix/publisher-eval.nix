{
  self,
  pkgs,
  lib,
}:
let
  package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
  helper = "${package}/bin/porthmeus-publisher";
  # Evaluate the exported modules with only their host-facing option types, not a host activation.
  evaluate =
    module: publisher:
    (lib.evalModules {
      specialArgs = { inherit pkgs; };
      modules = [
        module
        {
          options = {
            assertions = lib.mkOption {
              type = lib.types.listOf (
                lib.types.submodule {
                  options = {
                    assertion = lib.mkOption { type = lib.types.bool; };
                    message = lib.mkOption { type = lib.types.str; };
                  };
                }
              );
              default = [ ];
            };
            environment.systemPackages = lib.mkOption {
              type = lib.types.listOf lib.types.package;
              default = [ ];
            };
            environment.variables = lib.mkOption {
              type = lib.types.attrsOf lib.types.str;
              default = { };
            };
            security.wrapperDir = lib.mkOption {
              type = lib.types.path;
              default = "/run/wrappers/bin";
            };
            security.sudo.extraConfig = lib.mkOption {
              type = lib.types.lines;
              default = "";
            };
          };
          config.programs.porthmeus.publisher = publisher;
        }
      ];
    }).config;
  checkModule =
    module: sudo:
    let
      disabled = evaluate module { };
      enabled = evaluate module {
        enable = true;
        users = [
          "alice"
          "bob"
        ];
      };
      empty = evaluate module { enable = true; };
      launcher = lib.findFirst (
        item: item.name == "porthmeus-publish"
      ) null enabled.environment.systemPackages;
      rejects =
        name:
        !(builtins.tryEval (
          builtins.deepSeq
            (evaluate module {
              enable = true;
              users = [ name ];
            }).programs.porthmeus.publisher.users
            true
        )).success;
    in
    assert disabled.environment.systemPackages == [ package ];
    assert disabled.environment.variables == { };
    assert disabled.security.sudo.extraConfig == "";
    assert disabled.assertions == [ ];
    assert lib.all (item: item.assertion) enabled.assertions;
    assert !(lib.all (item: item.assertion) empty.assertions);
    assert lib.all rejects [
      ""
      "ALL"
      "#0"
      "%wheel"
      "alice,root"
      "a*"
      "a=b"
      "a\nroot"
    ];
    assert
      (evaluate module {
        users = [
          "_service"
          "alice-test"
          "alice$"
        ];
      }).programs.porthmeus.publisher.users == [
        "_service"
        "alice-test"
        "alice$"
      ];
    assert lib.hasPrefix "/nix/store/" helper;
    assert
      enabled.security.sudo.extraConfig == ''
        Defaults!${helper} !requiretty, !use_pty, env_reset
        alice,bob ALL=(root) NOPASSWD: NOSETENV: ${helper} ""
      '';
    assert
      enabled.environment.systemPackages == [
        package
        launcher
      ];
    assert
      enabled.environment.variables == {
        PORTHMEUS_PUBLISHER = "${launcher}/bin/porthmeus-publish";
      };
    assert
      launcher.text == ''
        #!${pkgs.runtimeShell}
        if [ "$#" -ne 0 ]; then
          echo 'porthmeus-publish accepts no arguments' >&2
          exit 2
        fi
        exec ${sudo} -n -u root -- ${helper}

      '';
    true;
in
checkModule self.nixosModules.default "/run/wrappers/bin/sudo"
&& checkModule self.darwinModules.default "/usr/bin/sudo"
