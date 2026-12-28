{
  description = "Claude Code bug bounty workspace: scope-guarded agents, skills and the tools they call";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    # nixpkgs trails Claude Code releases, and the agent definitions name current
    # models. This flake packages the official binary and follows releases
    # closely. To use nixpkgs' claude-code instead, drop the input and overlay.
    claude-code = {
      url = "github:sadjow/claude-code-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      claude-code,
    }:
    let
      inherit (nixpkgs) lib;

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      pkgsFor = lib.genAttrs systems (
        system:
        import nixpkgs {
          inherit system;
          overlays = [ claude-code.overlays.default ];
          # The unfree packages in the shell, by name, so nothing else unfree
          # can come in with them.
          config.allowUnfreePredicate =
            pkg:
            builtins.elem (lib.getName pkg) [
              "burpsuite"
              "claude-code"
              "codeql"
            ];
        }
      );

      forAllSystems = f: lib.genAttrs systems (system: f pkgsFor.${system});

      # Tools nixpkgs cannot build for a system although their metadata does not
      # say so. Anything else that fails to evaluate should fail out loud.
      unbuildable = {
        aarch64-linux = [ "apktool" ];
        aarch64-darwin = [ "burpsuite" ];
      };

      tools =
        pkgs: with pkgs; [
          # The agent, and what its guard hooks run on. Spelled out because the
          # flake input of the same name would win over `with pkgs`.
          pkgs.claude-code
          bashInteractive
          jq
          python3

          # Recon
          subfinder
          dnsx
          httpx # ProjectDiscovery's, not the Python library's client
          katana
          gau
          ffuf
          arjun
          # No nuclei-templates beside it: nuclei fetches and updates its own.
          nuclei
          interactsh
          seclists

          # Source review. The skills' helper scripts call uv, rg and fd.
          semgrep
          codeql
          trufflehog
          gitleaks
          uv
          ripgrep
          fd

          # Opening up client code: extensions, desktop apps, Android packages
          unzip
          p7zip
          file
          asar
          jadx
          apktool

          # Proxies, each with an MCP add-on the agents can use
          burpsuite
          zap

          curl
          git
          which
        ];
    in
    {
      devShells = forAllSystems (
        pkgs:
        let
          inherit (pkgs.stdenv) hostPlatform;
          usable =
            p:
            lib.meta.availableOn hostPlatform p
            && !builtins.elem (lib.getName p) (unbuildable.${hostPlatform.system} or [ ]);
          split = lib.partition usable (tools pkgs);
        in
        {
          default = pkgs.mkShellNoCC {
            # One folder of commands. Adding the packages themselves would put
            # their Python dependencies on PYTHONPATH, and a second `httpx`
            # (the library's client) on PATH.
            packages = [
              (pkgs.buildEnv {
                name = "bounty-tools";
                paths = split.right;
                pathsToLink = [ "/bin" ];
              })
            ];
            SECLISTS = "${pkgs.seclists}/share/wordlists/seclists";
            # Name what this system goes without, rather than leave it to be
            # found mid-hunt.
            shellHook = lib.optionalString (split.wrong != [ ]) ''
              echo "Not available on this system: ${lib.concatMapStringsSep " " lib.getName split.wrong}" >&2
            '';
          };
        }
      );

      # `nix run <this flake>#new -- <dir>`. Not a `templates` output: `nix flake
      # init` drops the executable bit, and skills run their scripts directly.
      apps = forAllSystems (pkgs: {
        new = {
          type = "app";
          meta.description = "Create a writable program folder from this template";
          program = lib.getExe (
            pkgs.writeShellApplication {
              name = "new-program";
              runtimeInputs = [
                pkgs.coreutils
                pkgs.git
              ];
              text = ''
                if [ $# -ne 1 ]; then
                  echo "usage: nix run <this flake>#new -- <new directory>" >&2
                  exit 64
                fi
                dest=$1
                if [ -e "$dest" ] && [ -n "$(ls -A "$dest")" ]; then
                  echo "new-program: $dest exists and is not empty" >&2
                  exit 73
                fi
                mkdir -p "$dest"
                cp -r ${self}/. "$dest/"
                chmod -R u+w "$dest"
                # A git repository, so that `nix develop` in it copies only
                # tracked files to the world-readable store, never the recon
                # output and findings that .gitignore lists.
                git -C "$dest" init -q
                git -C "$dest" add -A
                echo "new-program: created $dest"
                echo "Next: fill in scope.txt, program.md and rate-limit.txt, then 'nix develop' and 'claude'."
              '';
            }
          );
        };
      });

      checks = forAllSystems (
        pkgs:
        let
          # The tests also start the commands by their name, and a build has no
          # /usr/bin/env for them.
          test =
            name: command:
            pkgs.runCommand name
              {
                nativeBuildInputs = [
                  pkgs.jq
                  pkgs.python3
                ];
                src = lib.fileset.toSource {
                  root = ./.;
                  fileset = lib.fileset.unions [
                    ./.claude/hooks
                    ./.claude/settings.json
                    ./tools
                  ];
                };
                # For the tests that talk to a server of their own.
                __darwinAllowLocalNetworking = true;
              }
              ''
                cp -r "$src" work
                chmod -R u+w work
                cd work
                patchShebangs tools
                ${command}
                touch $out
              '';
        in
        {
          guards = test "guard-tests" "bash .claude/hooks/test-guards.sh";
          path-guard = test "path-guard-tests" "python3 -I .claude/hooks/test-path-guard.py";
          bounty-scope = test "bounty-scope-tests" "python3 -I tools/bounty_scope/tests/run.py";
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);
    };
}
