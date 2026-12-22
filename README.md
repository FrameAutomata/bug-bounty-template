# Bug bounty workspace for Claude Code

A folder you create once per program. It holds the program's scope and rules,
hooks that block testing traffic outside them, agents that split the work across
Claude models, bug bounty and source-review skills, and a Nix flake with the
tools they call.

Only test programs you are authorized to test, within their rules. The guards
catch mistakes; they are not a sandbox, and you stay responsible for what is
sent.

## Requirements

- [Nix](https://nixos.org/download) with flakes. If `nix flake` is refused, add
  `experimental-features = nix-command flakes` to `~/.config/nix/nix.conf`.
- A Claude account. Claude Code signs you in the first time it runs.

## Start a program

From a clone of this repository:

```bash
nix run .#new -- ~/bug-bounty/<program>
cd ~/bug-bounty/<program>
```

Then:

1. Put the in-scope hosts in `scope.txt`, the program's rules in `program.md` and
   its requests-per-second limit in `rate-limit.txt`. Until they are filled in,
   testing is blocked.
2. `nix develop` (or `direnv allow`, if you use direnv with flakes).
3. `claude`. Accept the trust dialog, or the project's skills and permission
   rules do not load. Then ask for a hunt, or run `/hunt`.

The first `nix develop` downloads about 2 GB. `nix run .#new` makes a fresh git
repository with everything staged and nothing committed. Use it instead of `cp`:
`nix develop` in a folder that is not a git repository copies all of it,
findings included, into the Nix store, which every user on the machine can read.

Tracked files are copied there too, `scope.txt` and `program.md` among them.
Keep passwords out of them, and on a shared machine remember that a private
program's scope can be read from the store.

## What is in the dev shell

| | |
|---|---|
| Agent | Claude Code, `jq`, `python3` (the guards need both) |
| Recon | subfinder, dnsx, httpx, katana, gau, ffuf, arjun, nuclei, interactsh, SecLists (`$SECLISTS`) |
| Source review | semgrep, CodeQL, trufflehog, gitleaks, ripgrep, fd, uv |
| Client apps | unzip, 7z, file, asar, jadx, apktool |
| Proxies | Burp Suite Community, ZAP |

It builds for x86_64 Linux. On aarch64 Linux it leaves out apktool, and on Apple
silicon macOS it leaves out CodeQL, Burp and ZAP; it says so when it starts.
Only the x86_64 Linux shell has been built and run.

Claude Code, Burp Suite and CodeQL are unfree. The flake allows those three by
name. CodeQL has its own licence terms, which limit use on code that is not open
source: read them before pointing it at a target.

Claude Code comes from
[sadjow/claude-code-nix](https://github.com/sadjow/claude-code-nix), a
third-party flake that follows releases more closely than nixpkgs. `flake.nix`
says how to drop it.

Run `nix flake update` now and then. `nuclei -update-templates` fetches nuclei's
templates.

## Models

| Agent | Model | Job | Sends traffic |
|---|---|---|---|
| main session | Opus 5.6, high effort | plan, discover, hunt | yes |
| `opus-hunter` | Opus 5.6 | deep dive on one lead | yes |
| `sonnet-recon` | Sonnet 5.6 | recon, nuclei templates, HTTP history | yes |
| `sonnet-reporter` | Sonnet 5.6 | report drafts | no |
| `haiku-triage` | Haiku 5.5 | filter lists, classify endpoints, summarize output | no |
| `mythos-auditor` | Mythos 5.2 | escalation when stuck, white-box audit | no |

Each agent's model is the `model:` line in `.claude/agents/`.

- Mythos 5.2 is not open to every account. Without access, change the line in
  `mythos-auditor.md` to `claude-fable-5-2` or `claude-opus-5-6`.
- `switchModelsOnFlag` is off, so a safety flag asks you (or fails the subagent)
  instead of moving the work to another model.
- Behind an API gateway that serves one model, set
  `CLAUDE_CODE_SUBAGENT_MODEL_FORCE=1` to run the agents on it too.

## Guards

`.claude/hooks/scope-guard` blocks Burp and ZAP calls, and the URLs, hosts and IP
ranges given to testing tools, that aim outside `scope.txt`, and any command,
fetch or browser call that names a `!` host.

`.claude/hooks/traffic-guard` enforces `rate-limit.txt` on scanners, allows one
scanner at a time, checks `-l` target lists against `scope.txt`, blocks unpaced
`curl`, keeps the offline agents offline and stops the usual shell writes to the
rule files.

`.claude/settings.json` lets passive recon and read-only proxy calls run without
prompting, asks before scans, crawlers, fuzzers and Intruder, and turns off
bypass-permissions mode.

What they do not do:

- They read commands as text. A script's own requests are invisible to them, as
  are targets read from stdin, and there are spellings they will not recognize.
- They do not measure the request rate of Burp, ZAP or a browser.
- Names are not resolved, so a hostname pointing into an excluded IP range is not
  caught.
- If a program bans automated scanning, move the scanner entries in
  `.claude/settings.json` from `ask` to `deny`.

Test them with `bash .claude/hooks/test-guards.sh`, or `nix flake check`. OpenCode
and other agents that do not run Claude Code hooks are unguarded: do not send
live traffic from them.

## Proxy and browser MCP servers (optional)

The agents work without these. The hooks and permission rules expect the server
names `zap`, `burp`, `playwright` and `firefox`; a browser server under another
name is not checked.

- **Burp**: install the "MCP Server" extension from the BApp store, then

      claude mcp add --scope user --transport http burp http://127.0.0.1:9876/mcp

- **ZAP**: install "MCP Integration" from the ZAP Marketplace, take the key from
  its options page, then

      claude mcp add --scope user --transport http zap https://localhost:8282 --header "Authorization: <key>"

  Its "Secure Only" option rejects plain `http`. Keep port 8282 on localhost.

Burp Community throttles Intruder and has no Collaborator; `interactsh-client`
covers out-of-band checks.

## Skills

- `hunt`, `nuclei-template`, `validate-finding` and `report-writing` are the
  workflow: handoffs, custom templates, proof before "confirmed", and the report
  draft. Findings go in `findings/`.
- `web-hunting` holds bug-class playbooks.
- Ten Trail of Bits plugins cover source review: audit-context-building,
  static-analysis, variant-analysis, differential-review, insecure-defaults,
  cvss-scoring, semgrep-rule-creator, sharp-edges, vulnerability-triage-brocards
  and fp-check. They load from `.claude/skills/`, with nothing to install, and
  appear as `/<plugin>:<skill>`. fp-check is off by default because it adds a
  model call to every turn. Do not also install these from the marketplace: that
  copy would take precedence and bring back pre-approved shell access.

## Licence

MIT for this repository's own files (`LICENSE`). Vendored skills keep their own
licences, including CC BY-SA 4.0 for the Trail of Bits plugins; see
`THIRD-PARTY.md`.
