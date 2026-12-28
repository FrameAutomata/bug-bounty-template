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

On a machine with the scope service, HackerOne programs do not need step 1 for
`scope.txt`: see [Rules from HackerOne](#rules-from-hackerone-optional).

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
fetch or browser call that names a `!` host. A URL with a path in `scope.txt`, such as
`https://app.example.com/api`, allows that host only at that path and below it.

`.claude/hooks/path-guard` does the same for paths to stay away from. List them in a file
`paths.txt`, one on a line:

    deny app.example.com /merchant
    unclear app.example.com /beta

`unclear` is for a path where the program's words can be read two ways. Both are blocked,
with all that lies below them and in every spelling that a server could read that way
(`%2e`, `..`, `//`, letter case). `nuclei`, `katana` and `arjun` are refused on such a
host, because they pick their own paths. The file can only take away, never allow. It is
optional, and the template does not have it.

`.claude/hooks/traffic-guard` enforces `rate-limit.txt` on scanners, allows one
scanner at a time, checks `-l` target lists against `scope.txt`, blocks unpaced
`curl`, keeps the offline agents offline and stops the usual writes to the rule
files. It also refuses to start another agent, or a container that mounts more than
this folder.

`.claude/hooks/closed-domains.txt` names domains where each customer has a host of
their own. The guards refuse every host under one to every tool, unless `scope.txt`
lists it, and refuse to list the hosts under one. A `read` line lets pages of one host
be opened, and nothing more. The file is optional, and the template does not have it.

`.claude/settings.json` lets passive recon, read-only proxy calls, `check-scope` and
`sync-program` run without prompting, asks before scans, crawlers, fuzzers and
Intruder, refuses ZAP's scans and spiders, and turns off bypass-permissions mode.
`sync-program` with any `--` option still asks: those are for the tests, and one of
them names a program to run. `httpx` is not on either list: the two guards are what
hold it.

What they do not do:

- They read commands as text. A script's own requests are invisible to them, as
  are targets read from stdin, and there are spellings they will not recognize.
- They do not measure the request rate of Burp, ZAP or a browser.
- Names are not resolved, so a hostname pointing into an excluded IP range is not
  caught.
- If a program bans automated scanning, move the scanner entries in
  `.claude/settings.json` from `ask` to `deny`, and add `Bash(httpx *)` there. In an
  imported folder (next section) the guards see to that.

`nix flake check` runs all tests. One by one:

```bash
bash .claude/hooks/test-guards.sh
python3 -I .claude/hooks/test-path-guard.py
python3 -I tools/bounty_scope/tests/run.py
```

OpenCode runs the guards through a plugin (below). Other agents that do not run Claude
Code hooks are unguarded: do not send live traffic from them.

## Rules from HackerOne (optional)

By hand, you copy a program's scope and rules into its folder and keep them current. The
scope service does that for you: it fetches the program from HackerOne and turns it into
rules, and the guards read those instead of the files in the folder. The service is a
NixOS module,
[`bounty-scope.nix`](https://github.com/FrameAutomata/nix-config/blob/main/modules/workstation/bounty-scope.nix),
and the README there says how to install it. Without it, skip this section: everything
else works as described.

### Import a program

```bash
sync-program <handle>
sudo /run/current-system/sw/bin/program-rules import <handle> ~/bug-bounty/<program>
```

`<handle>` is the program's name in its HackerOne address. The first command fetches the
program from HackerOne, never from the program's own hosts, and **gives its text to
Claude**, who picks out the rules: the policy, the notes on assets, the exclusions and the
announcements. If the program does not want its data in an AI, say so before the first
sync, and none of its text is sent:

```bash
sudo /run/current-system/sw/bin/program-rules reader <handle> off
```

The second command shows what the sync found, with the line behind each rule. Then `all`
accepts what is clear and asks one by one about the rest, `pick` asks about everything,
and `quit` writes nothing. Compare the list with the program's page on HackerOne before
you accept it.

- **AI tools** are always a question of their own, because silence is no permission.
  Until you say yes, nothing can be sent to its hosts. The question comes back only when
  the lines about it change. If you say never, or the policy bans AI tools, new text of
  the program is no longer given to Claude either. A yes to AI tools ends that. Once the
  text has changed, `approve` cannot ask you about them, so turn the reader on first
  (next point).
- **Without a reader**, hosts and exclusions still come from HackerOne, but testing stops
  as soon as there is text that nobody has read. To start it again, run
  `program-rules reader <handle> on` the same way, then `sync-program <handle>`. That
  holds until there is a new ban.
- **Hosts.** `all` takes over the hosts that both HackerOne and your `scope.txt` have.
  One that only HackerOne has is skipped: say yes to it under `pick`. One that only your
  file has is left out, unless you say that it is your own machine. Your `!` lines all
  stay.
- **A new folder** with an empty `scope.txt` has no host after the import. Run
  `program-rules approve` next (below) to let them in.
- `scope.txt` becomes a link to the new rules, and `rules` a link to all of them. Your
  old file is kept as `scope-notes.md`. From then on, do not edit `scope.txt`.
- `program.md` and `rate-limit.txt` stay yours. If the policy names a lower rate than
  yours, the lower one counts. If it asks for a header, testing waits until `program.md`
  has it.

| In `rules/` | Holds |
|---|---|
| `rules.md` | Each bug type and method: allowed, not rewarded, unclear or banned, with the line and its link |
| `pending.md` | What waits for your answer |
| `scope.txt`, `paths.txt`, `repos.txt` | Hosts, paths and source code, in and out |
| `other-assets.md` | What no guard can check, such as mobile apps |

"Not rewarded" means that a report earns nothing, so the agent drops the lead. "Unclear"
means no until you answer.

### From day to day

- Claude Code syncs by itself when a session starts in an imported folder. Data older
  than 24 hours, or a failed sync, stops all testing there until `sync-program <handle>`
  works again.
- A new restriction holds at once. New hosts, paths and permissions wait for you, and so
  do restrictions that went away. A host or repo that HackerOne removed and lists again
  counts as new. The first command shows them, the second lets you decide:

  ```bash
  program-rules show <handle>
  sudo /run/current-system/sw/bin/program-rules approve <handle>
  ```

- Burp and the browsers read the exclusions when they start. After a new one they stay
  blocked until you restart them, and the message says how.
- Before the agent follows a lead, it runs `check-scope <url or repo> <bug type>
  <method>`. The answer is yes, no or ask, with the rule behind it. It only explains: the
  guards decide, and a yes does not get past them.
- Work in the imported folder itself. A copy of it is blocked.

### What it cannot do

- Bug types, social engineering and the rules for test accounts are checked by
  `check-scope` only. No guard can see which bug a request is looking for.
- The policy is read by a model, and searched for telling words. A ban that both miss
  goes unnoticed, so read the policy once yourself.
- `reader <handle> off` holds for the scope service. A Claude Code session that you start
  in the folder is told to leave the program's texts alone, but nothing stops it from
  reading them.
- Some programs also take reports on assets that they do not list. No such host is ever
  added by itself.

## OpenCode, with free models

The same skills, agents and guards work in [OpenCode](https://opencode.ai), on the
free models of its Zen service. OpenCode is not in the dev shell: install it, then
run `opencode` in the program folder, inside `nix develop`. It needs OpenCode 2: on
1.x the plugin does not work, and the session can only read. Tested with 2.5.1.

| Agent | In Claude Code | In OpenCode |
|---|---|---|
| main session, `opus-hunter` | Opus 5.6 | DeepSeek V4.1 Flash, max |
| `mythos-auditor` | Mythos 5.2 | DeepSeek V4.1 Flash, max |
| `sonnet-recon`, `sonnet-reporter` | Sonnet 5.6 | DeepSeek V4.1 Flash, high |
| `haiku-triage` | Haiku 5.5 | MiMo V2.6 Flash |

**These are not equals.** On the Artificial Analysis Intelligence Index (December
2026) DeepSeek V4.1 Flash scores 40 at max, between Haiku 5.5 at max (34) and
Sonnet 5.6 at low effort (46). Opus 5.6 scores 65. Expect more missed bugs and
more false leads, and validate every finding with care. The agents keep their
names, so the `hunt` skill reads the same.

**Your data.** A hunt sends the model scope, findings, traffic and test-account
tokens. `opencode.json` allows only three models, for which OpenCode states zero
retention and no training: the two above and `hy4-flash-free`. OpenCode 2 ignores
that list by itself, so the plugin applies it: if the model picker shows others, the
plugin did not load, and you should stop. Several other free models keep or train on
what you send, so check [the Zen page](https://opencode.ai/docs/zen/) before adding
one, and again now and then: free offers end and terms change. Some programs forbid
sending their data to third-party AI at all.

How it works:

- `.opencode/plugins/guards.js` runs both guard scripts before every tool call,
  subagents' included, and builds the permissions and agents from `.claude/`.
- `opencode.json` denies everything but reading, and the plugin opens it up. If
  the plugin does not load, nothing can be run or sent.
- What waits for a click in Claude Code waits here too, and so does any command or
  MCP tool that `.claude/settings.json` does not allow. There is no auto mode:
  never use `--auto`, which approves all of it. "Allow always" is kept for the
  project, for later sessions too.
- Tools the guards cannot check stay locked: Code Mode (`execute`), automations,
  OpenCode's own browser, worktrees, moving a session, and whatever a later release
  adds. MCP tools are called directly instead. The `explore` agent can only read.
- `.opencode/models.json` sets each agent's model.
- `tools/browsers.py setup` writes the browser and Burp servers to
  `.opencode/opencode.json`. Add ZAP there by hand, under `mcp`, with the name
  `zap`.

What is missing: the skills' `Workflow` scripts and slash commands, such as
`/insecure-defaults:audit`, and their own helper agents, such as
`function-analyzer`. The skills' instructions themselves load.

## Test browsers and Burp (optional)

`tools/browsers.py` gives Claude a Firefox for each test account, so it can click
through the site itself, compare what two accounts see, and read the traffic in
Burp. A Chromium for account A shows whether a bug works in that engine too. It
needs Firefox or Firefox Developer Edition (`--firefox PATH` for another one) and
Burp's "MCP Server" extension from the BApp store, installed once. Chromium comes
from this flake's nixpkgs, about 1.7 GB unpacked; `--no-chromium` leaves it out.

In the program folder, inside `nix develop`, with `scope.txt` filled in:

```bash
tools/browsers.py setup          # three accounts and Chromium;
                                 # --accounts 2 for fewer
tools/browsers.py burp           # Burp with this program's scope and ports;
                                 # it prints three things to do in the window
tools/browsers.py setup          # again, so that the browsers trust Burp
tools/browsers.py start --by-hand
```

Sign up or sign in to one test account per window yourself, and to account A again
in Chromium. Sites can tell when a browser is under remote control, so do sign-ups
and CAPTCHAs in this mode. Then close the windows, reopen them for Claude, and
restart Claude:

```bash
tools/browsers.py start
claude
```

| Account | MCP server | Toolbar |
|---|---|---|
| A | `firefox` | green |
| B | `firefox-b` | orange |
| C | `firefox-c` | red |
| A, in Chromium | `chromium` | green |

After a reboot: `burp`, then `start`. `status` shows what is running.

Burp asks before Claude reads its history or sends a request. If Claude is to work
while you are away, tick "Always allow HTTP history access" in the MCP tab and list
the program's hosts under "Auto-Approved HTTP Targets", or it waits for a click.
Leave "Enable tools that can edit your config" off.

The `ask` list in `.claude/settings.json` waits for a click too, even in auto mode,
and one waiting prompt can stop the whole session until you are back. It covers
nuclei, ffuf, katana, arjun, trufflehog, Burp Intruder and settings, and edits to
`scope.txt`, `rate-limit.txt`, `program.md`, `.claude/` and OpenCode's files. Before you leave,
have Claude run what it needs from that list, and tell it to skip the rest until you
return.

- Use new passwords and nothing personal in these browsers. Burp records what is
  typed into them, Claude can read any open tab, and both end up in local logs.
- The profiles stay signed in. They are in `~/.local/share/bug-bounty/<folder>/`,
  outside the project. When you are done with a program, delete that folder and
  run `claude mcp remove NAME` in the program folder for `burp`, `chromium` and
  each `firefox` server: the next program gets the same ports.
- The scope guard stops browser calls that name a `!` host. It does not stop
  other hosts missing from `scope.txt`, or a link or redirect that leads to one.
- In Chromium, links and redirects to a `!` host are blocked too, from Claude's first
  call on: not while you browse by hand, and not in tabs that reopen at the start.
  A `!` address range is not blocked. Run `setup` again after changing a `!` line.
- Burp Community keeps no project, so its history and MCP settings are gone when
  it closes. Loading the scope is what `browsers.py burp` is for.
- Burp adds each `Required header:` in `program.md` to the browsers' requests for
  in-scope hosts. After changing one, close Burp and run `burp` again; `start`
  refuses until you have. Requests that Claude sends with Burp's MCP tools do not
  go through the proxy, so Claude has to write the header into them; the traffic
  guard blocks one without it. It also refuses WebFetch, Firecrawl, Claude in
  Chrome and Playwright on in-scope hosts, since they pass no Burp.
- Burp Community throttles Intruder and has no Collaborator; `interactsh-client`
  covers out-of-band checks.

### Several programs at once

Give each program its own folder and its own Claude session. `setup` picks ports
no other program uses, so each one gets its own browsers and its own Burp, with
only its own scope and history. The MCP servers are registered for that folder
alone, which is also where its guards run. Each session counts only its own
scanners against the rate limit, so never run two sessions on the same program.

When a second Burp starts, it offers to delete old temporary files. Choose Leave:
the first Burp's history is in one of them.

`setup --burp 0` shares the Burp on the standard ports (8080 and 9876) instead.
Then every session can read every program's history, sign-ins included. If that
Burp was already running, restart it with `burp`, or it may hide the traffic of
the program that joined. A shared Burp adds the required header only for the
program whose `burp` command started it, and `start` refuses the others that
need one.

### ZAP

Install "MCP Integration" from the ZAP Marketplace, take the key from its options
page, then, in the program folder:

    claude mcp add --scope local --transport http zap https://localhost:8282 --header "Authorization: <key>"

Its "Secure Only" option rejects plain `http`. Keep port 8282 on localhost.

Burp stays the main proxy. ZAP is worth adding for its passive scanner, which Burp
Community lacks: it checks traffic that is already passing and sends nothing itself.
To put it behind Burp (browser, Burp, ZAP, target):

1. In ZAP's options, under Local Servers/Proxies, change the main proxy's port from
   8080, which Burp uses, to a free one such as 8180.
2. Make a context that includes the hosts in `scope.txt` and excludes its `!` hosts.
   Then tick "Only scan messages in scope" in the passive scanner options, and choose
   Protected Mode in the toolbar. Without a context in scope there are no alerts.
3. In Burp, open Settings > Network > Connections > Upstream proxy servers and tick
   "Override options for this project only", or every other program's Burp sends its
   traffic to this ZAP too. Add a rule for each `!` host with the proxy host left
   blank, then below those a rule for each in-scope host with proxy host `127.0.0.1`
   and ZAP's port. The first match wins.

Do not use `*` as the destination host. Burp passes hosts outside the scope through
undecrypted, so the browser would meet ZAP's certificate there and refuse it.

- Burp Community forgets these rules when it closes: add them again each time. While
  they are in place and ZAP is not running, in-scope requests fail.
- Leave ZAP's spiders and active scan alone: nothing holds them to the rate limit.
- Take the rules out for request smuggling and other tests that depend on the exact
  bytes or HTTP version sent, since ZAP may change them on the way.
- ZAP's session holds the test accounts' tokens, like Burp's history. Start a new one
  for each program, outside the project folder, and delete it when you are done.
- Run ZAP for one program at a time.

The hooks and permission rules expect the server names `zap`, `burp`,
`playwright`, `firefox`, `chromium`, `firefox-<name>` and `chromium-<name>`; a
browser server under another name is not checked.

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
