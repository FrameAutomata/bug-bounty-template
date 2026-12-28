#!/usr/bin/env python3
"""Test browsers for one program: a Firefox per test account and one Chromium for
account A, all behind Burp, each one visible to Claude through its own MCP server.

  tools/browsers.py setup [--accounts 3] [--no-chromium] [--burp N] [--firefox PATH]
  tools/browsers.py burp                    start this program's Burp
  tools/browsers.py start [a b c chromium]  open browsers that Claude can drive
  tools/browsers.py start --by-hand [a]     open one that it cannot (sign-ups)
  tools/browsers.py status

Burp and the browsers get the program's exclusions when they start. In a folder that was
imported with program-rules, Claude may not use them after a new one until they were
restarted; `start` and `status` say so.

Every program gets ports of its own, so several can be worked on at once:

  Burp proxy     8080 + N   N is the first number no other program uses
  Burp MCP       9876 + N
  Firefox        2828, 2829, ... one per account, never shared, and the
                 same plus 10000 for remote debugging
  Chromium       9322, 9323, ... one per program

Profiles hold live sessions, so they are kept outside the project folder, under
~/.local/share/bug-bounty/<folder name>/.
"""

import argparse
import base64
import fcntl
import functools
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "bug-bounty"
DATA = BASE / ROOT.name
CONFIG = DATA / "config.json"
BURP_FILE = DATA / "burp-project.json"
BURP_KEY = DATA / "burp-key.txt"
# OpenCode reads this beside opencode.json; kept out of git
OPENCODE_FILE = ROOT / ".opencode/opencode.json"

FIREFOX_MCP = "@mozilla/firefox-mcp@0.11.2"
# Its "slim" preset, plus what answers an alert() or confirm()
FIREFOX_TOOLS = "pages,snapshot,input,screenshot,utilities"
CHROMIUM_MCP = "chrome-devtools-mcp@1.17.0"
# As close to that as it gets: no scripts, and Burp has the traffic
CHROMIUM_MCP_FLAGS = (
    "--no-javascript-evaluation", "--no-category-performance", "--no-category-memory",
    "--no-category-network", "--no-usage-statistics", "--no-performance-crux",
    # Reading a console message would fetch these, maybe not through Burp
    "--no-source-maps")
CHROMIUM_FLAGS = (
    # Without this, sign-ins held in session cookies are lost
    "--restore-last-session",
    # Nothing past the proxy, and few background requests
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-background-networking", "--disable-component-update", "--disable-sync",
    "--disable-domain-reliability", "--no-pings",
    # Quiet start
    "--no-first-run", "--no-default-browser-check")
CERT_NAME = "Burp CA"
# Not Chrome's usual 9222, where Claude could end up in an everyday browser
PROXY, BURP_MCP, MARIONETTE, DEVTOOLS = 8080, 9876, 2828, 9322
# One account per letter, each with a toolbar colour so nobody mixes the windows up
COLOURS = {"a": "#2e7d32", "b": "#b26a00", "c": "#a52727", "d": "#1565c0", "e": "#6a1b9a"}

USER_JS = """\
// Bug bounty test profile: everything goes through Burp on 127.0.0.1:{proxy}
user_pref("network.proxy.type", 1);
user_pref("network.proxy.http", "127.0.0.1");
user_pref("network.proxy.http_port", {proxy});
user_pref("network.proxy.ssl", "127.0.0.1");
user_pref("network.proxy.ssl_port", {proxy});
user_pref("network.proxy.share_proxy_settings", true);
user_pref("network.proxy.failover_direct", false);
// No guessed or background requests
user_pref("network.prefetch-next", false);
user_pref("network.dns.disablePrefetch", true);
user_pref("network.predictor.enabled", false);
user_pref("network.http.speculative-parallel-limit", 0);
user_pref("browser.urlbar.speculativeConnect.enabled", false);
user_pref("browser.search.suggest.enabled", false);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("browser.newtabpage.activity-stream.feeds.telemetry", false);
// Quiet start
user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.startup.homepage", "about:blank");
// Reopen the last session: without it, sign-ins held in session cookies are lost
user_pref("browser.startup.page", 3);
user_pref("browser.newtabpage.enabled", false);
user_pref("toolkit.legacyUserProfileCustomizations.stylesheets", true);
// Remote control port, used only when started with --marionette
user_pref("marionette.port", {marionette});
"""


def die(message):
    sys.exit(f"browsers: {message}")


def burp_ports(number):
    """The proxy and MCP ports of Burp number `number`."""
    return PROXY + number, BURP_MCP + number


def browsers(config):
    """The control port of each browser, by the name `start` takes: an account's
    letter for its Firefox, or `chromium`."""
    chromium = config.get("chromium")
    return config["accounts"] | ({"chromium": chromium} if chromium else {})


def profile_dir(name):
    return DATA / (name if name == "chromium" else f"firefox-{name}")


def server_name(name):
    return {"a": "firefox", "chromium": "chromium"}.get(name, f"firefox-{name}")


def listening(port):
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


def free_port(first, taken):
    return next(p for p in range(first, first + 500) if p not in taken
                and not listening(p) and not listening(p + 10000))


def pref(profile, name):
    """The number user.js in `profile` gives a pref, or None."""
    try:
        text = (profile / "user.js").read_text()
    except OSError:
        return None
    found = re.search(rf'user_pref\("{re.escape(name)}", (\d+)\);', text)
    return int(found.group(1)) if found else None


def others():
    """Ports other programs use: (programs by proxy port, control ports).

    Profiles are read as well as config.json, since ones made by hand have none."""
    proxies, controls = {}, set()
    for profile in BASE.glob("*/firefox-*"):
        if profile.parent == DATA:
            continue
        proxy = pref(profile, "network.proxy.http_port")
        if proxy:
            proxies.setdefault(proxy, set()).add(profile.parent.name)
        marionette = pref(profile, "marionette.port")
        if marionette:
            controls.add(marionette)
    for config in BASE.glob("*/config.json"):
        if config.parent != DATA:
            saved = json.loads(config.read_text())
            proxies.setdefault(PROXY + saved["burp"], set()).add(config.parent.name)
            controls.update(browsers(saved).values())
    return proxies, controls


def free_burp(proxies):
    """The first Burp number that no program has and whose ports nothing uses."""
    return next(n for n in range(100) if PROXY + n not in proxies
                and not any(map(listening, burp_ports(n))))


def load_config(moving=False):
    if not CONFIG.exists():
        die("nothing is set up for this folder yet; run `tools/browsers.py setup`")
    config = json.loads(CONFIG.read_text())
    before = config["project"]
    if before != str(ROOT):
        if Path(before).exists():
            die(f"{DATA} belongs to {before}. Rename this folder, since profiles are "
                "kept by folder name.")
        if not moving:
            die(f"this folder used to be {before}; run `tools/browsers.py setup` again")
        print(f"Taking over the profiles of {before}, which is gone.")
    return config


def ask_guard(*command):
    """What a guard says about this project. The guards read scope.txt and
    program.md, so that nothing here can disagree with them about those files."""
    guard = subprocess.run(command, text=True, capture_output=True,
                           env={**os.environ, "CLAUDE_PROJECT_DIR": str(ROOT)})
    if guard.returncode != 0:
        die(guard.stderr.strip())
    return guard.stdout


def ask_scope_guard(*mode):
    """In an imported folder its answers come from the program's rules, wherever they are."""
    return ask_guard("bash", str(ROOT / ".claude/hooks/scope-guard"), *mode)


# Both are asked once, so that Burp's lists and the record of them hold the same.
@functools.cache
def scope_entries():
    """The hosts and ranges in scope.txt, "!" before the excluded ones."""
    return ask_scope_guard("--list").split()


@functools.cache
def path_rules():
    """(verb, host, path) for each rule about a path: `allow` limits a host to it, `deny`
    and `unclear` take it away."""
    return [tuple(line.split("\t")[:3]) for line in ask_scope_guard("--list-paths").splitlines()]


def denied():
    """What Burp and the browsers have to drop, as scope-guard compares it with the records."""
    return ([entry[1:] for entry in scope_entries() if entry.startswith("!")]
            + [f"{host} {path}" for verb, host, path in path_rules() if verb != "allow"])


def outdated(server):
    """Why scope-guard blocks the tools of `server`, a Burp or browser that runs, or ""."""
    return ask_scope_guard("--started", server).strip()


def warn_if_outdated(server):
    if reason := outdated(server):
        print(f"  {reason}")


# --- What Burp drops ---
# These become Java's regular expressions, for the path and query of a request. path-guard
# refuses a path when any server could read it as a denied one, and they catch the same
# spellings where a click or a redirect leads to one. Not caught, though path-guard refuses
# them: an escape whose own digits are escaped (%25%36d), one character that stands for
# several letters, and most paths that path-guard cannot read at all (%c0%af, %00).

ENCODED = "%(?:25)*"  # a % sign, itself encoded any number of times


def utf8(char):
    return ENCODED.join(f"{byte:02x}" for byte in char.encode())


def encoded(chars):
    """Any of `chars` as %XX or %uXXXX."""
    return f"(?:{ENCODED}(?:{'|'.join(f'{utf8(c)}|u{ord(c):04x}' for c in chars)}))"


# With the characters that path-guard or Unicode takes for a slash or a dot
HIDDEN_SLASH = r"(?:\\|" + encoded("/\\\u2215\u2044\u29f8\u2216\u29f5\uff0f\uff3c\ufe68") + ")"
SLASH = f"(?:/|{HIDDEN_SLASH})"
DOTS = ".\u2024\ufe52\uff0e"
DOT, TWO_DOTS = r"(?:\.|" + encoded(DOTS) + ")", encoded("\u2025")
# At the end of a name a server may drop these.
BLANKS = r"(?:\.|" + encoded(DOTS + "\u2025 ") + ")*+"
SEMICOLON = f"(?:;|{encoded(';')})"
# Slashes, with what may stand before one and be dropped: blanks, or `;x=1`. The groups give
# nothing back, or a long path could keep Burp busy for minutes.
GAP = f"(?>{BLANKS}(?:{SEMICOLON}[^/?]*?)?{SLASH})++"
# Where these lead depends on the server: `..`, and an encoded slash after a `;`. A host
# with denied paths loses them all.
UNSURE = (f"(?i)^[^?]*(?:{SLASH}(?![.]{{3}}){encoded(' ')}*(?:{DOT}{{2}}|{TWO_DOTS}){BLANKS}"
          f"(?:{SEMICOLON}[^/?]*)?(?:{SLASH}.*|[?].*)?|{SEMICOLON}[^/?;]*{HIDDEN_SLASH}.*)$")
LOOKALIKE = f"[c-f][0-9a-f](?:{ENCODED}[89ab][0-9a-f]){{1,3}}"  # any letter beyond ASCII


def letter(char):
    """`char` in either case, encoded, or as a character that Unicode folds to it."""
    forms = [*sorted({utf8(char), utf8(char.upper())}), "u[0-9a-f]{4}"]
    forms += [LOOKALIKE] if char.isascii() else []
    return f"(?:{re.escape(char)}|{ENCODED}(?:{'|'.join(forms)}))"


def denied_path(path):
    """A pattern for `path`, as path-guard lists it, and for all below it."""
    first, *rest = ("".join(GAP if char == "/" else letter(char) for char in part)
                    for part in urllib.parse.unquote(path).split("*"))
    middle = "".join(f"(?>[^?]*?{part})" for part in rest[:-1])
    end = f"[^?]*{rest[-1]}" if rest else ""
    return f"(?i)^{first}{middle}{end}(?:[^a-z0-9_-].*)?$"


def allowed_path(path):
    """A pattern for `path` and all below it. The page / passes too: Burp seems to judge a
    connection by it, and does not decrypt one that is out of scope."""
    path, below = re.escape(path[1:]).replace(r"\*", "[^/?]*"), r"(?:[/?].*)?"
    return f"^/(?:{path}{'.*' if path.endswith('/') else below})?$"


def host_pattern(entry, star=".*"):
    """`entry` of scope.txt for Burp. `star` is what a `*` inside stands for."""
    if entry == "*":
        return ".*"
    if "/" in entry:  # Burp takes an address range as it is
        return entry
    if entry.startswith("*.") and "*" not in entry[2:]:
        star = ".*"
    return "^" + star.join(map(re.escape, entry.split("*"))) + r"\.?$"


def twin_pattern(host):
    """The host of a path rule, with or without www, as path-guard matches it."""
    name = host.removeprefix("www.")
    if name.startswith("*."):
        return r"^(?:.*\.)?" + host_pattern(name[2:])[1:]
    return r"^(?:www\.)?" + host_pattern(name)[1:]


def burp_rules(host, *files):
    return [{"enabled": True, "protocol": protocol, "host": host, "file": file}
            for file in files for protocol in ("http", "https")]


def burp_scope():
    """The program's rules as Burp's include and exclude lists."""
    include, exclude, limits, bans = [], [], {}, {}
    for verb, host, path in path_rules():
        if verb == "allow":
            limits.setdefault(host, []).append(allowed_path(path))
        else:
            bans.setdefault(twin_pattern(host), []).append(denied_path(path))
    for entry in dict.fromkeys(scope_entries()):
        if entry.startswith("!"):
            exclude += burp_rules(host_pattern(entry[1:]), ".*")
        else:
            # As scope-guard matches it, a `*` inside is part of one label.
            include += burp_rules(host_pattern(entry, "[^.]*"), *limits.get(entry, ["^/.*"]))
    if not include:
        die("scope.txt has no in-scope hosts yet; fill it in first")
    for host, patterns in bans.items():
        # No path can be seen on a host that is out of scope, since Burp does not decrypt it.
        include += burp_rules(host, "^/$")
        exclude += burp_rules(host, UNSURE, *patterns)
    return include, exclude


def required_headers():
    """The `Name: value` headers program.md requires."""
    return ask_guard(sys.executable, "-I", str(ROOT / ".claude/hooks/traffic-guard"),
                     "--required-headers").splitlines()


def header_rules(headers):
    """Burp rules that send each header once: drop what the request has, then add."""
    rules = []
    for header in headers:
        name = header.partition(":")[0]
        for change in ({"string_match": f"^{name}:.*$", "string_replace": ""},
                       {"string_replace": header}):
            rules.append({"category": "regex", "comment": f"program.md: {name}",
                          "enabled": True, "rule_type": "request_header", **change})
    return rules


def burp_record(proxy):
    """Who last started the Burp on `proxy`, and with which headers and exclusions.
    Beside the program folders, since programs can share a Burp."""
    return BASE / f"burp-{proxy}.json"


def browser_record(server):
    """With which exclusions a browser was last started. scope-guard reads both records."""
    return DATA / f"started-{server}.json"


def loaded_headers(proxy):
    """The headers that Burp adds for this program's hosts."""
    try:
        record = json.loads(burp_record(proxy).read_text())
    except FileNotFoundError:
        return []
    return record["headers"] if record["project"] == str(ROOT) else []


def blocked_patterns():
    """The excluded hosts and paths as URL patterns, which cannot express an address
    range. Of a path they know the plain spelling alone: Burp drops the others."""
    hosts = [e[1:] for e in scope_entries() if e.startswith("!") and "/" not in e]
    # `host.` is the same host, but not to a pattern. A bare colon in an IPv6 address
    # would start a named group.
    names = [h + "{.}?" for h in hosts if ":" not in h]
    addresses = [f"[{h}]".replace(":", r"\:") for h in hosts if ":" in h]
    patterns = [f"*://{h}:*/*" for h in names + addresses]
    for verb, host, path in path_rules():
        if verb != "allow":
            host = host.removeprefix("www.")
            host = "{*.}?" + host[2:] if host.startswith("*.") else "{www.}?" + host
            path = re.sub(r"[:(){}+\\]", r"\\\g<0>", path)
            patterns += [f"*://{host}{{.}}?:*{path}{end}" for end in ("{/*}?", ".*")]
    return patterns


def write_burp_file(proxy, scope, shared, headers):
    """`shared`: another program uses this Burp too, so it must not hide what is
    outside this program's scope. What this program excludes is dropped all the same."""
    include, exclude = scope
    # Only in scope: a header that names the user is not for third parties.
    added = {"match_replace_rules": header_rules(headers),
             "match_replace_disable_out_of_scope": True} if headers else {}
    BURP_FILE.write_text(json.dumps({
        "proxy": {
            "request_listeners": [{
                "certificate_mode": "per_host", "custom_tls_protocols": [],
                "enable_http2": True, "listen_mode": "loopback_only",
                "listener_port": proxy, "running": True,
                "use_custom_tls_protocols": False}],
            "miscellaneous": {
                "disable_out_of_scope_logging_to_history_and_site_map": not shared},
            # Hosts outside the scope pass through without being decrypted.
            "ssl_pass_through": {
                "apply_to_out_of_scope_items": not shared, "rules": [],
                "automatically_add_entries_on_client_ssl_negotiation_failure": False},
            **added,
        },
        "target": {"scope": {"advanced_mode": True, "include": include,
                             "exclude": exclude}},
        # Everything else passes: with an empty include list Burp would drop it all.
        "project_options": {"connections": {"out_of_scope_requests": {
            "advanced_mode": True, "drop_all_out_of_scope": True, "scope_option": "custom",
            "include": burp_rules(".*", ".*"), "exclude": exclude}}},
    }, indent=2) + "\n")


def nix_shell(*packages):
    """A command prefix that adds packages from this folder's pinned nixpkgs."""
    return ["nix", "--no-warn-dirty", "shell", "--inputs-from", str(ROOT),
            *(f"nixpkgs#{p}" for p in packages), "--command"]


def trust_burp(profiles, proxy):
    """Make each Firefox profile accept the certificate of the Burp on `proxy`, and
    save the hash of its key for Chromium, whose certificates are not per profile."""
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    cert = direct.open(f"http://127.0.0.1:{proxy}/cert", timeout=10).read()
    if not cert.startswith(b"\x30\x82"):
        die(f"what listens on port {proxy} did not return a Burp certificate")
    certutil, openssl = subprocess.run(
        [*nix_shell("nssTools", "openssl"), "sh", "-c",
         "command -v certutil && command -v openssl"],
        stdout=subprocess.PIPE, text=True, check=True).stdout.split()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "burp.der"
        path.write_bytes(cert)
        for profile in profiles:
            db = ["-d", f"sql:{profile}"]
            if not (profile / "cert9.db").exists():
                subprocess.run([certutil, "-N", *db, "--empty-password"], check=True)
            # Replaced each time: Burp may have made a new one since.
            subprocess.run([certutil, "-D", *db, "-n", CERT_NAME],
                           stderr=subprocess.DEVNULL)
            subprocess.run([certutil, "-A", *db, "-n", CERT_NAME, "-t", "C,,",
                            "-i", str(path)], check=True)
        pem = subprocess.run([openssl, "x509", "-inform", "der", "-in", str(path), "-noout",
                              "-pubkey"], stdout=subprocess.PIPE, text=True, check=True).stdout
    key = base64.b64decode("".join(pem.splitlines()[1:-1]))
    BURP_KEY.write_text(base64.b64encode(hashlib.sha256(key).digest()).decode() + "\n")


def set_opencode(name, server):
    """Put `server` in OpenCode's list under `name`, or take it out when None."""
    config = json.loads(OPENCODE_FILE.read_text()) if OPENCODE_FILE.exists() else {}
    servers = config.setdefault("mcp", {})
    servers.pop(name, None)
    if server:
        servers[name] = server
    OPENCODE_FILE.parent.mkdir(exist_ok=True)
    OPENCODE_FILE.write_text(json.dumps(config, indent=2) + "\n")


def unregister(name):
    subprocess.run(["claude", "mcp", "remove", "--scope", "local", name], cwd=ROOT,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    set_opencode(name, None)


def register(name, target, env={}):
    """(Re)register an MCP server for this folder only, where the guards run: the
    one at `target`, a URL, or else started by the command `target`."""
    unregister(name)
    if isinstance(target, str):
        claude = ["http", name, target]
        opencode = {"type": "remote", "url": target}
    else:
        flags = [a for k, v in env.items() for a in ("-e", f"{k}={v}")]
        claude = ["stdio", name, *flags, "--", *target]
        opencode = {"type": "local", "command": list(target), "timeout": 60_000,
                    **({"environment": env} if env else {})}
    subprocess.run(["claude", "mcp", "add", "--scope", "local", "--transport", *claude],
                   cwd=ROOT, stdout=subprocess.DEVNULL, check=True)
    set_opencode(name, opencode)


def setup(args):
    for tool in ("claude", "nix"):
        shutil.which(tool) or die(f"{tool} is not on PATH; run this inside `nix develop`")
    if subprocess.run(["git", "-C", str(ROOT), "rev-parse"],
                      stderr=subprocess.DEVNULL).returncode != 0:
        die("this folder is not a git repository, so nix would copy all of it, findings "
            "included,\n  to its world-readable store; run `git init` and `git add -A` first")
    old = load_config(moving=True) if CONFIG.exists() else {}
    if DATA.exists() and not old:
        die(f"{DATA} exists but was not made by this script; move it away first")

    asked = args.firefox or old.get("firefox")
    firefox = next(filter(None, map(
        shutil.which, [asked] if asked else ["firefox-devedition", "firefox"])), None)
    if not firefox:
        die("no Firefox found; install one or pass --firefox PATH")
    firefox = os.path.abspath(firefox)
    scope, headers = burp_scope(), required_headers()

    proxies, taken = others()
    number = args.burp if args.burp is not None else old.get("burp")
    if number is None:
        number = free_burp(proxies)
    proxy, burp_mcp = burp_ports(number)

    BASE.mkdir(parents=True, exist_ok=True)
    BASE.chmod(0o700)
    DATA.mkdir(exist_ok=True)
    DATA.chmod(0o700)
    accounts = dict(old.get("accounts", {}))
    for letter in list(COLOURS)[:args.accounts or len(accounts) or 3]:
        if letter not in accounts:
            accounts[letter] = free_port(MARIONETTE, taken | set(accounts.values()))
    # nixpkgs has no Chromium for macOS.
    wanted = args.chromium
    if wanted is None:
        wanted = old.get("chromium", sys.platform == "linux")
    chromium = (old.get("chromium") or free_port(DEVTOOLS, taken)) if wanted else None
    config = {"project": str(ROOT), "burp": number, "firefox": firefox,
              "accounts": accounts, "chromium": chromium}
    CONFIG.write_text(json.dumps(config, indent=2) + "\n")
    write_burp_file(proxy, scope, proxy in proxies, headers)

    for letter, port in accounts.items():
        profile = profile_dir(letter)
        (profile / "chrome").mkdir(parents=True, exist_ok=True)
        profile.chmod(0o700)
        (profile / "user.js").write_text(USER_JS.format(proxy=proxy, marionette=port))
        (profile / "chrome/userChrome.css").write_text(
            f"/* Account {letter.upper()} */\n#navigator-toolbox, #nav-bar "
            f"{{ background-color: {COLOURS[letter]} !important; }}\n")

    register("burp", f"http://127.0.0.1:{burp_mcp}/mcp")
    npx = [*nix_shell("nodejs", "geckodriver"), "npx", "-y"]
    # Download everything now: Claude gives a server little time to start.
    subprocess.run([*npx, FIREFOX_MCP, "--version"], stdout=subprocess.DEVNULL, check=True)
    for letter, port in accounts.items():
        register(server_name(letter),
                 [*npx, "--prefer-offline", FIREFOX_MCP, "--connect-existing",
                  "--marionette-port", str(port), "--tools", FIREFOX_TOOLS])
    if chromium:
        # No connections ahead of a click, not even to a host that is then blocked.
        # Only in a new profile: Chromium keeps its own settings in this file.
        settings = profile_dir("chromium") / "Default/Preferences"
        if not settings.exists():
            settings.parent.mkdir(parents=True, exist_ok=True)
            settings.write_text(json.dumps({"net": {"network_prediction_options": 2}}))
        subprocess.run([*nix_shell("chromium"), "chromium", "--version"],
                       stdout=subprocess.DEVNULL, check=True)
        subprocess.run([*npx, CHROMIUM_MCP, "--version"], stdout=subprocess.DEVNULL,
                       check=True)
        register("chromium",
                 [*npx, "--prefer-offline", CHROMIUM_MCP,
                  "--browser-url", f"http://127.0.0.1:{chromium}", *CHROMIUM_MCP_FLAGS,
                  *(f"--blocked-url-pattern={p}" for p in blocked_patterns())],
                 env={"CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS": "1"})
        CONFIG.write_text(json.dumps(config | {"blocked": denied()}, indent=2) + "\n")
    else:
        unregister("chromium")

    print(f"Profiles and Burp settings are in {DATA}")
    print(f"This program's Burp: proxy on port {proxy}, MCP server on port {burp_mcp}")
    if proxy in proxies:
        print(f"Warning: {', '.join(sorted(proxies[proxy]))} uses that Burp too, so "
              "history and scope are mixed.\n  If it is running already, restart it with "
              "`tools/browsers.py burp`, or it may hide this program's traffic.\n  For a "
              f"separate one: tools/browsers.py setup --burp {free_burp(proxies)}")
    if not listening(proxy):
        print("\nNot finished: the browsers do not trust Burp yet.\n"
              "  1. tools/browsers.py burp\n"
              "  2. tools/browsers.py setup")
        sys.exit(1)
    trust_burp(map(profile_dir, accounts), proxy)
    print(f"The browsers trust the Burp on port {proxy}.")
    if not listening(burp_mcp):
        print(f"In Burp's MCP tab, set the server port to {burp_mcp} and switch "
              "Enabled on.")
    print("Restart Claude or OpenCode in this folder so that it loads the new servers.")


def burp(_args):
    proxy, burp_mcp = burp_ports(load_config()["burp"])
    if listening(proxy):
        die(f"something already listens on port {proxy}, probably this Burp")
    shutil.which("burpsuite") or die("burpsuite is not on PATH; run this inside `nix develop`")
    headers = required_headers()
    write_burp_file(proxy, burp_scope(), proxy in others()[0], headers)
    burp_record(proxy).write_text(json.dumps(
        {"project": str(ROOT), "headers": headers, "denied": denied()}) + "\n")
    launch(["burpsuite", f"--config-file={BURP_FILE}"])
    for header in headers:
        print(f"Burp adds `{header}` to requests for in-scope hosts.")
    print(f"Burp is starting with this program's scope and proxy port {proxy}.\n"
          "  1. If it offers to delete old temporary files, choose Leave: they may "
          "belong to\n     another Burp that is still running.\n"
          "  2. Keep `Temporary project in memory` and press Start Burp.\n"
          f"  3. In the MCP tab, set the server port to {burp_mcp} and switch "
          "Enabled on. An\n     `Address already in use` message before that is "
          "another program's Burp.\n"
          "Burp Community forgets the MCP settings when it closes.")


def launch(command):
    """Start a program that outlives this script. Burp's launcher asks to be killed
    with its parent, so a shell in between waits until its own parent is gone."""
    subprocess.run(["sh", "-c", '(while kill -0 $$; do sleep 0.05; done; exec "$@") &',
                    "sh", *command], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, start_new_session=True, check=True)


def running(name):
    """True while a browser has the profile open: Chromium then answers on a socket,
    Firefox holds a lock on a file. Their lock links can outlive them."""
    profile = profile_dir(name)
    try:
        if name == "chromium":
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(1)
                s.connect(os.readlink(profile / "SingletonSocket"))
            return True
        with open(profile / ".parentlock", "r+") as lock:
            fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (FileNotFoundError, ConnectionRefusedError):
        return False
    except OSError:
        return True
    return False


def state(name, port):
    if not running(name):
        return "closed"
    return "open for Claude" if listening(port) else "open by hand"


def firefox_command(config, name, port, by_hand):
    control = ["--marionette", "--remote-debugging-port", str(port + 10000)]
    return [config["firefox"], "--no-remote", "--profile", str(profile_dir(name)),
            *([] if by_hand else control)]


def chromium_command(config, name, port, by_hand):
    proxy, _ = burp_ports(config["burp"])
    red_green_blue = ",".join(map(str, bytes.fromhex(COLOURS["a"][1:])))
    return [*nix_shell("chromium"), "chromium", f"--user-data-dir={profile_dir(name)}",
            f"--proxy-server=http://127.0.0.1:{proxy}",
            f"--ignore-certificate-errors-spki-list={BURP_KEY.read_text().strip()}",
            f"--install-autogenerated-theme={red_green_blue}", *CHROMIUM_FLAGS,
            *([] if by_hand else [f"--remote-debugging-port={port}"])]


def start(args):
    config = load_config()
    ports = browsers(config)
    names = args.browsers or list(ports)
    unknown = set(names) - set(ports)
    if unknown:
        die(f"no such browser: {', '.join(sorted(unknown))}")
    proxy, _ = burp_ports(config["burp"])
    if not listening(proxy):
        die(f"Burp is not listening on port {proxy}, so no page would load; "
            "run `tools/browsers.py burp` first")
    if not BURP_KEY.exists():
        die("the browsers do not trust Burp yet; run `tools/browsers.py setup` again")
    if required_headers() != loaded_headers(proxy):
        die("Burp was not started with the header program.md requires now; close it, "
            "then run `tools/browsers.py burp`")
    if reason := outdated("burp"):
        die(reason)
    for name in names:
        port, server = ports[name], server_name(name)
        now = state(name, port)
        if now != "closed":
            print(f"{name}: already {now}; close the window to change that")
            warn_if_outdated(server)
            continue
        if not args.by_hand and listening(port):
            die(f"{name}: another program uses port {port}, and Claude would "
                "control that one instead; close it first")
        # The list for Chromium went into its MCP server, at the last setup.
        given = config.get("blocked", []) if name == "chromium" else denied()
        browser_record(server).write_text(json.dumps({"denied": given}) + "\n")
        if reason := outdated(server):
            die(f"{name} stays closed: {reason}")
        command = chromium_command if name == "chromium" else firefox_command
        launch(command(config, name, port, args.by_hand))
        print(f"{name}: opened" + (" by hand" if args.by_hand else
                                   f" for Claude as `{server}`"))


def status(_args):
    config = load_config()
    proxy, burp_mcp = burp_ports(config["burp"])
    for what, port in (("Burp proxy", proxy), ("Burp MCP", burp_mcp)):
        print(f"{what:11} port {port:<6} {'up' if listening(port) else 'DOWN'}")
    if listening(proxy):
        warn_if_outdated("burp")
    for name, port in browsers(config).items():
        what = "Chromium" if name == "chromium" else f"account {name.upper()}"
        now, server = state(name, port), server_name(name)
        print(f"{what:11} port {port:<6} {now} ({server})")
        if now != "closed":
            warn_if_outdated(server)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True, metavar="command")
    p = commands.add_parser("setup", help="make or refresh the profiles and MCP servers")
    p.add_argument("--accounts", type=int, metavar="COUNT",
                   choices=range(1, len(COLOURS) + 1),
                   help="how many test accounts (3, or as many as last time)")
    p.add_argument("--chromium", action=argparse.BooleanOptionalAction,
                   help="with or without Chromium (with, or as last time)")
    p.add_argument("--burp", type=int, choices=range(100), metavar="N",
                   help="use Burp number N instead of the first free one")
    p.add_argument("--firefox", metavar="PATH")
    p.set_defaults(run=setup)
    commands.add_parser("burp", help="start this program's Burp").set_defaults(run=burp)
    p = commands.add_parser("start", help="open the browsers")
    p.add_argument("browsers", nargs="*", metavar="browser",
                   help="an account's letter, or chromium (default: all)")
    p.add_argument("--by-hand", action="store_true",
                   help="without remote control, for sign-ups and CAPTCHAs")
    p.set_defaults(run=start)
    commands.add_parser("status", help="what is running").set_defaults(run=status)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
