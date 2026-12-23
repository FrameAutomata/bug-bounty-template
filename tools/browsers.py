#!/usr/bin/env python3
"""Test browsers for one program: a Firefox per test account, all behind Burp,
each one visible to Claude through its own MCP server.

  tools/browsers.py setup [--accounts 3] [--burp N] [--firefox PATH]
  tools/browsers.py burp                    start this program's Burp
  tools/browsers.py start [a b c]           open browsers that Claude can drive
  tools/browsers.py start --by-hand [a]     open one that it cannot (sign-ups)
  tools/browsers.py status

Every program gets ports of its own, so several can be worked on at once:

  Burp proxy     8080 + N   N is the first number no other program uses
  Burp MCP       9876 + N
  Firefox        2828, 2829, ... one per account, never shared, and the
                 same plus 10000 for remote debugging

Profiles hold live sessions, so they are kept outside the project folder, under
~/.local/share/bug-bounty/<folder name>/.
"""

import argparse
import fcntl
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "bug-bounty"
DATA = BASE / ROOT.name
CONFIG = DATA / "config.json"
BURP_FILE = DATA / "burp-project.json"

FIREFOX_MCP = "@mozilla/firefox-mcp@0.11.2"
# Its "slim" preset, plus what answers an alert() or confirm()
FIREFOX_TOOLS = "pages,snapshot,input,screenshot,utilities"
CERT_NAME = "Burp CA"
PROXY, BURP_MCP, MARIONETTE = 8080, 9876, 2828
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


def profile_dir(letter):
    return DATA / f"firefox-{letter}"


def server_name(letter):
    return "firefox" if letter == "a" else f"firefox-{letter}"


def listening(port):
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


def pref(profile, name):
    """The number user.js in `profile` gives a pref, or None."""
    try:
        text = (profile / "user.js").read_text()
    except OSError:
        return None
    found = re.search(rf'user_pref\("{re.escape(name)}", (\d+)\);', text)
    return int(found.group(1)) if found else None


def others():
    """Ports other programs use: (programs by proxy port, marionette ports).

    Profiles are read as well as config.json, since ones made by hand have none."""
    proxies, marionettes = {}, set()
    for profile in BASE.glob("*/firefox-*"):
        if profile.parent == DATA:
            continue
        proxy = pref(profile, "network.proxy.http_port")
        if proxy:
            proxies.setdefault(proxy, set()).add(profile.parent.name)
        marionette = pref(profile, "marionette.port")
        if marionette:
            marionettes.add(marionette)
    for config in BASE.glob("*/config.json"):
        if config.parent != DATA:
            saved = json.loads(config.read_text())
            proxies.setdefault(PROXY + saved["burp"], set()).add(config.parent.name)
            marionettes.update(saved["accounts"].values())
    return proxies, marionettes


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


def burp_scope():
    """scope.txt as Burp's include and exclude lists. scope-guard reads the file, so
    that Burp and the guard cannot disagree about it."""
    guard = subprocess.run(
        ["bash", str(ROOT / ".claude/hooks/scope-guard"), "--list"], text=True,
        capture_output=True, env={**os.environ, "CLAUDE_PROJECT_DIR": str(ROOT)})
    if guard.returncode != 0:
        die(guard.stderr.strip())
    include, exclude = [], []
    for entry in guard.stdout.split():
        rules = exclude if entry.startswith("!") else include
        host = entry.removeprefix("!")
        if host == "*":
            host = ".*"
        elif host.startswith("*."):
            host = r"^.*\." + re.escape(host[2:]) + "$"
        elif "/" not in host:  # Burp takes an address range as it is
            host = f"^{re.escape(host)}$"
        rules += [{"enabled": True, "protocol": p, "host": host, "file": "^/.*"}
                  for p in ("http", "https")]
    if not include:
        die("scope.txt has no in-scope hosts yet; fill it in first")
    return include, exclude


def write_burp_file(proxy, scope, shared):
    """`shared`: another program uses this Burp too, so it must not hide what is
    outside this program's scope."""
    include, exclude = scope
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
        },
        "target": {"scope": {"advanced_mode": True, "include": include,
                             "exclude": exclude}},
    }, indent=2) + "\n")


def nix_shell(*packages):
    """A command prefix that adds packages from this folder's pinned nixpkgs."""
    return ["nix", "--no-warn-dirty", "shell", "--inputs-from", str(ROOT),
            *(f"nixpkgs#{p}" for p in packages), "--command"]


def trust_burp(profiles, proxy):
    """Make each profile accept the certificate of the Burp on `proxy`."""
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    cert = direct.open(f"http://127.0.0.1:{proxy}/cert", timeout=10).read()
    if not cert.startswith(b"\x30\x82"):
        die(f"what listens on port {proxy} did not return a Burp certificate")
    certutil = subprocess.run(
        [*nix_shell("nssTools"), "sh", "-c", "command -v certutil"],
        stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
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


def register(name, transport, *target):
    """(Re)register an MCP server for this folder only, where the guards run."""
    claude = ["claude", "mcp"]
    subprocess.run([*claude, "remove", "--scope", "local", name], cwd=ROOT,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run([*claude, "add", "--scope", "local", "--transport", transport,
                    name, *target], cwd=ROOT, stdout=subprocess.DEVNULL, check=True)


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
    scope = burp_scope()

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
            accounts[letter] = next(
                p for p in range(MARIONETTE, MARIONETTE + 500)
                if p not in taken and p not in accounts.values()
                and not listening(p) and not listening(p + 10000))
    CONFIG.write_text(json.dumps({"project": str(ROOT), "burp": number,
                                  "firefox": firefox, "accounts": accounts},
                                 indent=2) + "\n")
    write_burp_file(proxy, scope, proxy in proxies)

    for letter, port in accounts.items():
        profile = profile_dir(letter)
        (profile / "chrome").mkdir(parents=True, exist_ok=True)
        profile.chmod(0o700)
        (profile / "user.js").write_text(USER_JS.format(proxy=proxy, marionette=port))
        (profile / "chrome/userChrome.css").write_text(
            f"/* Account {letter.upper()} */\n#navigator-toolbox, #nav-bar "
            f"{{ background-color: {COLOURS[letter]} !important; }}\n")

    register("burp", "http", f"http://127.0.0.1:{burp_mcp}/mcp")
    npx = [*nix_shell("nodejs", "geckodriver"), "npx", "-y"]
    # Download everything now: Claude gives a server little time to start.
    subprocess.run([*npx, FIREFOX_MCP, "--version"], stdout=subprocess.DEVNULL, check=True)
    for letter, port in accounts.items():
        register(server_name(letter), "stdio", "--", *npx, "--prefer-offline", FIREFOX_MCP,
                 "--connect-existing", "--marionette-port", str(port),
                 "--tools", FIREFOX_TOOLS)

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
    print("Restart Claude in this folder so that it loads the new servers.")


def burp(_args):
    proxy, burp_mcp = burp_ports(load_config()["burp"])
    if listening(proxy):
        die(f"something already listens on port {proxy}, probably this Burp")
    shutil.which("burpsuite") or die("burpsuite is not on PATH; run this inside `nix develop`")
    write_burp_file(proxy, burp_scope(), proxy in others()[0])
    launch(["burpsuite", f"--config-file={BURP_FILE}"])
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


def running(profile):
    """True while a Firefox has the profile open. It holds a lock on this file; its
    `lock` link says nothing, since that stays behind when it closes."""
    try:
        with open(profile / ".parentlock", "r+") as lock:
            fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return False


def state(letter, port):
    if not running(profile_dir(letter)):
        return "closed"
    return "open for Claude" if listening(port) else "open by hand"


def start(args):
    config = load_config()
    letters = args.accounts or list(config["accounts"])
    unknown = set(letters) - set(config["accounts"])
    if unknown:
        die(f"no such account: {', '.join(sorted(unknown))}")
    proxy, _ = burp_ports(config["burp"])
    if not listening(proxy):
        die(f"Burp is not listening on port {proxy}, so no page would load; "
            "run `tools/browsers.py burp` first")
    for letter in letters:
        port = config["accounts"][letter]
        now = state(letter, port)
        if now != "closed":
            print(f"{letter}: already {now}; close the window to change that")
            continue
        command = [config["firefox"], "--no-remote", "--profile", str(profile_dir(letter))]
        if not args.by_hand:
            command += ["--marionette", "--remote-debugging-port", str(port + 10000)]
        launch(command)
        print(f"{letter}: opened" + (" by hand" if args.by_hand else
                                     f" for Claude as `{server_name(letter)}`"))


def status(_args):
    config = load_config()
    for what, port in zip(("Burp proxy", "Burp MCP"), burp_ports(config["burp"])):
        print(f"{what:11} port {port:<6} {'up' if listening(port) else 'DOWN'}")
    for letter, port in config["accounts"].items():
        print(f"account {letter.upper()}   port {port:<6} {state(letter, port)} "
              f"({server_name(letter)})")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True, metavar="command")
    p = commands.add_parser("setup", help="make or refresh the profiles and MCP servers")
    p.add_argument("--accounts", type=int, metavar="COUNT",
                   choices=range(1, len(COLOURS) + 1),
                   help="how many test accounts (3, or as many as last time)")
    p.add_argument("--burp", type=int, choices=range(100), metavar="N",
                   help="use Burp number N instead of the first free one")
    p.add_argument("--firefox", metavar="PATH")
    p.set_defaults(run=setup)
    commands.add_parser("burp", help="start this program's Burp").set_defaults(run=burp)
    p = commands.add_parser("start", help="open the browsers")
    p.add_argument("accounts", nargs="*", metavar="account")
    p.add_argument("--by-hand", action="store_true",
                   help="without remote control, for sign-ups and CAPTCHAs")
    p.set_defaults(run=start)
    commands.add_parser("status", help="what is running").set_defaults(run=status)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
