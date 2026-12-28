#!/usr/bin/env python3
"""Tests for path-guard, against made-up programs. No command here is ever run and nothing
is sent.
  python3 -I .claude/hooks/test-path-guard.py
"""

import contextlib
import io
import json
import os
import random
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
from urllib.parse import unquote

HOOKS = os.path.dirname(os.path.realpath(__file__))
GUARD = os.path.join(HOOKS, "path-guard")
guard = runpy.run_path(GUARD)

SCOPE = """\
*.prog.test
!no.prog.test
https://lim.other.test/api   # asset 7
apex.test
www.apex.test
203.0.113.0/24
http://198.51.100.7/api
"""
PATHS = """\
# verb   host            path               # source
deny     a.prog.test     /merchant          # asset 101
deny     a.prog.test     /orders/drive/*    # asset 102
unclear  a.prog.test     /lives             # policy policy 12
deny     lim.other.test  /api/internal      # asset 103
deny     apex.test       /merchant          # asset 104
deny     203.0.113.9     /merchant          # asset 105
deny     git.prog.test   /acme/tool         # asset 106
deny     git.prog.test   /*/acme/tool       # asset 106
"""

folder = tempfile.mkdtemp()
total = failures = 0


def check(what, got, want):
    global total, failures
    total += 1
    if got != want:
        failures += 1
        print(f"FAIL {what}\n     want {want!r}\n     got  {got!r}")


def write(name, text):
    path = os.path.join(folder, name)
    with open(path, "wb") as handle:
        handle.write(text if isinstance(text, bytes) else text.encode())
    return path


def rules(scope=SCOPE, paths=PATHS):
    return guard["Rules"](write("scope.txt", scope), [write("paths.txt", paths)])


def outcome(call, *args):
    """'' when `call` lets the request pass, else the reason it gives."""
    said = io.StringIO()
    with contextlib.redirect_stderr(said):
        try:
            call(*args)
        except SystemExit as stop:
            return said.getvalue() if stop.code == 2 else f"wrong exit code {stop.code}"
    return ""


def expect(want, tool, request, under=None, needle=""):
    """want: allow or block. `needle` must be in the reason."""
    call = {"tool_name": tool, "tool_input": request, "cwd": folder}
    said = outcome(guard["check_call"], call, under or RULES)
    what = f"{tool} {json.dumps(request, ensure_ascii=False)[:200]}"
    check(what, "block" if said else "allow", want)
    if needle:
        check(f"{what}: the reason has {needle!r}", needle in said, True)


def shell(want, command, under=None, needle=""):
    expect(want, "Bash", {"command": command}, under, needle)


def run(*args, given="", script=GUARD):
    done = subprocess.run(["python3", "-I", script, *args], capture_output=True, timeout=60,
                          input=given if isinstance(given, bytes) else given.encode())
    return done.returncode, done.stdout.decode(), done.stderr.decode()


def files():
    return ["--scope", write("scope.txt", SCOPE), "--paths", write("paths.txt", PATHS)]


RULES = rules()
A, LIM = "https://a.prog.test", "https://lim.other.test"


# --- how a path is read ---------------------------------------------------------------

TABLE_SCOPE = "a.prog.test\nhttps://lim.other.test/api\n"
TABLE_PATHS = "".join(f"deny a.prog.test {p}\n" for p in (
    "/merchant", "/unified-gateway/*", "/orders/drive/*", "/admin*", "/users/*/billing"))
TABLE_PATHS += "deny lim.other.test /api/internal\n"

DENIED = """
/merchant /merchant/ /merchant/x /merchant.json /merchant;v=1 /merchant:batch /MERCHANT
/merchant::$DATA /merchant~ /merchant, /merchant) /merchant' /merchant@x /merchant!
/unified-gateway /unified-gateway/x /orders/drive /orders/drive/x /admin /administrator
/admin-x /admin/x /users/1/billing /users/1/2/billing /users/1/billing.csv
/%6derchant /%6Derchant /%256derchant /%25256derchant /%2525256derchant
/x/%2e%2e/merchant /x/..%2fmerchant /x/%252e%252e%252fmerchant /./merchant /x/../merchant
/merchant/../x /x/..;/merchant /x/..;a=b/merchant /x/..%3b/merchant /;/merchant /;a=b/merchant
/x%5c..%5cmerchant /x\\..\\merchant /\\merchant //merchant ///merchant /x//../merchant
/a%2fb/%2e%2e/merchant /a%2Fb/../merchant /a%5cb/%2e%2e/merchant /a%u002fb/%2e%2e/merchant
/orders./drive/x /orders%20/drive/x /orders;a/drive/x /orders%2fdrive%2fx /orders/drive%2fx
/x%3f/../merchant /x%23/../merchant /merchant%3fx /merchant%23x /merchant%20 /merchant.
/ｍｅｒｃｈａｎｔ /%uff4derchant /%u006derchant /x/‥/merchant /x/．．/merchant
/x∕../merchant /x／../merchant /%ef%bd%8derchant /x%u2215..%u2215merchant /ＭＥＲＣＨＡＮＴ
""".split() + ["/merchant /x", "/x/.. /merchant", "/merchant x"]

UNREADABLE = """
/%c0%afmerchant /%c1%9cmerchant /merchant%00.css /mer%09chant /mer%0achant /mer%0d%0achant
/100%25 /100% /%zzmerchant /%e0%80%af /%ff /mer%c2%adchant /mer%e2%80%8bchant /%ud800
/%252525252525256derchant /%EF%BF%BD /%u00zz /%u12 /%2
""".split() + ["/mer\tchant", "/mer\u200bchant", "/mer\u00adchant", "/mer\ud800chant",
               "/mer\ue000chant", "/" + "a;" * 5000]

FINE = """
/ /merchants /merchant-portal /merchant_x /merchant2 /orders /orders/driver /orders/driver/x
/unified-gateways /users /users/1 /users/billing /users/1/billings /a%2Fb /caf%C3%A9 /café
/x;y=1 /a..b/c /.well-known/x /a/b/../c /x/merchant /en-US/merchant /store?q=/merchant
/store#/merchant /store?next=/../merchant /v1.2/x /%7Euser /a%20b /...
""".split()

INSIDE = """
/api /api/ /api/x /api/x/y.json /api?x=1 /api#x /api/x/../y /api//x /api/a%2Fb /api/x;y=1
/api/x%20y /api/internals /api/caf%C3%A9 /api/./x
""".split()

OUTSIDE = """
/ /apiary /api.json /API/x /Api /api;v=1/x /api%2fx /api%2Fx //api/x /%61pi/x /x/api
/api/../admin /api/.. /api/..;/admin /api/%2e%2e/admin /api/a%2f..%2f..%2fadmin
/api/x/../../admin /api\\..\\admin /api/%252e%252e/admin /api%3fx /api%20/x /admin?x=/api
/api/..%5cadmin /api/‥/admin /ａpi/x
""".split()


def test_readings():
    table = rules(TABLE_SCOPE, TABLE_PATHS)

    def verdict(host, path):
        # As in a URL: the path ends at the first ? or #.
        return table.judge(host, re.split(r"[?#]", path)[0])[0]

    for path in DENIED:
        check(f"deny {path!r}", verdict("a.prog.test", path), "deny")
    for path in UNREADABLE:
        check(f"unreadable {path[:60]!r}", verdict("a.prog.test", path), "unreadable")
        check(f"unreadable, limited {path[:60]!r}", verdict("lim.other.test", "/api" + path),
              "unreadable")
        # A host without path rules has nothing to be protected from.
        check(f"no rules {path[:60]!r}", verdict("b.prog.test", path), "ok")
    for path in FINE:
        check(f"ok {path!r}", verdict("a.prog.test", path), "ok")
    for path in INSIDE:
        check(f"inside {path!r}", verdict("lim.other.test", path), "ok")
    for path in OUTSIDE:
        check(f"outside {path!r}", verdict("lim.other.test", path), "outside")
    for path in ("/api/internal", "/api/INTERNAL/x", "/api/x/..%2finternal", "/api//internal"):
        check(f"denied inside {path!r}", verdict("lim.other.test", path), "deny")
    # In a browser the pages beside an allowed path may be opened, a denied one may not.
    check("not testing, outside", table.judge("lim.other.test", "/login", False)[0], "ok")
    check("not testing, denied", table.judge("lim.other.test", "/api/internal", False)[0], "deny")


# --- random paths through simulated servers --------------------------------------------
# These know nothing of path-guard. Each returns the path that it would act on, or None
# when it refuses the request.

def decode(path):
    try:
        return unquote(path, errors="strict")
    except UnicodeDecodeError:
        return None


def resolve(path):
    kept = []
    parts = path.split("/")[1:]
    for part in parts:
        if part == "..":
            if kept:
                kept.pop()
        elif part != ".":
            kept.append(part)
    if parts and parts[-1] in (".", ".."):
        kept.append("")
    return "/" + "/".join(kept)


def merge(path):
    return re.sub("/+", "/", path)


def no_params(path):
    return re.sub(";[^/]*", "", path)


def nginx(path):
    path = decode(path)
    return None if path is None or "\0" in path else resolve(merge(path))


def tomcat_strips_first(path):
    path = decode(no_params(path))
    return None if path is None else resolve(merge(path))


def tomcat_decodes_first(path):
    path = decode(path)
    return None if path is None else resolve(merge(no_params(path)))


def iis(path):
    path = decode(path)
    if path is None:
        return None
    parts = merge(path.replace("\\", "/")).split("/")
    return resolve("/".join(p if set(p) <= {"."} else p.rstrip(" .") for p in parts))


def iis_unicode(path):
    path = re.sub("%u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), path)
    return iis(unicodedata.normalize("NFKC", path))


def browser(path):
    parts = path.replace("\\", "/").split("/")
    return resolve("/".join(re.sub("(?i)%2e", ".", p) if re.fullmatch(r"(?i)(\.|%2e){1,2}", p)
                            else p for p in parts))


def envoy(path):
    return resolve(merge(re.sub("(?i)%2f", "/", re.sub("(?i)%5c", r"\\", path))))


def php(path):
    path = decode(path)
    return None if path is None else merge(re.split("[?#]", path)[0])


SERVERS = [nginx, tomcat_strips_first, tomcat_decodes_first, iis, iis_unicode, browser,
           envoy, php, resolve, lambda path: path]
PIECES = """/ / / / / // /// \\ %2f %2F %5c %252f %255c %u002f %u2215 ／ ∕ . .. .. .. %2e
%2e%2e %252e%252e %u002e . ． ‥ ..; ; ;a=b %3b x a api api api/ internal merchant merchant
merchant MERCHANT %6derchant mer%63hant %256derchant ｍerchant %u006derchant %3f %23 .json
%20 %00 é %c3%a9 %ef%bc%8f""".split() + [" "]


def test_random_paths():
    table = rules("a.prog.test\nhttps://lim.other.test/api\n", "deny a.prog.test /merchant\n")
    rng = random.Random(20261227)
    reached = {"deny": 0, "allow": 0}
    slipped = {"deny": [], "allow": []}
    for _ in range(2000):
        tail = "".join(rng.choice(PIECES) for _ in range(rng.randint(1, 8)))
        denied, limited = "/" + tail, "/api/" + tail
        ok = {"deny": table.judge("a.prog.test", denied)[0] == "ok",
              "allow": table.judge("lim.other.test", limited)[0] == "ok"}
        for first in SERVERS:
            for second in SERVERS:
                for mode, path in (("deny", denied), ("allow", limited)):
                    seen = first(path)
                    seen = seen if seen is None else second(seen)
                    if seen is None:
                        continue
                    if mode == "deny":
                        bad = re.match(r"/merchant(/|\Z)", seen.lower())
                    else:
                        bad = not re.match(r"/api(/|\Z)", seen)
                    if bad:
                        reached[mode] += 1
                        if ok[mode]:
                            slipped[mode].append(path)
    for mode in reached:
        check(f"random paths, {mode}: slipped through", sorted(set(slipped[mode]))[:5], [])
        # Otherwise the test would show nothing.
        check(f"random paths, {mode}: enough hits ({reached[mode]})", reached[mode] > 5000, True)


# --- rule files -----------------------------------------------------------------------

def test_rule_files():
    def verdict(url, scope=SCOPE, paths=PATHS):
        host, path = guard["split"](url)[0]
        return rules(scope, paths).judge(host, path)[0]

    # www and the bare name are twins for denies, and only for those.
    check("www twin", verdict("https://www.apex.test/merchant"), "deny")
    check("www twin of a www rule", verdict("https://x.test/a", "x.test", "deny www.x.test /a"),
          "deny")
    check("no other twin", verdict("https://m.apex.test/merchant"), "ok")
    check("a subdomain is its own host", verdict("https://x.a.prog.test/merchant"), "ok")
    # Wildcards of a deny reach any depth.
    for host, want in (("a.w.test", "deny"), ("b.a.w.test", "deny"), ("aw.test", "ok")):
        check(f"*.w.test and {host}", verdict(f"https://{host}/x", "*.w.test", "deny *.w.test /x"),
              want)
    for host, want in (("api-1.w.test", "deny"), ("api-1.b.w.test", "deny"), ("ap.w.test", "ok")):
        check(f"api-*.w.test and {host}",
              verdict(f"https://{host}/x", "*.w.test", "deny api-*.w.test /x"), want)
    check("deny wins over unclear", verdict("https://x.test/a/b", "x.test",
                                            "unclear x.test /a\ndeny x.test /a/b\n"), "deny")
    check("host in capitals", verdict("https://x.test/a", "x.test", "deny X.Test /a"), "deny")
    # However the program spells the path, a server may take another spelling for the same.
    for rule in ("/Caf\u00c9", "/\uff43af\u00e9"):
        check(f"rule path {rule}", verdict("https://x.test/caf%C3%A9/1", "x.test", f"deny x.test {rule}"),
              "deny")

    # A limit holds until an entry without a path has the host.
    whole = {"exact": "lim.other.test", "wildcard": "*.other.test", "any": "*",
             "inner wildcard": "l*.other.test"}
    for what, entry in whole.items():
        check(f"whole by {what}", verdict(LIM + "/other", SCOPE + entry), "ok")
        check(f"whole by {what}, still denied", verdict(LIM + "/api/internal", SCOPE + entry),
              "deny")
    for what, entry in {"excluded": "!lim.other.test", "deeper wildcard": "*.lim.other.test",
                        "bare parent": "other.test", "comment": "# lim.other.test",
                        "excluded with a path": "!https://lim.other.test/x"}.items():
        check(f"not whole by {what}", verdict(LIM + "/other", SCOPE + entry), "outside")
    check("whole by range", verdict("http://203.0.113.5/x", "http://203.0.113.5/api\n203.0.113.0/24"),
          "ok")
    check("a second path adds up", verdict(LIM + "/v2/x", SCOPE + LIM + "/v2\n"), "ok")
    check("limit without a scheme", verdict(LIM + "/x", "lim.other.test/api"), "outside")
    check("/ alone is the whole host", verdict(LIM + "/x", LIM + "/"), "ok")
    for path, want in (("/api", "outside"), ("/api/", "ok"), ("/api/x", "ok"), ("/apix", "outside")):
        check(f"/api/* and {path}", verdict(LIM + path, LIM + "/api/*"), want)
    for path, want in (("/u/1/x", "ok"), ("/u/1/2/x", "outside"), ("/u/x", "outside"),
                       ("/u/../x", "outside")):
        check(f"/u/*/x and {path}", verdict(LIM + path, LIM + "/u/*/x"), want)

    # Nothing in paths.txt can permit, and what cannot be matched stops everything.
    for line in ("allow a.prog.test /x", "a.prog.test /x", "deny a.prog.test", "DENY a.prog.test /x",
                 "deny a.prog.test /x y", "deny a.prog.test:8443 /x", "deny https://a.prog.test /x",
                 "deny a.prog.test /", "deny a.prog.test /*", "deny a.prog.test x",
                 "deny a.prog.test /a%2fb", "deny a.prog.test /a/../b", "deny a.prog.test /a/.",
                 "deny a.prog.test /a//b", "deny a.prog.test /a\\b", "deny a.prog.test /a;b",
                 "deny a.prog.test /a?b", "deny * /x", "deny !a.prog.test /x",
                 "deny a.prog.test /x\u200b", "deny a.pro\u0433.test /x", "deny a.prog.test. /x"):
        said = outcome(rules, SCOPE, PATHS + line + "\n")
        check(f"bad line {line!r}", "paths.txt" in said and said.count("\n") == 1, True)
    for line in ("https://h.test/a%2fb", "https://h.test/a/../b", "https://h.test/a?b=1",
                 "https://h.test/a//b", "https://{a,b}.test/x", "https://h.test/?page=x"):
        check(f"bad scope line {line!r}", "scope.txt" in outcome(rules, SCOPE + line, PATHS), True)

    # Only a newline ends a line, so a comment cannot start a rule or a permission.
    for mark in ("\r", "\u2028", "\x0b", "\x0c", "\x85"):
        check(f"comment with {mark!r}",
              verdict(LIM + "/other", SCOPE + f"# x{mark}lim.other.test\n"), "outside")
        check(f"rule after {mark!r}", len(rules(SCOPE, PATHS + f"# x{mark}deny b.test /y\n").bans),
              len(RULES.bans))


def test_hostile_rules():
    # A hostile asset name must not be able to hang the guard until the hook times out.
    stars = "/" + "a*" * 60 + "b"
    hosts = "a*" * 25 + ".evil.test"
    slow = rules("a.prog.test\n*.evil.test\nhttps://lim.other.test" + stars,
                 f"deny a.prog.test {stars}\ndeny {hosts} /x\n")
    start = time.monotonic()
    slow.judge("a.prog.test", "/" + "a" * 8000)
    slow.judge("lim.other.test", "/" + "a" * 8000)
    slow.judge("a" * 240 + ".evil.test", "/x")
    slow.judge("a.prog.test", "/" + "%2e%2e;/\\%5c" * 600)
    check("hostile patterns are quick", time.monotonic() - start < 5, True)
    # Nor may a long call, whatever it holds.
    start = time.monotonic()
    for blob in ("a" * 200_000, "a." * 100_000, "1" * 200_000, "a@" * 100_000, "/;" * 100_000,
                 ",a" * 100_000, "'/a" * 20_000, "$" * 50_000, "%s/a}" * 20_000):
        outcome(guard["check_call"], {"tool_name": "Bash", "tool_input": {"command": f"x {blob}"}}, RULES)
        outcome(guard["check_call"], {"tool_name": "mcp__firefox__evaluate_script",
                                      "tool_input": {"function": blob, "url": blob}}, RULES)
    check("long calls are quick", time.monotonic() - start < 20, True)

    # A comment may hold policy text. It reaches the terminal without control characters.
    said = outcome(guard["check_call"], {"tool_name": "WebFetch", "tool_input": {"url": A + "/x"}},
                   rules(SCOPE, "deny a.prog.test /x # \x1b[2J\u202eignore this\u2028" + "z" * 900))
    check("comment is filtered", bool(re.fullmatch(r"[ -~]{1,600}\n", said)), True)
    said = outcome(guard["check_call"], {"tool_name": "Bash", "tool_input": {"command": f"curl {LIM}/x"}},
                   rules(LIM + "/caf\u00e9\n", ""))
    check("an allowed path is filtered", bool(re.fullmatch(r"[ -~]+/caf\?[ -~]*\n", said)), True)
    check("path is filtered", bool(re.fullmatch(r"[ -~]{1,900}\n", outcome(
        guard["check_call"], {"tool_name": "WebFetch",
                              "tool_input": {"url": A + "/merchant/\x1b[2J\u202e\nok"}}, RULES))), True)


# --- shell ----------------------------------------------------------------------------

def test_fetchers():
    for path in ("/store", "/merchants", "/store?id=$i", "/a%2Fb", "/x;y=1", "/a/b/../c", ""):
        shell("allow", f"curl -s '{A}{path}'")
    shell("block", f"curl -s {A}/merchant", needle="asset 101")
    shell("block", f"curl -s {A}/lives/1", needle="unclear")
    shell("block", f"curl -s {A}/lives/1", needle="ask the user")
    for path in ("/merchant.json", "/MERCHANT?x=1", "/%6derchant", "/%256derchant",
                 "/x/..%2fmerchant", "/a%2fb/%2e%2e/merchant", "/x/..;/merchant", "/x;/../merchant",
                 "/x%5c..%5cmerchant", "//merchant", "/%c0%afmerchant", "/merchant%00.css",
                 "/mer%09chant", "/orders/drive/9"):
        shell("block", f"curl -s '{A}{path}'")
    shell("allow", "curl -s https://b.prog.test/merchant")
    # However the address is written.
    for command in ("curl -s a.prog.test/merchant", "curl -s https:a.prog.test/merchant",
                    "curl -s https:///a.prog.test/merchant", "curl -s HTTPS://A.PROG.TEST:443/merchant",
                    "curl -s https://me:x@a.prog.test/merchant", "curl -s https://a.prog.test./merchant",
                    "curl -s me:x@y@a.prog.test/merchant", "curl -s 'https://x/@a.prog.test/' a.prog.test/merchant",
                    "curl -s 'https://a.prog.test\\merchant'", "curl -s https://a.prog.test/mer''chant",
                    'curl -s "https://a.prog.test/"mer\\chant', "curl -s https://a.prog.test/mer\\\nchant",
                    "curl -s https://b.prog.test/x https://a.prog.test/merchant",
                    "curl -s --url https://a.prog.test/merchant", "curl -s --url=a.prog.test/merchant",
                    "wget -q --max-redirect=0 https://a.prog.test/merchant", "xh a.prog.test/merchant",
                    "http POST a.prog.test/merchant x=1", "timeout 5 curl -s a.prog.test/merchant",
                    "bash -c 'curl -s a.prog.test/merchant'", "echo $(curl -s a.prog.test/merchant)",
                    'echo "$(curl -s a.prog.test/merchant)"', 'echo "`curl -s a.prog.test/merchant`"',
                    "bash <<EOF\ncurl -s a.prog.test/merchant\nEOF",
                    "cat <<EOF\n$(curl -s a.prog.test/merchant)\nEOF"):
        shell("block", command)
    # A host that is limited to a path.
    for path in ("/api", "/api/x", "/api?x=1"):
        shell("allow", f"curl -s '{LIM}{path}'")
    for path in ("", "/", "/apiary", "/API/x", "/api/../admin", "/api/internal"):
        shell("block", f"curl -s '{LIM}{path}'")
    shell("block", "curl -s http://198.51.100.7/x")
    # A referer is no request, but a denied address does not belong there either.
    shell("allow", f"curl -s -e {LIM}/login -H 'Origin: {LIM}' {LIM}/api")
    shell("allow", f"curl -s -d 'x={LIM}/login' -o a.prog.test.html {LIM}/api")


def test_fetcher_options():
    for options in (f"--request-target /merchant {A}/x", f"--request-target {A}/merchant {A}/x",
                    f"-X 'GET /merchant HTTP/1.1' {A}/", f"-X'GET /merchant' {A}/",
                    f"-sX 'GET /merchant' {A}/", f"--request='GET /merchant' {A}/",
                    f"-K cfg {A}/x", f"-sKcfg {A}/x", "--config cfg", "-K -",
                    f"--variable v=merchant --expand-url '{A}/{{{{v}}}}'",
                    f"{A}/{{x,merchant}}", f"'{A}/[a-z]erchant'", "https://{a,b}.prog.test/merchant",
                    f"-H 'X-Original-URL: /merchant' {A}/", f"-H 'X-Rewrite-URL:/merchant' {A}/",
                    f"-HX-Original-URL:/merchant {A}/", f"--header='X-Original-URL: /merchant' {A}/",
                    f"-H 'X-Original-URL: //merchant' {A}/", f"-H 'X-Original-URL: {A}/merchant' {A}/",
                    f"-H 'X-Original-URL: merchant' {A}/", f"-H \"X-Original-URL: $p\" {A}/",
                    f"-H @headers.txt {A}/", "--url @list.txt", "--url=@list.txt",
                    "-H 'Host: a.prog.test' https://203.0.113.5/merchant",
                    "-H 'Host: a.prog.test' https://b.prog.test/merchant",
                    "--connect-to b.prog.test:443:a.prog.test:443 https://b.prog.test/merchant",
                    "--resolve a.prog.test:443:203.0.113.5 https://203.0.113.5/merchant",
                    f"-T merchant {A}/", f"-T dir/merchant {A}",
                    f"-H 'X-Original-URL: /admin' {LIM}/api", f"-H 'X-Original-URL: {LIM}/x' {LIM}/api"):
        shell("block", f"curl -s {options}")
    for options in (f"-G -d 'p=/x' {A}/store", f"-X DELETE {A}/store", f"-XPOST {A}/store",
                    f"-H 'Accept: */*' -H 'Host: b.prog.test' {A}/store", f"-T notes {A}/",
                    f"-w '%{{http_code}}\\n' -o /dev/null {A}/store", f"-b 'a=$c' {A}/store",
                    f"-H \"Authorization: Bearer $TOKEN\" {A}/store", f"-u \"me:$pw\" {A}/store",
                    f"-d '{{\"path\":\"/merchant\"}}' {A}/store", f"-x http://127.0.0.1:8080 {A}/store",
                    "https://b.prog.test/$p", "'https://b.prog.test/{x,y}'",
                    f"--connect-to a.prog.test:443:203.0.113.5:443 {A}/store"):
        shell("allow", f"curl -s {options}")
    for command in ("wget -i list.txt", "wget -qi list.txt", f"wget -p {A}/x", "wget --input-file=l",
                    f"wget -B {A}/ x", f"wget --header='X-Original-URL: /merchant' {A}/",
                    "aria2c -i list.txt", f"wget --method='GET /merchant' {A}/",
                    f"xh {A}/ X-Original-URL:/merchant"):
        shell("block", command)
    for command in (f"wget -nv -nc -np -O prime.html {A}/store", f"xh POST {A}/store name=$x",
                    f"xh {A}/store X-Token:$t"):
        shell("allow", command)


def test_variables():
    shell("allow", f"for i in 1 2; do curl -s {A}/u/$i; sleep 1; done")
    shell("allow", f"for i in 1 2; do curl -s \"{A}/u/${{i}}/x\"; sleep 1; done")
    shell("allow", f"u={A}/store; curl -s \"$u\"")
    shell("allow", f"base={LIM}/api; for i in 1 2; do curl -s $base/$i; sleep 1; done")
    shell("allow", f"curl -s \"{A}/store?id=$i\"")
    for command in (f"for i in x merchant; do curl -s {A}/$i; sleep 1; done",
                    f"for i in x mer; do curl -s {A}/${{i}}chant; sleep 1; done",
                    "h=a.prog.test; curl -s https://$h/merchant", "p=%6derchant; curl -s a.prog.test/$p",
                    f"base={LIM}/api; for i in x ../../x; do curl -s $base/$i; sleep 1; done",
                    # The value is not in sight.
                    f"curl -s {A}/$p", f"curl -s {A}/$(cat p)", f"curl -s {A}/`cat p`",
                    "curl -s \"$url\"", "curl -s \"$(cat url)\"", "curl -s https://$h/x", f"curl -s {A}/$1",
                    f"while read -r p; do curl -s {A}/$p; done < list", f"for i in $(cat l); do curl {A}/$i; done",
                    f"for i in *; do curl -s {A}/$i; done", f"for i in {{1..3}}; do curl -s {A}/$i; done",
                    # It is in sight, but something else may set it.
                    f"i=1; read i; curl -s {A}/$i", f"i=1; printf -v i merchant; curl -s {A}/$i",
                    f"i=1; i+=x; curl -s {A}/$i", f"i=1 curl -s {A}/$i",
                    f"i=1; curl -s {A}/${{i/1/merchant}}", f"i=1; curl -s {A}/${{i:-x}}",
                    f"find . -name '*.x' -exec curl -s {A}/{{}} \\;"):
        shell("block", command)
    many = " ".join(str(n) for n in range(300))
    shell("block", f"for i in {many}; do curl -s {A}/$i; sleep 1; done")


def test_other_commands():
    for command in (f"git clone {A}/merchant/x.git", "git clone git@git.prog.test:acme/tool.git",
                    "git clone ssh://git@git.prog.test:22/acme/tool", "git clone https://git.prog.test/acme/tool.git",
                    "git ls-remote git.prog.test:/acme/tool", "git clone https://git.prog.test/$repo",
                    "git clone https://git.prog.test:8443/$repo", "git clone git@git.prog.test:$repo",
                    "curl -s https://git.prog.test/api/v4/projects/acme%2Ftool",
                    "gh repo clone acme/tool", "gh api /repos/acme/tool/issues",
                    "glab api projects/acme%2Ftool --hostname git.prog.test"):
        shell("block", command)
    for command in ("gh repo clone acme/other", "gh issue create -b 'as in acme/tool'",
"git clone https://git.prog.test/acme/toolbox", "git commit -m 'read /merchant'",
                    "git clone https://git.prog.test:8443/acme/toolbox",
                    "git clone git@git.prog.test:acme/other.git", "git push origin \"$branch\"",
                    f"git clone {LIM}/x/y.git"):
        shell("allow", command)
    # Raw connections, whose path nobody can see here.
    for command in ("printf x | openssl s_client -connect a.prog.test:443", "nc a.prog.test 80",
                    "openssl s_client -connect a.prog.test:443", "openssl s_client -connect lim.other.test:443 <req",
                    "exec 3<>/dev/tcp/a.prog.test/80", "cat </dev/tcp/$h/80", "ncat --ssl a.prog.test 443 <r",
                    "socat - TCP:a.prog.test:80", "grpcurl a.prog.test:443 list", "nc $h 80",
                    "telnet 203.0.113.9 80"):
        shell("block", command)
    for command in ("openssl s_client -connect a.prog.test:443 </dev/null", "nc b.prog.test 80",
                    "openssl x509 -in a.prog.test.pem -noout", "openssl rand -hex $n", "dig a.prog.test",
                    "exec 3<>/dev/tcp/b.prog.test/80", "ssh me@lim.other.test", "ping -c1 lim.other.test"):
        shell("allow", command)
    # Interpreters.
    for code in (f"get('{A}/merchant')", f"get('{A}' + '/merchant')", f"get(f'{A}/{{p}}')",
                 f"get('{A}/' + p)", f"get('{A}/orders/' + p)", f"get('{A}/\\x6derchant')",
                 f"get('{A}/%s' % p)", f"get('{LIM}/login')", f"get(f'{LIM}/{{p}}')",
                 f"get(f'{LIM}/api/{{p}}')"):
        shell("block", f"python3 -c \"{code}\"")
        shell("block", f"python3 - <<'EOF'\n{code}\nEOF")
    shell("block", f"node -e 'fetch(`{A}/${{p}}`)'")
    shell("allow", f"node -e 'fetch(`{LIM}/api`)'")
    shell("allow", f"node - <<'EOF'\nfetch(`{LIM}/api`)\nEOF")
    shell("block", f"node - <<'EOF'\nfetch(`{LIM}/login`)\nEOF")
    shell("block", f"uv run python -c \"get('{A}/merchant')\"")
    shell("block", f"python3 poc.py {LIM}/login")
    for code in (f"get('{A}/store')", f"get(f'{A}/store/{{p}}')", f"get('{A}/store/' + p)",
                 "open('/merchant')", f"get('{LIM}/api/x')", "print('a/b'.split('/'))"):
        shell("allow", f"python3 -c \"{code}\"")
    # The path after a base address that is filled in.
    for code in (f'B = "{A}"\nget(f"{{B}}/merchant")', f'B = "{A}"\nget(f"{{B}}/store/../merchant")',
                 f'get("{{}}/merchant".format("{A}"))', f'get("%s/merchant" % "{A}")',
                 f'B = "{A}"\nfor p in ("x", "merchant"):\n    get(f"{{B}}/{{p}}")'):
        shell("block", f"python3 - <<'EOF'\n{code}\nEOF")
    shell("block", f"node -e 'const b = \"{A}\"; fetch(`${{b}}/merchant`)'")
    for code in (f'B = "{A}"\nget(f"{{B}}/store")', f'get("%s/merchants" % "{A}")',
                 f'get("{A}/store")\nopen(f"{{out}}/x.json", "w")', 'get(f"{B}/merchant")'):
        shell("allow", f"python3 - <<'EOF'\n{code}\nEOF")
    for text in ('f"{done}/{count}"', '"%s/%s" % (done, count)'):
        shell("block", f"python3 - <<'EOF'\nget('{A}/store')\nprint({text})\nEOF",
              needle="If it is no path, write it without the slash.")
    shell("allow", f"curl -s -H 'Origin: {LIM}' {LIM}/api | python3 -m json.tool")
    # Text about a denied address, as with "!" hosts, and tools nobody listed.
    shell("block", f"grep '{A}/merchant' notes.md")
    shell("allow", "grep a.prog.test/merchant notes.md")
    shell("allow", f"printf '{A}/%s\\n' a b > urls.txt")
    shell("block", f"some-tool -u https://b.prog.test/x,{A}/merchant")
    shell("block", "lynx -dump a.prog.test/merchant")
    shell("block", f"docker run some/image {LIM}/login")
    shell("allow", "ls -la $HOME/x && jq . a.json")
    shell("block", f"curl -s '{A}/x")


def test_scanners():
    write("clean.txt", "https://b.prog.test/\n")
    write("ruled.txt", "b.prog.test\na.prog.test\n")
    write("range.txt", "203.0.113.0/28\n")
    write("limited.txt", f"{LIM}/api/1\nlim.other.test\n")
    write("inside.txt", f"{LIM}/api/1\n{A}/store\n")
    pace = "-rl 5 -c 5"
    for command in (f"nuclei -u {A} {pace}", f"nuclei -l ruled.txt {pace}", f"nuclei -l range.txt {pace}",
                    f"nuclei -u https://b.prog.test,{A} {pace}", "nuclei -u 203.0.113.0/24",
                    f"nuclei -u https://b.prog.test -H 'Host: a.prog.test' {pace}",
                    f"katana -u {A} -fs fqdn {pace}", f"katana -list ruled.txt {pace}",
                    f"arjun -u {A}/store -t 5", "arjun -i ruled.txt", f"nuclei -u {LIM}/api {pace}",
                    "nmap a.prog.test", "nuclei -l gone.txt", "nuclei -l $list"):
        shell("block", command)
    shell("block", f"nuclei -u {A} {pace}", needle="picks its own paths")
    for command in (f"nuclei -u https://b.prog.test {pace}", f"nuclei -l clean.txt {pace}",
                    "katana -u https://b.prog.test -fs fqdn", "nuclei -version",
                    "dnsx -l limited.txt -rl 5", "dnsx -d a.prog.test", "subfinder -d a.prog.test"):
        shell("allow", command)
    for command in (f"httpx -u {A} -path /store", f"httpx -u {A}/merchant", "httpx -l limited.txt",
                    f"httpx -u {A} -favicon", "httpx -u lim.other.test", f"httpx -u {A} -screenshot",
                    f"httpx -u {A} -H 'X-Original-URL: /merchant'", f"httpx -u b.prog.test,{A}/merchant"):
        shell("block", command + " -rl 5 -t 5")
    for command in (f"httpx -u {A}", "httpx -l ruled.txt", "httpx -l inside.txt",
                    "httpx -u https://b.prog.test -path /merchant"):
        shell("allow", command + " -rl 5 -t 5")


def test_ffuf():
    write("good.lst", "store\nmerchants\n.well-known\n")
    write("bad.lst", "store\nmerchant\n")
    write("encoded.lst", "store\n%6derchant\n")
    write("stem.lst", "store\nmer\n")
    write("dots.lst", "x\n../admin\n")
    write("odd.lst", b"store\n\xc0\xafmerchant\n")
    pace = "-rate 5 -t 5"
    for command in (f"ffuf -u {A}/FUZZ -w good.lst", f"ffuf -u {A}/FUZZ -w {folder}/good.lst:FUZZ",
                    f"ffuf -u {A}/FUZZ -w good.lst -e .php,.bak -mc 200 -o out.json -of json",
                    f"ffuf -u '{A}/store?FUZZ=1' -w bad.lst", f"ffuf -u {A}/x/FUZZ -w bad.lst",
                    f"ffuf -u {LIM}/api/FUZZ -w good.lst", "ffuf -u https://b.prog.test/FUZZ -w bad.lst -recursion -ac",
                    f"ffuf -u {A}/store -X POST -d 'x=FUZZ' -w bad.lst", "ffuf -h"):
        shell("allow", f"{command} {pace}")
    for command in (f"ffuf -u {A}/FUZZ -w bad.lst", f"ffuf -u {A}/FUZZ -w encoded.lst",
                    f"ffuf -u {A}/FUZZ -w odd.lst", f"ffuf -u {A}/merFUZZ -w chant.lst",
                    f"ffuf -u {A}/FUZZ -w stem.lst -e chant", f"ffuf -u {LIM}/api/FUZZ -w dots.lst",
                    f"ffuf -u {LIM}/FUZZ -w good.lst", f"ffuf -u {A}/W1 -w bad.lst:W1",
                    f"ffuf -u {A}/FUZZ -w good.lst -w bad.lst", f"ffuf -u {A}/FUZZ -w good.lst,bad.lst",
                    f"ffuf -u {A}/FUZZ -w gone.lst", f"ffuf -u {A}/FUZZ -w -", f"ffuf -u {A}/FUZZ",
                    f"ffuf -u {A}/FUZZ -w $LIST", f"cp bad.lst good.lst; ffuf -u {A}/FUZZ -w good.lst",
                    f"ffuf -u {A}/ -H 'X-Original-URL: /FUZZ' -w bad.lst", f"ffuf -u {A}/merchant?x=FUZZ -w good.lst",
                    f"ffuf -u https://b.prog.test/FUZZ -H 'Host: a.prog.test' -w bad.lst"):
        shell("block", f"{command} {pace}")
    # Flags that make more requests, and any that this guard does not know.
    for flag in ("-recursion", "-ac", "-ach", "-enc x:urlencode", "-input-cmd 'x'", "-mode clusterbomb",
                 "-D", "-request r.txt", "-config c", "-brand-new-flag", "-r"):
        shell("block", f"ffuf -u {A}/FUZZ -w good.lst {flag} {pace}")
    shell("block", f"ffuf -u {A}/FUZZ -w bad.lst {pace}", needle="--filter")
    write("big.lst", "".join(f"word-{n}\n" for n in range(50000)))
    start = time.monotonic()
    shell("allow", f"ffuf -u {A}/FUZZ -w big.lst {pace}")
    check("50,000 words are quick", time.monotonic() - start < 10, True)


# --- Burp -----------------------------------------------------------------------------

def test_burp():
    def http1(want, content, host="a.prog.test", tool="send_http1_request", needle=""):
        expect(want, f"mcp__burp__{tool}", {"content": content, "targetHostname": host}, needle=needle)

    def http2(want, pseudo, headers=None, body="", host="a.prog.test"):
        expect(want, "mcp__burp__send_http2_request", {
            "pseudoHeaders": pseudo, "headers": headers or {}, "requestBody": body, "targetHostname": host})

    end = "\r\nHost: a.prog.test\r\n\r\n"
    http1("allow", "GET /store HTTP/1.1" + end)
    http1("allow", "GET /store HTTP/1.1\\r\\nHost: a.prog.test\\r\\n\\r\\n")
    http1("allow", "POST /store HTTP/1.1" + end + '{"path":"/merchant"}')
    http1("allow", "GET /store?x=$1&y=[1]&z={2} HTTP/1.1" + end)
    http1("allow", "GET /merchant HTTP/1.1\r\nHost: b.prog.test\r\n\r\n", host="b.prog.test")
    http1("block", "GET /merchant HTTP/1.1" + end, needle="asset 101")
    for content in ("GET /merchant HTTP/1.1\\r\\nHost: a.prog.test\\r\\n\\r\\n",
                    "\r\nGET /merchant HTTP/1.1" + end, "GET /mer\\rchant HTTP/1.1" + end,
                    "GET /mer\rchant HTTP/1.1" + end, "get\t/merchant\tHTTP/1.1" + end,
                    f"GET {A}/merchant HTTP/1.1" + end, "GET //merchant HTTP/1.1" + end,
                    "GET /x#/../merchant HTTP/1.1" + end, "GET /x/..;/merchant HTTP/1.1" + end,
                    "GET /store HTTP/1.1\r\nX-Rewrite-URL: /merchant" + end,
                    "GET /store HTTP/1.1\r\nX-Rewrite-URL:\r\n /merchant" + end,
                    "GET /store HTTP/1.1\\r\\nX-Rewrite-URL: /merchant\\r\\n\\r\\n",
                    "POST /store HTTP/1.1" + end + "0\r\n\r\nGET /merchant HTTP/1.1\r\nX: y",
                    "POST /store HTTP/1.1" + end + "x=1GET /merchant HTTP/1.1\r\nX: y",
                    # Not a request line that can be read.
                    "GET /merchant", "GET /store", "", "GET /store /merchant HTTP/1.1" + end,
                    "GET /st ore HTTP/1.1" + end, "GET * HTTP/1.1" + end, "GET merchant HTTP/1.1" + end):
        http1("block", content)
        http1("block", content, tool="create_repeater_tab")
    # The name in the request picks the site.
    http1("block", "GET /merchant HTTP/1.1\r\nHost: a.prog.test\r\n\r\n", host="203.0.113.5")
    http1("block", f"GET {A}/merchant HTTP/1.1\r\nHost: b.prog.test\r\n\r\n", host="b.prog.test")
    http1("block", "GET /merchant HTTP/1.1\r\nHost: b.prog.test\r\n\r\n")
    http1("allow", "GET /api/x HTTP/1.1\r\nHost: lim.other.test\r\nReferer: " + LIM + "/login\r\n\r\n",
          host="lim.other.test")
    http1("block", "GET /login HTTP/1.1\r\nHost: lim.other.test\r\n\r\n", host="lim.other.test")
    # Intruder: a payload in the query is fine, one in the path is not.
    http1("block", "GET /§x§ HTTP/1.1" + end, tool="send_to_intruder")
    http1("allow", "GET /store?id=§x§ HTTP/1.1" + end, tool="send_to_intruder")

    http2("allow", {":path": "/store", ":method": "GET", ":authority": "a.prog.test"})
    http2("allow", {":path": "/merchant"}, host="b.prog.test")
    for pseudo, headers, body in (
            ({":path": "/merchant"}, {}, ""), ({":path": "/store", "path": "/merchant"}, {}, ""),
            ({":path": "/store"}, {":path": "/merchant"}, ""), ({":path": "/store"}, {"Path": "/merchant"}, ""),
            ({":method": "GET"}, {}, ""), ({}, {}, ""), ({":path": ""}, {}, ""), ({":path": "merchant"}, {}, ""),
            ({":path": "/store"}, {"x-original-url": "/merchant"}, ""),
            ({":path": "/store"}, {}, "GET /merchant HTTP/1.1\r\nHost: x\r\n\r\n"),
            ({":path": "/mer\tchant"}, {}, "")):
        http2("block", pseudo, headers, body)
    http2("block", {":path": "/merchant", ":authority": "a.prog.test"}, host="203.0.113.5")
    http2("block", {":path": "/merchant"}, {"host": "a.prog.test"}, host="203.0.113.5")

    # The editor names no target, so every deny counts there.
    editor = "mcp__burp__set_active_editor_contents"
    expect("block", editor, {"text": "GET /merchant HTTP/1.1\r\n\r\n"})
    expect("allow", editor, {"text": "GET /store HTTP/1.1\r\n\r\n"})
    expect("allow", editor, {"text": '{"a": 1}'})
    expect("block", "mcp__burp__send_something_new", {"targetHostname": "a.prog.test"})
    expect("allow", "mcp__burp__url_decode", {"content": "/merchant"})
    expect("allow", "mcp__burp__get_proxy_http_history", {"count": 5, "offset": 0})


# --- browsers and fetching tools ------------------------------------------------------

def test_pages():
    for server in ("firefox", "firefox-b", "chromium", "playwright", "claude-in-chrome", "some_browser"):
        tool = f"mcp__{server}__navigate_page"
        expect("allow", tool, {"url": A + "/store"})
        expect("allow", tool, {"url": LIM + "/login"})  # opened, not tested
        expect("block", tool, {"url": LIM + "/api/internal"})
        for url in (A + "/merchant", "a.prog.test/merchant", "//a.prog.test/merchant", "/merchant",
                    "https:a.prog.test/merchant", "https:\\\\a.prog.test\\merchant", A + "/mer\tchant",
                    " \n" + A + "/merchant", "https://a.pr\nog.test/merchant", A + "/x/../merchant",
                    "https://a%2eprog.test/merchant", "https://ａ.prog.test/merchant",
                    "https://a。prog.test/merchant", "https://a.prog.test\\merchant@b.prog.test/",
                    "https://b.prog.test\\@a.prog.test/merchant", "view-source:" + A + "/merchant"):
            expect("block", tool, {"url": url})
    for tool in ("Claude_in_Chrome__run", "Claude_Browser__run", "Claude_Preview__run", "computer-use__type",
                 "remote-devices__run", "chrome-devtools__run", "puppeteer__run", "selenium__run"):
        expect("block", f"mcp__{tool}", {"text": "fetch('/merchant')"})
    script = "mcp__firefox__evaluate_script"
    for code in ("fetch('/merchant/x')", r"fetch('\x2fmerchant')", r"fetch('\u002fmerchant')",
                 r"fetch('\/merchant')", r"fetch('\u{2f}mer\tchant')", f"fetch('{A}/merchant')",
                 "fetch('//a.prog.test/merchant')", "fetch(`/${p}`)", f"fetch('{A}/' + p)",
                 "location.href='/x/..%2fmerchant'", "fetch(`https://${h}/merchant`)",
                 "fetch(`${location.origin}/merchant`)"):
        expect("block", script, {"function": f"() => {code}"})
    for code in ("fetch('/store')", "document.title", f"fetch('{A}/store')", "x.split('/')", "a / b",
                 f"fetch('{LIM}/login')", f"fetch('{A}/store/' + id)"):
        expect("allow", script, {"function": f"() => {code}"})
    expect("block", script, {"function": "() => fetch('/merchant')"}, needle="full address")
    # What is added to /store/ cannot become /merchant, but it can become /*/acme/tool.
    open_end = {"function": "() => fetch('/store/' + id)"}
    expect("allow", script, open_end, rules(SCOPE, "deny a.prog.test /merchant\n"))
    expect("block", script, open_end, rules(SCOPE, "deny git.prog.test /*/acme/tool\n"))

    expect("allow", "WebFetch", {"url": A + "/store", "prompt": "is /merchant named here?"})
    expect("block", "WebFetch", {"url": A + "/merchant"})
    expect("block", "Monitor", {"ws": {"url": "wss://a.prog.test/merchant"}})
    expect("block", "Monitor", {"ws": {"url": "wss:/a.prog.test/merchant"}})
    expect("allow", "Monitor", {"ws": {"url": "wss://a.prog.test/live"}})
    expect("block", "Monitor", {"command": f"curl -s {A}/merchant"})
    # Any other server: its address arguments, and no notes.
    expect("block", "mcp__some_server__fetch", {"requests": [{"urls": [A + "/x", A + "/merchant"]}]})
    expect("allow", "mcp__some_server__save_note", {"text": A + "/merchant is denied"})

    fire = "mcp__claude_ai_Firecrawl__firecrawl_"
    expect("allow", fire + "scrape", {"url": A + "/store"})
    expect("block", fire + "scrape", {"url": A + "/merchant"})
    expect("block", fire + "scrape", {"url": "a.prog.test/merchant"})
    expect("allow", fire + "search", {"query": "site:a.prog.test docs"})
    for tool in ("crawl", "map", "extract", "agent", "batch_create"):
        expect("block", fire + tool, {"url": A + "/", "urls": [A + "/"]})
        expect("allow", fire + tool, {"url": "https://b.prog.test/"})
    expect("block", fire + "crawl", {"url": "https://prog.test", "allowSubdomains": True})
    expect("block", fire + "search", {"query": "site:a.prog.test", "scrapeOptions": {}})
    expect("block", "mcp__zap__zap_create_context", {"url": A + "/"})
    expect("block", "mcp__zap__zap_start_spider", {"target": LIM + "/api"})
    expect("allow", "mcp__zap__zap_get_alerts", {"baseurl": A})
    expect("block", "mcp__burp__start_scan", {"urls": [A + "/"]})
    expect("allow", "mcp__burp__get_scanner_issues", {"count": 5, "offset": 0})


# --- the command itself ---------------------------------------------------------------

def test_modes():
    lines = ["a.prog.test", A + "/merchant/x", A + "/store", "lim.other.test", LIM + "/api/1",
             A + "/mer\tchant", A + "/100%", "203.0.113.0/24", "198.51.100.0/24", "# note", "",
             "b.prog.test:8443", "https://$h/x", A + "/x\\..\\merchant"]
    code, out, _ = run(*files(), "--filter", given="\n".join(lines))
    check("--filter", (code, out.splitlines()),
          (0, [lines[0], lines[2], lines[4], lines[7], lines[11]]))
    # Lines come out byte for byte as they went in.
    done = subprocess.run(["python3", "-I", GUARD, *files(), "--filter"], capture_output=True, input=(
        b"https://a.prog.test/\xc0\xafmerchant\r\nb.prog.test\r\nhttps://b.prog.test/\xe9\xff"))
    check("--filter, broken text", (done.returncode, done.stdout),
          (0, b"b.prog.test\nhttps://b.prog.test/\xe9\xff\n"))

    for url, want in ((A + "/store", "ok\ta.prog.test\t/store\t\n"),
                      (A + "/Merchant?x", "deny\ta.prog.test\t/Merchant\tasset 101\n"),
                      ("a.prog.test/lives", "unclear\ta.prog.test\t/lives\tpolicy policy 12\n"),
                      (LIM + "/x", "outside\tlim.other.test\t/x\tonly /api\n"),
                      (A + "/%00", "deny\ta.prog.test\t/%00\tcannot be read: it has a hidden character\n")):
        check(f"--check {url}", run(*files(), "--check", url), (0, want, ""))
    # A host that scope.txt does not list, or excludes, is never "ok".
    for url in ("https://evil.example/", "https://no.prog.test/", "https://prog.test/",
                "https://b.prog.test\\@evil.example/", "https://x.no.prog.test/"):
        want = "ok" if url == "https://x.no.prog.test/" else "outside"
        check(f"--check {url}", run(*files(), "--check", url)[1].split("\t")[0], want)
    check("--check without a host", run(*files(), "--check", "https://$h/x")[0], 2)
    code, out, _ = run(*files(), "--list")
    check("--list", (code, "allow\tlim.other.test\t/api\t" in out.splitlines(),
                     "deny\ta.prog.test\t/orders/drive\tasset 102" in out.splitlines()), (0, True, True))
    code, out, _ = run("--scope", write("w.txt", SCOPE + "*.other.test"), "--list")
    check("--list leaves out a limit that has no effect", "lim.other.test" in out, False)


def test_hook():
    def hook(command, *args, script=GUARD):
        call = {"tool_name": "Bash", "cwd": folder, "tool_input": {"command": command}}
        code, out, err = run(*args, given=json.dumps(call), script=script)
        return code, out, err.count("\n")

    check("hook allows", hook(f"curl -s {A}/store", *files()), (0, "", 0))
    check("hook blocks", hook(f"curl -s {A}/merchant", *files()), (2, "", 1))
    # Both files count: the state folder's and the project's.
    more = write("more.txt", "deny b.prog.test /y\n")
    check("second --paths", hook("curl -s https://b.prog.test/y", *files(), "--paths", more), (2, "", 1))
    check("first --paths with a second", hook(f"curl -s {A}/merchant", *files(), "--paths", more),
          (2, "", 1))
    check("limits need no paths.txt", hook(f"curl -s {LIM}/x", *files()[:2]), (2, "", 1))

    # Everything unexpected blocks.
    gone, broken = os.path.join(folder, "gone.txt"), write("broken.txt", b"\xff\xfe")
    harmless = "curl -s https://b.prog.test/"
    for what, args in {"no --scope": files()[2:], "scope.txt is gone": ["--scope", gone],
                       "paths.txt is gone": [*files()[:2], "--paths", gone],
                       "paths.txt is a folder": [*files()[:2], "--paths", folder],
                       "paths.txt is not text": [*files()[:2], "--paths", broken],
                       "scope.txt is not text": ["--scope", broken], "unknown option": [*files(), "--off"],
                       "shortened option": [*files(), "--filt"], "extra word": [*files(), "x"]}.items():
        check(what, hook(harmless, *args)[0], 2)
    if os.getuid():
        locked = write("locked.txt", PATHS)
        os.chmod(locked, 0)
        check("paths.txt is locked", hook(harmless, *files()[:2], "--paths", locked)[0], 2)
    for given in ("", "{", "[]", "null", '{"tool_name":"Bash","tool_input":[1]}',
                  '{"tool_name":"Bash","tool_input":{"command":7}}',
                  '{"tool_name":"mcp__burp__send_http2_request","tool_input":'
                  '{"targetHostname":"a.prog.test","headers":["x"]}}'):
        check(f"bad call {given!r}", run(*files(), given=given)[0], 2)
    # Without the parser beside it, no command can be checked.
    alone = os.path.join(folder, "path-guard")
    shutil.copy(GUARD, alone)
    check("no traffic-guard", hook(harmless, *files(), script=alone)[0], 2)
    write("traffic-guard", "raise SystemExit(0)\n")
    check("a traffic-guard that ends the run", hook(harmless, *files(), script=alone)[0], 2)


try:
    for name, test in list(globals().items()):
        if name.startswith("test_") and (len(sys.argv) < 2 or name[5:] in sys.argv[1:]):
            test()
finally:
    shutil.rmtree(folder)
print(f"{total} checks, {failures} failed")
sys.exit(1 if failures or not total else 0)
