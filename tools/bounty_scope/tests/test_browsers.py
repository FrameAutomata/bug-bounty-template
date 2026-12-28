"""What tools/browsers.py gives Burp and Chromium, and the records by which scope-guard tells
that they were started with it. No Burp and no browser runs here, and nothing is sent."""

import ast
import contextlib
import importlib.util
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
import types
import unicodedata
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote, unquote

from test_check import HOOKS, copy_guards
from test_end_to_end import Case
from test_program import TOOLS, asset

GUARD = runpy.run_path(str(HOOKS / "path-guard"))


def load(file=TOOLS / "browsers.py"):
    """browsers.py as a fresh module, as each run of the command has one."""
    spec = importlib.util.spec_from_file_location("browsers", file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def table():
    """The lists of spellings in path-guard's own tests, without running those."""
    names = {"DENIED", "UNREADABLE", "FINE", "INSIDE", "OUTSIDE", "TABLE_SCOPE", "TABLE_PATHS",
             "PIECES"}
    found = {}
    for node in ast.parse((HOOKS / "test-path-guard.py").read_text()).body:
        targets = getattr(node, "targets", None) or [getattr(node, "target", None)]
        if getattr(targets[0], "id", None) in names:
            exec(compile(ast.Module([node], []), "table", "exec"), found)
    return types.SimpleNamespace(**{name: found[name] for name in names})


BROWSERS, TABLE = load(), table()


def on_the_wire(path):
    """`path` as a request line can hold it: a browser encodes spaces and all beyond ASCII."""
    return quote(path, safe="".join(map(chr, range(33, 127))), errors="surrogatepass")


def java(pattern):
    """The patterns are for Java, where (?i) knows only ASCII. They are whole in both ways of
    matching, so it does not matter which one Burp uses."""
    compiled = re.compile(pattern, re.ASCII)

    def test(text):
        found = bool(compiled.search(text))
        assert found == bool(compiled.fullmatch(text)), (pattern, text)
        return found
    return test


def rules(scope, paths):
    with tempfile.TemporaryDirectory() as folder:
        files = Path(folder, "scope.txt"), Path(folder, "paths.txt")
        for file, text in zip(files, (scope, paths)):
            file.write_text(text)
        return GUARD["Rules"](str(files[0]), [str(files[1])])


def dropper(*paths):
    """Tells whether Burp drops a path on a host where `paths` are denied."""
    tests = [java(p) for p in (BROWSERS.UNSURE, *map(BROWSERS.denied_path, paths))]
    return lambda path: any(test(path) for test in tests)


class Spellings(unittest.TestCase):
    def setUp(self):
        self.rules = rules(TABLE.TABLE_SCOPE, TABLE.TABLE_PATHS)
        self.dropped = dropper(*(ban.path for ban in self.rules.on("a.prog.test")[0]))

    def test_every_spelling_that_path_guard_denies(self):
        self.assertGreater(len(TABLE.DENIED), 70)
        for path in TABLE.DENIED:
            self.assertTrue(self.dropped(on_the_wire(path)), path)
            self.assertTrue(self.dropped(on_the_wire(path) + "?a=1"), path)

    def test_neighbours_pass(self):
        # A browser resolves `..` before it asks. Where one is left, Burp cannot tell.
        kept = [path for path in TABLE.FINE if not self.dropped(on_the_wire(path))]
        self.assertEqual(kept, [path for path in TABLE.FINE if path != "/a/b/../c"])

    def test_unreadable_paths_that_pass(self):
        """path-guard refuses these in a call. Where a click leads to one, Burp lets it pass:
        only a server that takes broken text for a letter would find a denied path in it."""
        caught = [path for path in TABLE.UNREADABLE if self.dropped(on_the_wire(path))]
        self.assertEqual(caught, ["/merchant%00.css", "/%252525252525256derchant"])

    def test_random_paths(self):
        guard = rules("a.prog.test\n", "deny a.prog.test /merchant\n")
        dropped = dropper("/merchant")
        rng, seen = random.Random(20261227), {"deny": 0, "ok": 0}
        for _ in range(6000):
            path = on_the_wire("/" + "".join(rng.choice(TABLE.PIECES)
                                             for _ in range(rng.randint(1, 8))))
            verdict = guard.judge("a.prog.test", re.split("[?#]", path)[0])[0]
            if verdict == "deny":
                self.assertTrue(dropped(path), path)
            elif verdict == "ok" and dropped(path):
                # Never without what makes the path depend on the server, or an escape right
                # after the name: /merchant%6d is taken for its end.
                plain = unicodedata.normalize("NFKC", unquote(unquote(path)))
                self.assertRegex(f"{plain} {path}", r"\.\.|;|%u002e|(?i:hant%)", path)
            seen[verdict] = seen.get(verdict, 0) + 1
        self.assertGreater(min(seen["deny"], seen["ok"]), 1000)

    def test_rules_with_a_wildcard_or_odd_letters(self):
        for rule, drop, keep in (
                ("/admin*", "/admin /administrator /ADMIN-x/y", "/adm /x/admin /x?/admin"),
                ("/*/acme/tool", "/x/acme/tool /x/y/acme%2ftool.git", "/acme/tool /x/acme/toolbox"),
                ("/api-*/x*y", "/api-1/xay /api-/x/y/z", "/api/xy /api-1/yx /api-1/x?y"),
                ("/caf%C3%A9", "/caf%C3%A9 /CAF%c3%89/x /caf%25C3%25A9", "/caf%C3%A8 /cafe /caf"),
                ("/.git", "/.git /%2egit/config", "/.github /git /x.git"),
                ("/a+b(c)$", "/a+b(c)$ /A%2Bb%28c%29$/x", "/aab(c)$ /abc")):
            dropped = dropper(rule)
            for path in drop.split():
                self.assertTrue(dropped(path), (rule, path))
            for path in keep.split():
                self.assertFalse(dropped(path), (rule, path))

    def test_long_paths_are_quick(self):
        dropped = dropper("/merchant", "/" + "a*" * 60 + "b")
        for text in ("/", "/;%2f", "/.", ";", "%25", "/..", "/%20.", "a"):
            with self.subTest(text):
                child = os.fork()
                if child == 0:  # an endless match cannot be interrupted from within
                    import signal
                    signal.alarm(10)
                    dropped("/" + text * (8000 // len(text)) + "x")
                    os._exit(0)
                self.assertEqual(os.waitpid(child, 0)[1], 0)

    def test_an_allowed_path(self):
        inside = java(BROWSERS.allowed_path("/api"))
        for path in TABLE.INSIDE:
            if "#" not in path:  # which no request holds
                self.assertTrue(inside(on_the_wire(path)), path)
        for path in ("/", "/api/"):
            self.assertTrue(inside(path))
        for path in ("/apiary", "/API/x", "/x/api", "/admin?x=/api", "//api/x", "/%61pi/x"):
            self.assertFalse(inside(path), path)
        below = java(BROWSERS.allowed_path("/u/*/x/"))
        self.assertEqual([below(p) for p in ("/u/1/x/y", "/u/1/x", "/u/1/2/x/")],
                         [True, False, False])


class Hosts(unittest.TestCase):
    def test_a_path_rule_covers_the_hosts_that_path_guard_gives_it(self):
        hosts = ("w.test www.w.test a.w.test www.a.w.test b.a.w.test api-1.w.test www.api-1.w.test "
                 "api-1.b.w.test aw.test wwww.test w.test.evil.test 203.0.113.9 "
                 "203x0.113.9").split()
        for rule in ("w.test", "www.w.test", "*.w.test", "a.w.test", "api-*.w.test", "203.0.113.9"):
            covered, guard = java(BROWSERS.twin_pattern(rule)), rules("", f"deny {rule} /x\n")
            self.assertEqual([h for h in hosts if covered(h)],
                             [h for h in hosts if guard.on(h)[0]], rule)
            self.assertTrue(covered(rule.replace("*", "a") + "."))  # the same host with a dot

    def test_entries_of_scope_txt(self):
        for entry, star, drop, keep in (
                ("no.w.test", ".*", "no.w.test no.w.test.", "a.no.w.test nozw.test no.w.test.x"),
                ("*.w.test", ".*", "a.w.test b.a.w.test", "w.test aw.test"),
                ("*.w.test", "[^.]*", "a.w.test b.a.w.test", "w.test aw.test"),
                ("dev-*.w.test", ".*", "dev-1.w.test dev-1.x.w.test", "dev.w.test"),
                ("dev-*.w.test", "[^.]*", "dev-1.w.test", "dev-1.x.w.test"),
                ("*", ".*", "a.test 203.0.113.9", "")):
            test = java(f"^(?:{BROWSERS.host_pattern(entry, star)})$")
            self.assertEqual([test(h) for h in (drop + " " + keep).split()],
                             [True] * len(drop.split()) + [False] * len(keep.split()), entry)
        self.assertEqual(BROWSERS.host_pattern("203.0.113.128/25"), "203.0.113.128/25")


class BurpFile(unittest.TestCase):
    ENTRIES = ["*.acme.test", "api.partner.test", "!no.acme.test"]
    PATHS = [("deny", "app.acme.test", "/merchant"), ("unclear", "app.acme.test", "/orders/drive"),
             ("allow", "api.partner.test", "/v2")]

    def write(self, entries=ENTRIES, paths=PATHS, shared=False):
        module = load()
        with tempfile.TemporaryDirectory() as folder:
            with mock.patch.multiple(module, BURP_FILE=Path(folder, "burp.json"),
                                     scope_entries=lambda: entries, path_rules=lambda: paths):
                module.write_burp_file(8080, module.burp_scope(), shared, [])
                return json.loads(module.BURP_FILE.read_text())

    def drops(self, options, url):
        """What Burp does with a request, by the setting that was tested on a real one."""
        setting = options["project_options"]["connections"]["out_of_scope_requests"]
        protocol, _, rest = url.partition("://")
        host, slash, path = rest.partition("/")

        def listed(entries):
            return any(e["enabled"] and e["protocol"] == protocol and java(e["file"])(slash + path)
                       and re.fullmatch(e["host"], host) for e in entries)
        return not listed(setting["include"]) or listed(setting["exclude"])

    def test_the_setting_has_the_form_that_was_tested(self):
        options = self.write()
        setting = options["project_options"]["connections"].pop("out_of_scope_requests")
        self.assertEqual(options.pop("project_options"), {"connections": {}})
        exclude = setting.pop("exclude")
        everything = [{"enabled": True, "protocol": p, "host": ".*", "file": ".*"}
                      for p in ("http", "https")]
        self.assertEqual(setting, {"advanced_mode": True, "drop_all_out_of_scope": True,
                                   "scope_option": "custom", "include": everything})
        self.assertEqual(options["target"]["scope"]["exclude"], exclude)
        app = r"^(?:www\.)?app\.acme\.test\.?$"
        self.assertEqual(
            [(e["protocol"], e["host"], e["file"]) for e in exclude],
            [(p, host, file) for host, file in (
                (r"^no\.acme\.test\.?$", ".*"), (app, BROWSERS.UNSURE),
                (app, BROWSERS.denied_path("/merchant")),
                (app, BROWSERS.denied_path("/orders/drive"))) for p in ("http", "https")])
        self.assertEqual({tuple(sorted(e)) for e in exclude},
                         {("enabled", "file", "host", "protocol")})

    def test_the_cases_that_were_tested_on_burp(self):
        options = self.write()
        drop = ("/merchant /merchant/x /merchant.json /merchant?x=1 /MERCHANT /%6derchant "
                "/%256Derchant //merchant /./merchant /x/../merchant /x/..%2fmerchant "
                "/x/..;/merchant /%5cmerchant /merchant;v=1 /orders/drive/1 "
                "/orders;a/drive/1").split()
        keep = "/store /merchants /merchant-portal /orders/1 /a%2Fb /x?next=/merchant /".split()
        for protocol in ("http", "https"):
            for host in ("app.acme.test", "www.app.acme.test", "app.acme.test."):
                for path in drop + keep:
                    url = f"{protocol}://{host}{path}"
                    self.assertEqual(self.drops(options, url), path in drop, url)
            for host, dropped in (("no.acme.test", True), ("no.acme.test.", True),
                                  ("other.acme.test", False), ("elsewhere.example", False),
                                  ("api.partner.test", False)):
                url = f"{protocol}://{host}/merchant"
                self.assertEqual(self.drops(options, url), dropped, url)

    def test_without_exclusions_everything_passes(self):
        options = self.write(["*"], [])
        self.assertTrue(
            options["project_options"]["connections"]["out_of_scope_requests"]["include"])
        self.assertFalse(self.drops(options, "https://elsewhere.example/merchant"))

    def test_no_file_without_a_host_in_scope(self):
        for entries in ([], ["!no.acme.test"]):
            with self.assertRaisesRegex(SystemExit, "no in-scope hosts"):
                self.write(entries)

    def test_the_scope_is_limited_to_the_allowed_path(self):
        include = self.write()["target"]["scope"]["include"]
        files = {}
        for rule in include:
            files.setdefault(rule["host"], set()).add(rule["file"])
        self.assertEqual(files, {
            r"^.*\.acme\.test\.?$": {"^/.*"},
            r"^api\.partner\.test\.?$": {BROWSERS.allowed_path("/v2")},
            # Decrypted even where it is not in scope, or the path could not be seen.
            r"^(?:www\.)?app\.acme\.test\.?$": {"^/$"}})

    def test_a_shared_burp(self):
        alone, shared = self.write(), self.write(shared=True)
        self.assertEqual(alone["project_options"], shared["project_options"])
        self.assertEqual(alone["target"], shared["target"])
        name = "disable_out_of_scope_logging_to_history_and_site_map"
        for options, own in ((alone, True), (shared, False)):
            proxy = options["proxy"]
            self.assertEqual(proxy["miscellaneous"][name], own)
            self.assertEqual(proxy["ssl_pass_through"]["apply_to_out_of_scope_items"], own)

    def test_the_patterns_for_chromium(self):
        paths = [("deny", "www.acme.test", "/merchant"), ("unclear", "*.shop.test", "/a+b(c):d"),
                 ("deny", "acme.test", "/x*y"), ("allow", "api.partner.test", "/v2")]
        module = load()
        with mock.patch.multiple(module, path_rules=lambda: paths, scope_entries=lambda: [
                "*.acme.test", "!no.acme.test", "!203.0.113.128/25", "!2001:db8::1"]):
            self.assertEqual(module.blocked_patterns(), [
                "*://no.acme.test{.}?:*/*", r"*://[2001\:db8\:\:1]:*/*",
                "*://{www.}?acme.test{.}?:*/merchant{/*}?", "*://{www.}?acme.test{.}?:*/merchant.*",
                r"*://{*.}?shop.test{.}?:*/a\+b\(c\)\:d{/*}?",
                r"*://{*.}?shop.test{.}?:*/a\+b\(c\)\:d.*",
                "*://{www.}?acme.test{.}?:*/x*y{/*}?", "*://{www.}?acme.test{.}?:*/x*y.*"])


class Records(Case):
    """An imported program whose Burp and browsers are played: launch() only notes them."""

    def setUp(self):
        self.start()
        world, self.folder = self.world, self.world.folder
        self.data = world.top / ".local/share/bug-bounty"
        shutil.rmtree(self.data)  # what start() put there for the other tests
        self.install(self.folder)
        environ = {"HOME": str(world.top), "PATH": os.environ["PATH"]}
        patch = mock.patch.dict(os.environ, environ, clear=True)
        patch.start()
        self.addCleanup(patch.stop)
        self.up, self.open, self.registered = set(), set(), {}

    def install(self, folder):
        (folder / "tools").mkdir()
        shutil.copy(TOOLS / "browsers.py", folder / "tools")
        copy_guards(folder / ".claude/hooks", self.world.roots)

    def tool(self, *args):
        """One run of browsers.py: what it prints, with the reason when it gives up."""
        module = load(self.folder / "tools/browsers.py")

        def run(command, **options):
            if command[0] in ("bash", sys.executable):  # the guards
                return subprocess.run(command, **options)
            return subprocess.CompletedProcess(command, 0, "", "")

        def launch(command):
            if command[0] == "burpsuite":
                self.up.add(module.burp_ports(json.loads(module.CONFIG.read_text())["burp"])[0])
            else:
                self.open.add(re.search(r"/(?:firefox-)?(\w+)(?: |$)", " ".join(
                    a.removeprefix("--user-data-dir=") for a in command
                    if str(module.DATA) in a))[1])

        fakes = {
            "subprocess": types.SimpleNamespace(run=run, PIPE=subprocess.PIPE,
                                                DEVNULL=subprocess.DEVNULL),
            "shutil": types.SimpleNamespace(which=lambda name: f"/bin/{name}"),
            "launch": launch, "listening": lambda port: port in self.up,
            "running": lambda name: name in self.open,
            "register": lambda name, target, env={}: self.registered.update({name: target}),
            "trust_burp": lambda profiles, proxy: module.BURP_KEY.write_text("key\n")}
        said = io.StringIO()
        with (mock.patch.multiple(module, **fakes), mock.patch.object(sys, "argv", ["b", *args]),
              contextlib.redirect_stdout(said)):
            try:
                module.main()
            except SystemExit as stop:
                return f"{said.getvalue()}{stop.code}"
        return said.getvalue()

    def set_up(self):
        self.tool("setup", "--accounts", "2")
        self.tool("burp")
        self.tool("setup")

    def close(self):
        self.up.clear()
        self.open.clear()

    def click(self, server="firefox"):
        return self.hook(f"mcp__{server}__click", uid="1_2")

    def exclude(self, *assets):
        self.world.scopes += assets
        self.assertTrue(self.world.sync(), self.world.said)

    def test_nothing_goes_before_the_first_start(self):
        for said in (self.burp("app.acme.test", "/"), self.click(), self.click("firefox-b"),
                     self.click("chromium"), self.hook("mcp__burp__set_proxy_intercept_state")):
            self.assertIn("no record says which exclusions Burp was started with", said)
            self.assertIn("tools/browsers.py burp", said)
        # Reading what Burp has, and the user's own machines, need no list.
        self.assertEqual(self.hook("mcp__burp__get_proxy_http_history", count=5), "")
        self.assertEqual(self.burp("copy.lab.localhost", "/"), "")
        self.assertEqual(self.hook("mcp__chromium__navigate_page", url=OWN_PAGE), "")

    def test_a_start_opens_the_way(self):
        self.set_up()
        self.assertEqual(self.burp("app.acme.test", "/"), "")
        self.assertIn("exclusions this browser was started with", self.click())
        self.assertIn("a: opened", self.tool("start", "a"))
        self.assertEqual(self.click(), "")
        self.assertNotEqual(self.click("firefox-b"), "")
        self.tool("start")
        self.assertEqual([self.click(s) for s in ("firefox-b", "chromium")], ["", ""])
        self.assertNotIn("Ask the user", self.tool("status"))
        # The lists came from the program's rules, and stand in Burp's file and Chromium's.
        given = json.loads((self.data / self.folder.name / "burp-project.json").read_text())
        hosts = {e["host"] for e in given["target"]["scope"]["exclude"]}
        self.assertLessEqual({r"^status\.acme\.test\.?$", r"^(?:www\.)?acme\.test\.?$"}, hosts)
        self.assertIn("--blocked-url-pattern=*://{www.}?acme.test{.}?:*/merchant{/*}?",
                      self.registered["chromium"])

    def test_a_new_restriction_needs_a_restart(self):
        self.set_up()
        self.tool("start")
        for new, entry in ((asset(9, "new.acme.test", ok=False), "new.acme.test"),
                           (asset(10, "https://app.acme.test/admin", ok=False),
                            "app.acme.test /admin")):
            self.exclude(new)
            reason = f"Burp was started without the exclusion of {entry}"
            if entry == "new.acme.test":
                reason = "Burp was started without the exclusion of "
            for said in (self.burp("app.acme.test", "/"), self.click(), self.click("chromium"),
                         self.tool("start"), self.tool("status")):
                self.assertIn(reason, said)
                self.assertIn("`tools/browsers.py burp`", said)
            self.assert_open()  # curl names its address, so it needs no restart
            # Burp alone is not enough: the pages in the browser are older than the rule.
            self.up.clear()
            self.tool("burp")
            self.assertEqual(self.burp("app.acme.test", "/"), "")
            self.assertIn("this browser was started without", self.click())
            for said in (self.tool("start"), self.tool("status")):
                self.assertIn("this browser was started without", said)
            self.close()
            self.up.add(8080)
            self.assertIn("chromium stays closed", self.tool("start"))
            self.assertEqual(self.click(), "")
            self.assertIn("`tools/browsers.py setup`", self.click("chromium"))
            self.assertNotIn("chromium", self.open)
            # Its list is given to its MCP server, by setup.
            self.tool("setup")
            self.assertIn("chromium: opened", self.tool("start"))
            self.assertEqual(self.click("chromium"), "")
            self.assertNotIn("Ask the user", self.tool("status"))

    def test_a_restriction_that_goes_away_needs_none(self):
        self.set_up()
        self.tool("start")
        for file in ("scope.txt", "paths.txt"):
            path = self.world.home / file
            path.write_text("".join(line for line in path.read_text().splitlines(True)
                                    if not re.match(r"!.*blog|deny", line)))
        self.assertEqual([self.click(), self.burp("www.acme.test", "/merchant")], ["", ""])

    def test_a_ban_in_the_folder_counts_and_a_wider_scope_there_does_not(self):
        self.set_up()
        self.tool("start")
        (self.folder / "scope.txt").unlink()
        (self.folder / "scope.txt").write_text("*\n")
        self.assertEqual(self.click(), "")
        self.assertIn("!blog.acme.test", self.ask_folder("--list"))
        self.assertNotIn("*", self.ask_folder("--list"))
        self.assertIn("deny\twww.acme.test\t/merchant\tasset 3", self.ask_folder("--list-paths"))
        (self.folder / "scope.txt").write_text("*\n!mine.acme.test\n")
        self.assertIn("the exclusion of mine.acme.test", self.click())
        (self.folder / "scope.txt").write_text("*\n")
        (self.folder / "paths.txt").write_text("deny app.acme.test /caf\u00e9\n")
        self.assertIn("the exclusion of app.acme.test /caf%C3%A9", self.click())

    def ask_folder(self, mode):
        return self.run_in_folder("bash", str(self.folder / ".claude/hooks/scope-guard"),
                                  mode).stdout.splitlines()

    def test_a_record_that_does_not_fit(self):
        self.set_up()
        self.tool("start", "a")
        own = self.data / self.folder.name
        burp, browser, config = (self.data / "burp-8080.json", own / "started-firefox.json",
                                 own / "config.json")
        # Another program restarted the Burp that both use, or this folder is set up elsewhere.
        for file, text in (
                (burp, json.dumps({"project": "/x", "headers": [], "denied": ["no.shop.test"]})),
                (burp, "{}"), (burp, '{"denied": "no"}'), (burp, ""), (browser, "{"),
                (config, json.dumps({"project": "/elsewhere/acme-program", "burp": 0})),
                (config, json.dumps({"project": str(self.folder), "burp": 1})), (config, "")):
            before = file.read_text()
            self.assertEqual(self.click(), "")
            file.write_text(text)
            self.assertIn("was started with", self.click(), text)
            file.write_text(before)

    def test_a_folder_that_was_not_imported(self):
        self.folder = self.world.folder = self.world.top / "plain"
        self.folder.mkdir()
        self.install(self.folder)
        (self.folder / "scope.txt").write_text("*.shop.test\n!no.shop.test\n")
        (self.folder / "paths.txt").write_text("deny www.shop.test /merchant\n")
        (self.folder / "program.md").write_text("Required header: none\n")
        self.assertEqual([self.click(), self.burp("app.shop.test", "/")], ["", ""])
        self.set_up()
        self.tool("start")
        with open(self.folder / "scope.txt", "a") as file:
            file.write("!new.shop.test\n")
        self.assertEqual([self.click(), self.burp("app.shop.test", "/")], ["", ""])
        for said in (self.tool("start"), self.tool("status")):
            self.assertNotIn("Ask the user", said)
        # Its own rules still go to Burp.
        given = json.loads((self.data / "plain/burp-project.json").read_text())
        files = {e["file"] for e in given["target"]["scope"]["exclude"]}
        self.assertIn(BROWSERS.denied_path("/merchant"), files)


OWN_PAGE = "http://copy.lab.localhost:8080/"

if __name__ == "__main__":
    unittest.main()
