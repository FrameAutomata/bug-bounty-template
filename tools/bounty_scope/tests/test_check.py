"""check-scope against an invented program that went through a sync and an import, with the
answers about hosts and paths coming from copies of the real guards."""

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from bounty_scope import check, program, service, state
from test_program import TOOLS, User, World, asset

HOOKS = TOOLS.parent / ".claude/hooks"
CSRF = "CSRF is not rewarded."
SSRF = "SSRF is not rewarded unless it reaches internal data."


def copy_guards(to, roots):
    shutil.copytree(HOOKS, to, ignore=shutil.ignore_patterns("test-*", "__pycache__"))
    (to / "state-root").write_text(f"{roots.state}\n{roots.decisions}\n")


def bug(id, verdict, quote, unless=None):
    return {"id": id, "verdict": verdict, "source": "policy", "quote": quote,
            "unless_quote": unless}


class Case(unittest.TestCase):
    def setUp(self):
        self.world = world = World(self)
        world.scopes += [
            asset(5, "https://github.com/acme/tool", "SOURCE_CODE"),
            asset(6, "https://github.com/acme/secret", "SOURCE_CODE", ok=False),
            asset(7, "https://github.com/acme-labs/*", "SOURCE_CODE", pays=False),
            asset(8, "https://api.shop.test/v2", pays=False)]
        world.lists["weaknesses"] += [
            {"id": str(n), "attributes": {"name": text, "external_id": cwe}} for n, text, cwe in (
                (61, "Cross-Site Request Forgery (CSRF)", "cwe-352"),
                (62, "Insecure Direct Object Reference (IDOR)", "cwe-639"))]
        world.attributes["policy"] += f"{CSRF}\n{SSRF}\n"
        world.form["bug_types"] = [bug("csrf", "not_rewarded", CSRF),
                                   bug("ssrf", "not_rewarded", SSRF, SSRF)]
        world.sync()
        (world.folder / "scope.txt").write_text(
            "*.acme.test\nhttps://api.shop.test/v2\n*.lab.localhost\n")
        guards = world.top / "guards"
        copy_guards(guards, world.roots)
        patch = mock.patch.dict(os.environ, {"BOUNTY_GUARDS": str(guards)})
        patch.start()
        self.addCleanup(patch.stop)

    def bring_in(self, *replies):
        # AI tools, scanning, brute force, *.lab.localhost
        user = User("all", *(replies or ("y", "y", "", "y")))
        program.bring_in(user.term, "acme", str(self.world.folder), self.world.roots)

    def check(self, target, bug_type="-", method="manual", now=None):
        self.said = check.check(target, bug_type, method, "acme", self.world.folder,
                                self.world.roots, now or self.world.now)
        return self.said["answer"]

    @property
    def why(self):
        return "\n".join(check.explain(self.said))


class Target(Case):
    def setUp(self):
        super().setUp()
        self.bring_in()

    def test_hosts(self):
        for target, answer in (
                ("https://app.acme.test/x?y=1", "yes"), ("app.acme.test", "yes"),
                ("https://no.acme.test/", "no"), ("https://deep.no.acme.test/", "no"),
                ("https://acme.test.evil.example/", "no"), ("https://evilacme.test/", "no"),
                ("https://app.acme.test@evil.example/", "no"),
                ("https://evil.example/https://app.acme.test/", "no"),
                ("https://evil.example#@app.acme.test/", "no"),
                ("https://\u0430pp.acme.test/", "no"), ("https://app.acme.test/ x", "no"),
                ("https://app.acme.test/\nhttps://evil.example/", "no"),
                ("# https://app.acme.test/", "no"), ("", "no"), ("-", "no"), ("--filter", "no")):
            self.assertEqual(self.check(target), answer, target)

    def test_a_second_address_in_the_query_changes_nothing(self):
        """The host that gets the request counts. Tests for open redirects look like this."""
        for start in ("evil.example/go?to=", "evil.example?u=", "evil.example#",
                      "no.acme.test/x?u=", "www.acme.test/merchant?u="):
            for other in ("https://app.acme.test/", "https://copy.lab.localhost/"):
                self.assertEqual(self.check(start + other), "no", start + other)
        lab = "https://copy.lab.localhost/"
        for target, how, answer in ((f"app.acme.test/go?to={lab}", "brute-force", "ask"),
                                    (f"app.acme.test?to={lab}", "brute-force", "ask"),
                                    (f"app.acme.test/go?to={lab}", "manual", "yes"),
                                    (f"{lab}?to=https://evil.example/", "brute-force", "yes")):
            self.assertEqual(self.check(target, method=how), answer, target)

    def test_an_unpaid_path_beside_a_host_that_pays(self):
        self.world.scopes += [asset(30, "www.pay.test"),
                              asset(31, "https://www.pay.test/forum", pays=False),
                              asset(32, "https://www.pay.test/internal-tools/*")]
        self.world.sync()
        program.approve(User("all", *[""] * 9).term, "acme", self.world.roots)
        for path, said in (("", "asset 30, pays"), ("/shop", "asset 30, pays"),
                           ("/forums", "asset 30, pays"), ("/forum", "asset 31, does NOT pay"),
                           ("/forum/x?y=/internal-tools/1", "asset 31, does NOT pay"),
                           ("/internal-tools", "asset 30, pays"),
                           ("/internal-tools/1/2", "asset 32, pays")):
            self.assertEqual(self.check("https://www.pay.test" + path), "yes")
            self.assertIn(said, self.why, path)

    def test_what_a_target_pays(self):
        self.check("https://app.acme.test/")
        self.assertIn("asset 1, pays, max high", self.why)
        self.check("https://api.shop.test/v2")
        self.assertIn("does NOT pay", self.why)

    def test_guards_that_are_missing_or_fail_mean_no(self):
        guards = Path(os.environ["BOUNTY_GUARDS"])
        for script in ("exit 2", "kill -9 $$", ""):
            (guards / "scope-guard").write_text(script + "\n")
            self.assertEqual(self.check("https://app.acme.test/"), "no", script)
        (guards / "scope-guard").unlink()
        self.assertEqual(self.check("https://app.acme.test/"), "no")

    def test_repos(self):
        for target, answer in (
                ("https://github.com/acme/tool", "yes"), ("git@github.com:Acme/Tool.git", "yes"),
                ("ssh://git@github.com/acme/tool.git", "yes"), ("github.com/acme/tool/", "yes"),
                ("https://github.com/acme/tool/tree/main/src", "yes"),
                ("https://github.com/acme-labs/anything", "yes"),
                ("https://github.com/acme/secret", "no"), ("https://github.com/ACME/Secret", "no"),
                ("https://github.com/acme/secret/blob/main/a", "no"),
                ("https://github.com/acme/toolbox", "no"), ("https://github.com/acme", "no"),
                ("https://github.com/acme-labs-evil/x", "no"),
                ("https://github.com/acme-labs", "no"),
                ("https://github.com/acme/tool/../secret", "no"),
                ("https://github.com.evil.example/acme/tool", "no"),
                ("https://gitlab.com/acme/tool", "no"), ("tool", "no"), ("", "no")):
            self.assertEqual(self.check(target, method="code-review"), answer, target)

    def test_a_site_is_no_repo_and_a_repo_no_site(self):
        self.assertEqual(self.check("https://github.com/acme/tool", method="curl"), "no")
        self.assertEqual(self.check("https://app.acme.test/a/b", method="semgrep"), "no")

    def test_what_waits_is_said(self):
        self.world.scopes += [asset(20, "new.shop.test"),
                              asset(21, "https://github.com/acme/new", "SOURCE_CODE")]
        self.world.sync()
        self.assertEqual(self.check("https://new.shop.test/"), "no")
        self.assertIn("waits for the user", self.why)
        self.assertEqual(self.check("github.com/acme/new", method="code-review"), "no")
        self.assertIn("waits for the user", self.why)

    def test_other_assets_of_an_open_program(self):
        self.world.attributes["open_scope"] = True
        self.world.sync()
        self.assertEqual(self.check("https://other.example/"), "ask")
        self.assertEqual(self.check("https://no.acme.test/"), "no")
        self.assertEqual(self.check("https://www.acme.test/merchant"), "no")


class Rows(Case):
    URL = "https://app.acme.test/"

    def setUp(self):
        super().setUp()
        self.bring_in()

    def test_bug_types(self):
        for given, answer in (
                ("-", "yes"), ("xss", "yes"), ("XSS", "yes"), ("cwe-79", "yes"), ("CWE-79", "yes"),
                ("Cross-site Scripting (XSS)", "yes"), ("idor", "yes"),
                ("csrf", "no"),            # not rewarded
                ("cookie-flags", "no"),    # the same, from the core list
                ("clickjacking", "ask"),   # the core list has an exception
                ("ssrf", "ask"),           # and here the policy
                ("open-redirect", "no"),
                ("sqli", "ask"),           # not on the program's list
                ("dos-bug", "no"), ("spam", "no"),
                ("banana", "ask"), ("", "ask"), ("x" * 9999, "ask"), ("\x1b[2J", "ask")):
            self.assertEqual(self.check(self.URL, given), answer, given[:40])

    def test_it_says_why(self):
        self.check(self.URL, "csrf")
        self.assertIn(f'"{CSRF}"', self.why)
        self.assertIn("not rewarded", self.why)
        self.check(self.URL, "ssrf")
        self.assertIn("unless it reaches internal data", self.why)
        self.check(self.URL, "clikjacking")
        self.assertIn("The nearest are: clickjacking", self.why)

    def test_methods(self):
        for given, answer in (
                ("manual", "yes"), ("curl", "yes"), ("test-accounts", "yes"),
                ("automated-scanning", "yes"), ("nuclei", "yes"),
                ("brute-force", "ask"), ("ffuf", "ask"),  # scanning is allowed, guessing is not
                ("dos", "no"), ("social-engineering", "no"),
                ("telepathy", "ask"), ("", "ask")):
            self.assertEqual(self.check(self.URL, method=given), answer, given)

    def test_no_to_what_the_guards_refuse_in_any_case(self):
        """A yes that the hooks then block would send the agent looking for a way round."""
        www = "https://www.acme.test/"  # /merchant is out of scope there
        for given, answer in (("nuclei", "no"), ("Katana", "no"), ("arjun", "no"),
                              ("httpx", "yes"), ("curl", "yes"), ("automated-scanning", "yes")):
            self.assertEqual(self.check(www, method=given), answer, given)
        self.assertIn("the guards refuse arjun, katana, nuclei here", self.why)
        self.check(self.URL, method="nuclei")
        self.assertNotIn("the guards refuse", self.why)

        self.world.attributes["policy"] += "Send at most 30 requests per minute.\n"
        self.world.sync()
        for given, answer in (("nuclei", "no"), ("automated-scanning", "no"), ("curl", "yes")):
            self.assertEqual(self.check(self.URL, method=given), answer, given)
        self.check(self.URL, method="nuclei")
        self.assertIn("less than one request per second", self.why)

    def test_no_while_a_required_header_is_missing_in_program_md(self):
        line = "Send the header X-Acme-Research: your username with every request."
        self.world.attributes["policy"] += f"{line}\n"
        self.world.form["headers"] = [{"source": "policy", "quote": line,
                                       "name": "X-Acme-Research"}]
        self.world.sync()
        self.assertEqual(self.check(self.URL), "no")
        self.assertIn("requires the header X-Acme-Research on every request", self.why)
        self.assertEqual(self.check("http://copy.lab.localhost/"), "yes")
        self.assertEqual(self.check("github.com/acme/tool", method="code-review"), "yes")
        (self.world.folder / "program.md").write_text("Required header: X-Acme-Research: me\n")
        self.assertEqual(self.check(self.URL), "yes")

    def test_a_weakness_goes_by_the_name_on_the_programs_list(self):
        self.world.lists["weaknesses"].append(
            {"id": "90", "attributes": {"name": "Frobnication (Remote)", "external_id": None}})
        self.world.sync()
        for given in ("other-90", "Frobnication (Remote)", "frobnication (remote)"):
            self.assertEqual(self.check(self.URL, given), "ask")
            self.assertIn("type:other-90: unclear", self.why, given)

    def test_what_stands_in_the_note_on_an_asset_says_so(self):
        note = "XSS here is not rewarded."
        self.world.scopes.append(asset(9, "docs.acme.test", note=note))
        self.world.form["bug_types"].append({**bug("xss", "not_rewarded", note),
                                             "source": "scope:9"})
        self.world.sync()
        self.assertEqual(self.check(self.URL, "xss"), "no")
        self.assertIn(f'scope:9 1, in the note on docs.acme.test: "{note}"', self.why)

    def test_a_rule_that_only_the_last_reading_left_out(self):
        line = "XSS is what our own team looks for, so leave it to them."
        self.world.attributes["policy"] += f"{line}\n"
        self.world.form["bug_types"].append(bug("xss", "banned", line))
        self.world.sync()
        self.world.form["bug_types"].pop()
        self.world.attributes["policy"] += "Thank you.\n"
        self.world.sync()
        self.assertEqual(self.check(self.URL, "xss"), "no")
        self.assertIn("(the last reading left the line out, but nobody dropped the rule)", self.why)

    def test_ai_tools_are_part_of_every_answer(self):
        self.world.decide(("refuse", "row method:ai-tools"))
        service.compile_stage("acme", self.world.roots)
        for method_name in ("manual", "code-review"):
            target = self.URL if method_name == "manual" else "github.com/acme/tool"
            self.assertEqual(self.check(target, method=method_name), "no")
        self.assertIn("method:ai-tools", self.why)

    def test_the_users_own_machine_needs_no_method(self):
        url = "http://copy.lab.localhost:8080/"
        self.assertEqual(self.check(url, method="brute-force"), "yes")
        self.assertIn("your own machine", self.why)
        # Neither the port, the user part nor the path may lend the exemption to another host.
        for url in ("https://app.acme.test/?http://copy.lab.localhost/",
                    "https://copy.lab.localhost@app.acme.test/",
                    "https://app.acme.test/@copy.lab.localhost"):
            self.assertEqual(self.check(url, method="brute-force"), "ask", url)

    def test_limits(self):
        self.check(self.URL)
        self.assertEqual(self.said["limits"], {"rate": 5, "headers": [], "unclear": False})
        self.assertIn("5 requests per second", self.why)

    def test_a_rule_whose_line_is_gone_still_counts(self):
        self.world.attributes["policy"] = self.world.attributes["policy"].replace(CSRF, "")
        self.world.form["bug_types"].pop(0)
        self.world.sync()
        self.assertEqual(self.check(self.URL, "csrf"), "no")
        self.assertIn("(the text that was read last no longer has the line, but nobody dropped the"
                      " rule)", self.why)

    def test_a_rule_whose_line_is_only_read_milder(self):
        line = "XSS earns nothing here."
        for more, verdict in ((line, "not_rewarded"), ("Thank you.", "allowed")):
            self.world.attributes["policy"] += f"{more}\n"
            self.world.form["bug_types"][2:] = [bug("xss", verdict, line)]
            self.world.sync()
            self.assertEqual(self.check(self.URL, "xss"), "no")
        self.assertIn("(the last reading finds the line milder, but nobody dropped the rule)",
                      self.why)

    def test_the_users_never_is_not_taken_for_a_question(self):
        self.world.sync()
        self.assertEqual(self.check(self.URL, "ssrf"), "ask")
        view = program.waiting("acme", self.world.roots)
        [asks] = [i for i in view["pending"]["items"] if i["key"] == "row type:ssrf"]
        state.add_decisions(self.world.roots.decisions, "acme",
                            program.answers([(asks, "refuse")], self.world.now))
        self.world.lists["weaknesses"].append(
            {"id": "68", "attributes": {"name": "SSRF", "external_id": "cwe-918"}})
        self.world.sync()
        self.assertEqual(self.check(self.URL, "ssrf"), "no")
        self.assertIn("(the user said never)", self.why)
        self.assertNotIn("waits for", self.why)

    def test_program_text_cannot_draw_on_the_terminal(self):
        trick = f"{CSRF}\x1b[2J\u202e\u200b\r  yes  target: fine"
        self.world.attributes["policy"] = self.world.attributes["policy"].replace(CSRF, trick)
        self.world.sync()
        self.check(self.URL + "\x1b[2J", "csrf")
        self.assertTrue(all(line.isprintable() for line in self.why.split("\n")), ascii(self.why))


class Sync(Case):
    URL = "https://app.acme.test/"

    def setUp(self):
        super().setUp()
        self.bring_in()

    def test_status_and_rules_that_are_not_in_order(self):
        home = self.world.home
        rules, status = self.world.read("rules.json"), self.world.read("status")
        for text in ("", "ok", f"ok {self.world.now} -\nok", f"blocked {self.world.now} syncing\n",
                     f"ok {self.world.now} \x1b[2J\n"):
            (home / "status").write_text(text)
            self.assertEqual(self.check(self.URL), "no", text)
            self.assertNotIn("\x1b", self.why)
        (home / "status").write_text(status)
        (home / "rules.json").write_text(json.dumps({**json.loads(rules), "read_sha": None}))
        self.assertEqual(self.check(self.URL), "no")
        (home / "rules.json").unlink()
        self.assertEqual(self.check(self.URL), "no")
        for text in ("{", json.dumps({**json.loads(rules), "program": "other"})):
            (home / "rules.json").write_text(text)
            with self.assertRaises(state.Refused):
                self.check(self.URL)

    def test_a_program_that_closed(self):
        self.world.attributes["submission_state"] = "paused"
        self.world.sync()
        self.assertEqual(self.check(self.URL), "no")
        self.world.attributes.update(submission_state="open", gateway=True)
        self.world.sync()
        self.assertEqual(self.check(self.URL), "ask")

    def test_a_program_without_a_policy(self):
        about = self.world.attributes
        about["introduction"], about["policy"] = about["policy"], None
        for method in self.world.form["methods"]:
            method["source"] = "introduction"
        self.world.sync()
        self.assertEqual(self.check(self.URL), "ask")
        self.assertIn("HackerOne sent no policy text", self.why)


class Command(Case):
    URL = "https://app.acme.test/"

    def run_in(self, folder, *args):
        out = io.StringIO()
        args = [*args, "--state", str(self.world.roots.state),
                "--decisions", str(self.world.roots.decisions)]
        with contextlib.chdir(folder), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out), \
                mock.patch.object(check, "time", mock.Mock(time=lambda: self.world.now)):
            code = check.main(args)
        return code, out.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.run_in(self.world.folder, self.URL, "-", "manual")[0], 10)
        self.bring_in()
        deep = self.world.folder / "findings" / "deep"
        deep.mkdir(parents=True)
        for folder in (self.world.folder, deep):
            self.assertEqual(self.run_in(folder, self.URL, "xss", "manual")[0], 0)
        self.assertEqual(self.run_in(self.world.folder, self.URL, "sqli", "manual")[0], 11)
        self.assertEqual(self.run_in(self.world.folder, self.URL, "csrf", "manual")[0], 10)
        code, text = self.run_in(self.world.top, self.URL, "-", "manual")
        self.assertEqual(code, 10)
        self.assertIn("not imported", text)
        (self.world.home / "rules.json").write_text("{")
        self.assertNotIn(self.run_in(self.world.folder, self.URL, "-", "manual")[0], (0, 10, 11))

    def test_json(self):
        self.bring_in()
        code, text = self.run_in(self.world.folder, "--json", self.URL, "xss", "nuclei")
        said = json.loads(text)
        self.assertEqual((code, said["answer"], said["target"]), (0, "yes", self.URL))
        self.assertEqual({r["what"] for r in said["reasons"]},
                         {"host:1", "method:ai-tools", "method:automated-scanning", "type:xss"})



class Record(Case):
    URL = "https://app.acme.test/"

    def setUp(self):
        super().setUp()
        self.bring_in()
        self.findings = self.world.folder / "findings"
        self.findings.mkdir()
        self.secret = self.world.top / "secret.md"
        self.secret.write_text("keep\n")
        self.check(self.URL)

    def record(self, where, said=None):
        check.record(str(where), said or self.said, self.world.folder)

    def refused(self, where):
        with self.assertRaises(state.Refused):
            self.record(where)
        self.assertEqual(self.secret.read_text(), "keep\n")

    def test_a_new_file_and_the_newest_line_last(self):
        self.record("findings/a.md")
        self.check(self.URL, "csrf")
        self.record("./findings/a.md")
        self.record(self.findings / "a.md")
        lines = (self.findings / "a.md").read_text().splitlines()
        self.assertEqual(lines[0], "## Scope check")
        self.assertEqual([line.split()[2] for line in lines[2:]], ["yes", "no", "no"])
        self.assertEqual([p.name for p in self.findings.iterdir()], ["a.md"])

    def test_the_rest_of_a_finding_stays(self):
        file = self.findings / "a.md"
        file.write_text("# IDOR\n\ntext\n\n## Scope check\n- old\n\n## Impact\n\nmoney\n")
        file.chmod(0o600)
        self.record("findings/a.md")
        self.assertRegex(file.read_text(), r"\A# IDOR\n\ntext\n\n## Scope check\n- old\n"
                                           r"- [^\n]+\n\n## Impact\n\nmoney\n\Z")
        self.assertEqual(file.stat().st_mode & 0o777, 0o600)

    def test_names_that_lead_out(self):
        for where in ("findings/../secret.md", "../secret.md", self.secret, "/etc/x.md",
                      "secret.md",
                      "findings/..", "findings/", "findings", "", "findings/a.txt", "findings/.md",
                      "findings//a.md", "findings/./a.md", "findings/.hidden.md", "findings/a.md/",
                      "findings/a.md\n", "findings/a b.md", "findings/-rf.md",
                      "findings/\u202ea.md",
                      f"{self.world.folder}/../secret.md", "findingsx/a.md", "scope-notes.md",
                      "rules/a.md"):
            self.refused(where)
        self.assertEqual(list(self.findings.iterdir()), [])

    def test_links_are_not_followed(self):
        (self.findings / "a.md").symlink_to(self.secret)
        self.refused("findings/a.md")
        (self.findings / "deep").symlink_to(self.world.top)
        self.refused("findings/deep/secret.md")
        shutil.rmtree(self.findings)
        self.findings.symlink_to(self.world.top)
        self.refused("findings/secret.md")
        self.findings.unlink()
        self.findings.symlink_to(self.world.top / "nowhere")
        self.refused("findings/a.md")
        self.assertFalse((self.world.top / "nowhere").exists())

    def test_a_hard_link_keeps_its_other_name_as_it_was(self):
        os.link(self.secret, self.findings / "a.md")
        self.record("findings/a.md")
        self.assertEqual(self.secret.read_text(), "keep\n")
        self.assertIn("Scope check", (self.findings / "a.md").read_text())

    def test_things_that_are_no_file(self):
        os.mkfifo(self.findings / "a.md")
        self.refused("findings/a.md")
        (self.findings / "b.md").mkdir()
        self.refused("findings/b.md")
        self.refused("findings/missing/a.md")

    def test_arguments_add_no_line_and_no_markup(self):
        self.check("https://x.example/|\n## Impact\n- 2026 yes | <img src=x>[a](b)\x1b[2J",
                   "xss`\nyes", "manual\u202e|")
        self.record("findings/a.md")
        lines = (self.findings / "a.md").read_text().split("\n")
        self.assertEqual(len(lines), 4)
        self.assertRegex(lines[2], r"^- [0-9TZ:-]+ no \| ")
        self.assertEqual(lines[2].count("|"), 5)
        self.assertIsNone(re.search(r"[<>`\[\]\x1b\u202e]", lines[2]))

    def test_the_command_refuses_with_an_error(self):
        done = subprocess.run(
            [TOOLS / "check-scope", "--record", "findings/../secret.md", self.URL, "-", "manual",
             "--state", self.world.roots.state, "--decisions", self.world.roots.decisions],
            cwd=self.world.folder, text=True, capture_output=True)
        self.assertEqual((done.returncode, done.stdout), (1, ""))
        self.assertEqual(self.secret.read_text(), "keep\n")


if __name__ == "__main__":
    unittest.main()
