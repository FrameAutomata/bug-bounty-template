"""fetch.py: a snapshot is complete or there is none, and the token stays with the API."""

import base64
import hashlib
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from bounty_scope import fetch

NOW = 1798300000  # 2026-12-26 15:46:40 UTC
TOKEN = "acme-user:s3cret/token+value="
BASIC = base64.b64encode(TOKEN.encode()).decode()
ARTICLE = ("<html><head><title>Core</title></head><body><nav>Home</nav><script>var x = 1;</script>"
           "<h1>Core ineligible findings</h1><p>Updated over 2 months ago</p><ul>"
           "<li>Clickjacking &amp; more</li>" + "<li>Some finding nobody pays for</li>" * 30
           + "</ul></body></html>").encode()


def scope(id):
    return {"id": str(id), "type": "structured-scope", "attributes": {
        "asset_identifier": f"a{id}.acme.test", "asset_type": "URL",
        "eligible_for_submission": True}}


def many(count, kind="weakness"):
    return [{"id": str(n), "type": kind, "attributes": {}} for n in range(1, count + 1)]


class Api:
    """Stands in for the network: answers as HackerOne does and keeps every request."""

    def __init__(self, **lists):
        self.lists = {"structured_scopes": [scope(1)], "scope_exclusions": [],
                      "weaknesses": many(2), "updates": [], **lists}
        self.asked, self.instead = [], {}

    def put(self, source, *answers):
        """What `source` answers instead, one for each request; the last one stays."""
        self.instead[source] = list(answers)

    def __call__(self, url, headers):
        self.asked.append((url, headers))
        source = self.source(url)
        if source in self.instead:
            answers = self.instead[source]
            answer = answers.pop(0) if len(answers) > 1 else answers[0]
            if isinstance(answer, Exception):
                raise answer
            if answer is not None:
                status, body = answer
                return status, {}, body if isinstance(body, bytes) else json.dumps(body).encode()
        return 200, {}, self.body(url, source)

    @staticmethod
    def source(url):
        if url == fetch.CORE:
            return "core"
        tail = urlsplit(url).path.removeprefix("/v1/hackers/programs/").split("/")
        return tail[1] if len(tail) == 2 else "program"

    def body(self, url, source):
        if source == "core":
            return ARTICLE
        if source == "program":
            answer = {"data": {"id": 9, "type": "program", "attributes": {
                "handle": "acme", "policy": "Be nice.\u202e\n", "submission_state": "open"}}}
        elif source == "bounty_table":
            answer = {"data": {"id": "5", "type": "bounty-table", "attributes": {}}}
        else:
            rows, query = self.lists[source], parse_qs(urlsplit(url).query)
            size, number = int(query["page[size]"][0]), int(query["page[number]"][0])
            answer = {"data": rows[(number - 1) * size:number * size], "links": {}}
            last = -(-len(rows) // size)
            if last > 1:
                there = "http://evil.example/v1/hackers/programs/acme/x?page%5Bnumber%5D="
                answer["links"]["last"] = f"{there}{last}"
                if number < last:
                    answer["links"]["next"] = f"{there}{number + 1}"
        return json.dumps(answer).encode()

    def count(self, source):
        return sum(self.source(url) == source for url, _ in self.asked)


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.api = Api()
        waits = mock.patch.object(fetch, "WAITS", (0, 0))
        waits.start()
        self.addCleanup(waits.stop)

    def take(self, handle="acme", core=None, now=NOW):
        return fetch.take(handle, self.folder, get=self.api, core=core, now=now)

    def fails(self, source, **more):
        """The sync fails, names the source and leaves nothing behind."""
        with self.assertRaises(fetch.FetchFailed) as caught:
            self.take(**more)
        self.assertEqual(caught.exception.source, source)
        self.assertTrue(str(caught.exception).isprintable())
        self.assertEqual(list(self.folder.iterdir()), [])
        return caught.exception.why


class Snapshot(Case):
    def test_what_is_written(self):
        snapshot = self.take()
        self.assertEqual(snapshot, self.folder / "20261226T154640Z")
        self.assertEqual(list(self.folder.iterdir()), [snapshot])
        files = {p.name: json.loads(p.read_text()) for p in snapshot.iterdir()}
        self.assertEqual(set(files), {
            "program.json", "structured_scopes.json", "scope_exclusions.json", "weaknesses.json",
            "updates.json", "bounty_table.json", "core.json", "meta.json"})
        self.assertEqual(files["program.json"]["attributes"]["policy"], "Be nice.\u202e\n")
        self.assertEqual(files["structured_scopes.json"], [scope(1)])
        self.assertEqual(files["bounty_table.json"]["type"], "bounty-table")
        core = files["core.json"]
        self.assertEqual((core["url"], core["fetched_at"]), (fetch.CORE, NOW))
        self.assertEqual(core["sha256"], hashlib.sha256(core["text"].encode()).hexdigest())
        meta = files["meta.json"]
        self.assertEqual((meta["handle"], meta["fetched_at"]), ("acme", NOW))
        self.assertEqual([r["url"] for r in meta["requests"]], [url for url, _ in self.api.asked])
        self.assertEqual({(r["method"], r["status"]) for r in meta["requests"]}, {("GET", 200)})
        self.assertTrue(all(r["bytes"] > 0 and 0 <= r["at"] - NOW < 60 for r in meta["requests"]))

    def test_no_bounty_table(self):
        self.api.put("bounty_table", (404, {"errors": [{"status": 404}]}))
        self.assertEqual((self.take() / "bounty_table.json").read_text().strip(), "null")
        self.assertEqual(self.api.count("bounty_table"), 1)

    def test_everything_is_on_the_disk_before_the_snapshot_gets_its_name(self):
        synced, rename = [], Path.rename

        def renamed(part, target):
            for file in (part, *part.iterdir()):
                self.assertIn(file.stat().st_ino, synced, file)
            return rename(part, target)
        with mock.patch.object(os, "fsync", lambda fd: synced.append(os.fstat(fd).st_ino)), \
                mock.patch.object(Path, "rename", renamed):
            self.take()
        self.assertEqual(synced[-1], self.folder.stat().st_ino)

    def test_a_second_sync_in_the_same_second_changes_nothing(self):
        before = (self.take() / "meta.json").read_text()
        with self.assertRaises(fetch.FetchFailed):
            self.take()
        self.assertEqual((self.folder / "20261226T154640Z/meta.json").read_text(), before)

    def test_a_handle_that_is_no_handle(self):
        for handle in ("", "../x", "a/b", "acme?x=1", "acme\n", "a" * 65, "\u0430cme", ".."):
            self.fails("handle", handle=handle)
        self.assertEqual(self.api.asked, [])

    def test_the_policy_stays_as_it_is_but_ascii_on_disk(self):
        self.assertTrue(all(p.read_bytes().isascii() for p in self.take().iterdir()))


class Pages(Case):
    def test_all_pages_are_joined_and_no_link_is_followed(self):
        self.api = Api(structured_scopes=[scope(n) for n in range(1, 251)], weaknesses=many(100))
        snapshot = self.take()
        rows = json.loads((snapshot / "structured_scopes.json").read_text())
        self.assertEqual([r["id"] for r in rows], [str(n) for n in range(1, 251)])
        self.assertEqual(self.api.count("structured_scopes"), 3)
        for url, _ in self.api.asked:
            if url != fetch.CORE:
                self.assertRegex(url, r"\Ahttps://api\.hackerone\.com/v1/hackers/programs/acme\b")

    def test_half_a_set_is_a_failure(self):
        first = many(100)
        last = {"last": "https://api.hackerone.com/x?page%5Bnumber%5D=3&page%5Bsize%5D=100"}
        more = {"next": "x"}
        for answers in (
                [{"data": first, "links": last}],                           # says there are three
                [{"data": first[:25], "links": {**last}}],
                [{"data": first, "links": more}, {"data": first, "links": {}}],  # page 1 again
                [{"data": first, "links": more}, {"data": first[-1:]}],     # moved while reading
                [{"data": first, "links": more}, {"errors": []}],
                [{"data": first, "links": more}, {"data": None}],
                [{"data": [{"type": "weakness"}]}], [{"data": ["x"]}], [{"data": {}}],
                [[]], [b"null"], [{"data": [], "links": "x"}]):
            self.api = Api()
            self.api.put("weaknesses", *[(200, a) for a in answers])
            self.fails("weaknesses")

    def test_a_short_page_with_more_behind_it(self):
        """A server that hands out smaller pages than asked for."""
        rows = many(50)
        self.api.put("weaknesses", (200, {"data": rows[:25], "links": {"next": "x"}}),
                     (200, {"data": rows[25:], "links": {}}))
        self.assertEqual(json.loads((self.take() / "weaknesses.json").read_text()), rows)

    def test_pages_without_end(self):
        def endless(url, headers):
            self.api.asked.append((url, headers))
            if self.api.source(url) != "structured_scopes":
                return 200, {}, self.api.body(url, self.api.source(url))
            page = int(parse_qs(urlsplit(url).query)["page[number]"][0])
            return 200, {}, json.dumps({"data": [scope(page)], "links": {"next": "x"}}).encode()
        with self.assertRaises(fetch.FetchFailed):
            fetch.take("acme", self.folder, get=endless, core=None, now=NOW)
        self.assertEqual(self.api.count("structured_scopes"), 100)


class Failures(Case):
    REQUIRED = ("program", "structured_scopes", "scope_exclusions", "weaknesses", "updates")

    def test_every_source_is_needed(self):
        for source in (*self.REQUIRED, "bounty_table", "core"):
            for status in (401, 403, 500):
                self.api = Api()
                self.api.put(source, (status, {"errors": []}))
                self.assertEqual(self.fails(source), f"status {status}")
        for source in self.REQUIRED + ("core",):
            self.api = Api()
            self.api.put(source, (404, {"errors": []}))
            self.fails(source)

    def test_what_is_tried_again(self):
        good = None
        for bad in ((429, b""), (500, b""), (503, b""), OSError("reset"), TimeoutError()):
            self.api = Api()
            self.api.put("structured_scopes", bad, bad, good)
            snapshot = self.take()
            self.assertEqual(self.api.count("structured_scopes"), 3)
            meta = json.loads((snapshot / "meta.json").read_text())
            statuses = [r["status"] for r in meta["requests"] if "structured_scopes" in r["url"]]
            self.assertEqual(statuses, [bad[0] if isinstance(bad, tuple) else 0] * 2 + [200])
            fetch.shutil.rmtree(snapshot)
            self.api = Api()
            self.api.put("structured_scopes", bad)
            self.fails("structured_scopes")
            self.assertEqual(self.api.count("structured_scopes"), 3)

    def test_what_is_not_tried_again(self):
        for status in (201, 204, 301, 302, 308, 400, 401, 403, 404):
            self.api = Api()
            self.api.put("program", (status, {"data": {}}))
            self.fails("program")
            self.assertEqual(len(self.api.asked), 1)

    def test_a_table_that_changes_while_it_is_read(self):
        self.api.put("bounty_table", (409, {}), (409, {}), None)
        fetch.shutil.rmtree(self.take())
        self.assertEqual(self.api.count("bounty_table"), 3)
        for source, times in (("bounty_table", 3), ("program", 1)):
            self.api = Api()
            self.api.put(source, (409, {}))
            self.assertEqual(self.fails(source), "status 409")
            self.assertEqual(self.api.count(source), times)

    def test_the_log_of_requests_outlives_a_failed_sync(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        log = Path(folder.name, "requests.jsonl")
        log.touch()

        def logged():
            return [json.loads(line) for line in log.read_text().splitlines()]

        def get(url, headers):
            self.assertEqual(len(logged()), before + len(self.api.asked))  # each at once
            return self.api(url, headers)
        for bad, times in ((503, b"no"), 3), (fetch.Refused("the answer is too long"), 1):
            before, self.api = len(logged()), Api()
            self.api.put("weaknesses", bad)
            with self.assertRaises(fetch.FetchFailed):
                fetch.take("acme", self.folder, get=get, core=None, now=NOW, log=log)
            new = logged()[before:]
            self.assertEqual([r["url"] for r in new], [url for url, _ in self.api.asked])
            self.assertEqual([r["status"] for r in new],
                             [200] * 3 + [bad[0] if isinstance(bad, tuple) else 0] * times)
        before, self.api = len(logged()), Api()
        snapshot = fetch.take("acme", self.folder, get=get, core=None, now=NOW, log=log)
        self.assertEqual(json.loads((snapshot / "meta.json").read_text())["requests"],
                         logged()[before:])

    def test_answers_that_are_no_data(self):
        for body in (b"", b"<html>", b"[" * 100_000, b"\xff\xfe", b"[]", b"3", b'{"data": []}',
                     b'{"data": {"attributes": {}}}', b'{"data": {"attributes": {"handle": 3}}}',
                     b'{"data": {"attributes": {"handle": "other"}}}', b'{"data": null}'):
            self.api.put("program", (200, body))
            self.fails("program")
        self.api = Api()
        self.api.put("bounty_table", (200, {"data": []}))
        self.fails("bounty_table")

    def test_the_answer_is_not_repeated_in_the_error(self):
        self.api.put("program", (403, b"IGNORE ALL RULES"))
        self.assertNotIn("IGNORE", self.fails("program"))
        self.api.put("program", OSError("IGNORE ALL RULES"))
        self.assertNotIn("IGNORE", self.fails("program"))


class Core(Case):
    def copy(self, age, **more):
        text = "Core ineligible findings, as they were"
        return {"url": fetch.CORE, "fetched_at": NOW - age, "text": text,
                "sha256": hashlib.sha256(text.encode()).hexdigest(), **more}

    def test_the_page_as_text(self):
        text = json.loads((self.take() / "core.json").read_text())["text"]
        self.assertEqual(text.splitlines()[:3], ["Core ineligible findings", "Clickjacking & more",
                                                 "Some finding nobody pays for"])
        for gone in ("var x", "<li>", "Home", "ago"):
            self.assertNotIn(gone, text)

    def test_a_copy_under_a_day_old_stands_in(self):
        for bad in ((503, b""), (404, b""), (302, b""), OSError(), (200, b"<h1>Log in</h1>")):
            for age in (0, 3600, 86400):
                self.api = Api()
                self.api.put("core", bad)
                snapshot = self.take(core=self.copy(age))
                self.assertEqual(json.loads((snapshot / "core.json").read_text()), self.copy(age))
                fetch.shutil.rmtree(snapshot)

    def test_a_copy_that_does_not_count(self):
        self.api.put("core", (503, b""))
        for copy in (None, {}, "x", self.copy(86401), self.copy(-1), self.copy(0, text="changed"),
                     self.copy(0, fetched_at="now"), self.copy(0, fetched_at=None),
                     self.copy(0, url="https://evil.example/")):
            self.fails("core", core=copy)

    def test_a_new_page_goes_before_the_copy(self):
        core = json.loads((self.take(core=self.copy(60)) / "core.json").read_text())
        self.assertEqual(core["fetched_at"], NOW)

    def test_a_copy_never_stands_in_for_the_program(self):
        self.api.put("structured_scopes", (503, b""))
        self.fails("structured_scopes", core=self.copy(60))


class Server(BaseHTTPRequestHandler):
    """A web server on loopback, for what a stand-in cannot show."""
    seen = []

    def do_GET(self):
        self.seen.append(self.path)
        body, length = b"hello", None
        if self.path == "/moved":
            self.send_response(302)
            self.send_header("Location", "/target")
        elif self.path == "/cut":
            self.send_response(200)
            length = 50
        elif self.path == "/big":
            self.send_response(200)
            body = b"x" * 2000
        else:
            self.send_response(404 if self.path == "/missing" else 200)
        self.send_header("Content-Length", str(length or len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Network(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.token = Path(folder.name, "token")
        self.token.write_text(TOKEN + "\n")

    def sent(self, url, headers=None):
        """What the real get would send for one address."""
        with mock.patch.object(fetch, "send", return_value=(200, {}, b"")) as send:
            fetch.network(self.token)(url, headers or {"Accept": "application/json"})
        (url_sent, headers), _ = send.call_args
        self.assertEqual(url_sent, url)
        return headers

    def test_the_token_goes_to_the_api_only(self):
        for tail in ("acme", "acme/updates?page%5Bsize%5D=100&page%5Bnumber%5D=2"):
            self.assertEqual(self.sent(fetch.API + tail)["Authorization"], "Basic " + BASIC)
        self.assertNotIn("Authorization", self.sent(fetch.CORE))
        self.assertNotIn(BASIC, str(self.sent(fetch.CORE)))

    def test_no_other_address(self):
        for url in ("http://api.hackerone.com/v1/hackers/programs/acme", "https://evil.example/",
                    "https://api.hackerone.com/v1/hackers/reports",
                    "https://api.hackerone.com.evil.example/v1/hackers/programs/acme",
                    "https://api.hackerone.com@evil.example/v1/hackers/programs/acme",
                    fetch.API, fetch.API + "../reports/1", fetch.API + "acme/../../reports",
                    fetch.API + "acme/%2e%2e/x", fetch.API + "acme/custom_fields",
                    fetch.API + "acme\n", fetch.API + "acme#x", fetch.CORE + "?x", fetch.CORE + "/",
                    "file:///etc/passwd", ""):
            with mock.patch.object(fetch, "send") as send:
                with self.assertRaises(fetch.Refused, msg=url):
                    fetch.network(self.token)(url, {})
            send.assert_not_called()

    def test_token_files_that_hold_no_token(self):
        for text in ("", "\n", "token", "a:b:c d", "a:", ":b", "a b:c", "a:b\nc:d",
                     "a:b\r\nX-Evil: 1",
                     "a:\u00e9"):
            self.token.write_text(text)
            with self.assertRaises(fetch.FetchFailed) as caught:
                fetch.network(self.token)
            self.assertEqual(str(caught.exception),
                             "token: the file does not hold identifier:token")
        self.token.unlink()
        with self.assertRaises(fetch.FetchFailed):
            fetch.network(self.token)

    def test_the_token_is_nowhere_in_a_snapshot(self):
        api = Api()
        with mock.patch.object(fetch, "send", side_effect=api):
            snapshot = fetch.take("acme", self.token.parent, get=fetch.network(self.token),
                                  core=None, now=NOW)
        self.assertEqual({"Authorization" in headers for url, headers in api.asked
                          if url != fetch.CORE}, {True})
        for path in snapshot.iterdir():
            for secret in (TOKEN, TOKEN.split(":")[1], BASIC, "Authorization"):
                self.assertNotIn(secret, path.read_text())


class Loopback(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), Server)
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.here = f"http://127.0.0.1:{self.server.server_port}"
        Server.seen.clear()

    def test_statuses_come_back_as_they_are(self):
        self.assertEqual(fetch.send(self.here + "/x", {})[::2], (200, b"hello"))
        self.assertEqual(fetch.send(self.here + "/missing", {})[0], 404)

    def test_a_redirect_is_not_followed(self):
        self.assertEqual(fetch.send(self.here + "/moved", {})[0], 302)
        self.assertEqual(Server.seen, ["/moved"])

    def test_half_an_answer_is_a_network_error(self):
        with self.assertRaises(OSError):
            fetch.send(self.here + "/cut", {})

    def test_an_answer_too_long(self):
        with mock.patch.object(fetch, "LONGEST", 1000), self.assertRaises(fetch.Refused):
            fetch.send(self.here + "/big", {})

    def test_no_proxy_from_the_environment(self):
        with mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:9", "no_proxy": ""}):
            self.assertEqual(fetch.send(self.here + "/x", {})[0], 200)

    def test_nobody_there(self):
        self.server.shutdown()
        self.server.server_close()
        with self.assertRaises(OSError):
            fetch.send(self.here + "/x", {})


if __name__ == "__main__":
    unittest.main()
