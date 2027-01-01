"""Takes one snapshot of a program: a few GETs to HackerOne's API and one help page.

A snapshot is complete or it is not written. The token goes to the API's program addresses
and nowhere else, no redirect is followed, and no address from an answer is ever used.
"""

import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import time
import urllib.error
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

API = "https://api.hackerone.com/v1/hackers/programs/"
CORE = "https://docs.hackerone.com/en/articles/8494488-core-ineligible-findings"
LISTS = ("structured_scopes", "scope_exclusions", "weaknesses", "updates")
HANDLE = r"[A-Za-z0-9_-]{1,64}"
# Every address the token may go to.
API_URL = re.compile(rf"{re.escape(API)}{HANDLE}(/bounty_table|/({'|'.join(LISTS)})"
                     r"\?page%5Bsize%5D=100&page%5Bnumber%5D=[0-9]{1,3})?")

TIMEOUT = 30
LONGEST = 20_000_000
MAX_PAGES = 100
WAITS = (2, 5)  # seconds before the second and the third try
BUSY = (20, 45)  # the same after a 429: HackerOne counts its requests by the minute
PAGE = 100  # rows
DAY = 24 * 3600

# The texts that the rules are made from. Each is a string, or null when there is none.
TEXTS = {"program": ("policy", "introduction", "credential_instructions"),
         "structured_scopes": ("instruction",), "scope_exclusions": ("category", "details"),
         "weaknesses": ("name", "external_id"), "updates": ("title", "message")}


class FetchFailed(Exception):
    """`source` is what could not be fetched. The text is ours, never the server's."""

    def __init__(self, source, why):
        super().__init__(f"{source}: {why}")
        self.source, self.why = source, why


class Refused(Exception):
    """A request or an answer that another try does not mend."""


# --- the network ----------------------------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None  # urllib then raises the redirect as an HTTPError


def send(url, headers):
    """One GET as (status, headers, body). Raises OSError when there is no whole answer."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect,
        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        try:
            answer = opener.open(urllib.request.Request(url, headers=headers), timeout=TIMEOUT)
        except urllib.error.HTTPError as error:
            answer = error
        with answer:
            body = answer.read(LONGEST + 1)
    except http.client.HTTPException as error:
        raise OSError("broken answer") from error
    if len(body) > LONGEST:
        raise Refused("the answer is too long")
    length = answer.headers.get("Content-Length", "")
    if length.isdigit() and int(length) != len(body):
        raise OSError("the answer was cut short")
    return answer.status, answer.headers, body


def network(token_file):
    """The real `get` for take(). It alone knows the token, and adds it for the API."""
    try:
        token = Path(token_file).read_text(encoding="ascii").removesuffix("\n")
    except (OSError, ValueError):
        token = ""
    if not re.fullmatch(r"[!-9;-~]+:[!-~]+", token):
        raise FetchFailed("token", "the file does not hold username:token")
    basic = "Basic " + base64.b64encode(token.encode()).decode()

    def get(url, headers):
        if API_URL.fullmatch(url):
            headers = {**headers, "Authorization": basic}
        elif url != CORE:
            raise Refused("not an address this program may ask")
        return send(url, headers)
    return get


# --- reading answers ------------------------------------------------------------------

class Article(HTMLParser):
    """The visible text of a page, a line for each block. The names of the other articles that
    it links to are left out: they change, and any change means reading the text again."""
    HIDDEN = {"script", "style", "noscript", "template", "svg", "head", "nav", "footer"}
    INLINE = {"a", "abbr", "b", "code", "em", "i", "mark", "s", "small", "span", "strong", "sub",
              "sup", "u"}

    def __init__(self):
        super().__init__()
        self.hidden, self.other, self.text = 0, False, []

    def handle_starttag(self, tag, attributes):
        self.hidden += tag in self.HIDDEN
        if tag == "a":
            self.other = ("data-testid", "article-link") in attributes
        self.text.append("" if tag in self.INLINE else "\n")

    def handle_endtag(self, tag):
        self.hidden = max(0, self.hidden - (tag in self.HIDDEN))
        self.other = self.other and tag != "a"
        self.text.append("" if tag in self.INLINE else "\n")

    def handle_data(self, data):
        if not self.hidden and not self.other:
            self.text.append(re.sub(r"\s+", " ", data))


def article(body):
    page = Article()
    page.feed(body.decode("utf-8", "replace"))
    page.close()
    lines = [line.strip() for line in "".join(page.text).split("\n")]
    # The page's age changes every week, and any change means reading the text again.
    lines = [line for line in lines if line and not re.fullmatch(r"Updated .{1,40}", line)]
    # A heading, so that what stands below it does not count as part of the list above.
    return "\n".join("# " + line if line == "Related Articles" else line for line in lines)


def seal(text):
    return hashlib.sha256(text.encode()).hexdigest()


def usable(id_, form=r"[\w-]{1,40}"):
    """Whether an id can stand in the name of a source."""
    return type(id_) in (str, int) and re.fullmatch(form, str(id_), re.A)


def sound(source, thing):
    """Raises for a program or a row that the rules could not be made from, and names what is
    wrong with it. Nothing that HackerOne may leave empty counts as wrong."""
    def need(good, what):
        if not good:
            raise FetchFailed(source, f"{what} has an unknown shape")

    def text(value):
        return value is None or isinstance(value, str)

    about = thing.get("attributes")
    need(isinstance(about, dict), "attributes")
    for key in TEXTS[source]:
        need(text(about.get(key)), key)
    if source == "structured_scopes":
        need(isinstance(about.get("asset_identifier"), str), "asset_identifier")
    platform, exemplary = (about.get(f"{kind}_standards_exclusions") or []
                           for kind in ("platform", "exemplary"))
    need(isinstance(platform, list) and all(
        isinstance(row, dict) and text(row.get("platform_standard"))
        and text(row.get("justification")) for row in platform), "platform_standards_exclusions")
    need(isinstance(exemplary, list) and all(map(text, exemplary)),
         "exemplary_standards_exclusions")
    files = thing.get("relationships") or {}
    for key, nothing in (("attachments", {}), ("data", [])):
        need(isinstance(files, dict), "relationships")
        files = files.get(key) or nothing
    need(isinstance(files, list), "attachments")
    for file in files:
        named = isinstance(file, dict) and (file.get("attributes") or {})
        need(isinstance(named, dict) and usable(file.get("id")) and text(named.get("file_name")),
             "attachments")


class Run:
    """The requests of one snapshot."""

    def __init__(self, handle, get, now, file):
        self.handle, self.get, self.now, self.file = handle, get, int(now), file
        self.started, self.log = time.monotonic(), []

    def note(self, url, status, size, at):
        """Logs one request, at once in the file, so that a failed sync leaves its log too."""
        self.log.append({"method": "GET", "url": url, "status": status, "bytes": size, "at": at})
        if self.file:
            with open(self.file, "a", encoding="ascii") as file:
                file.write(json.dumps(self.log[-1]) + "\n")

    def ask(self, source, url):
        """(status, body) of the first answer that is not a passing fault."""
        # 409: a new version of the table went live while it was read.
        passing = {0, 429, 409} if source == "bounty_table" else {0, 429}
        soon, later = list(WAITS), list(BUSY)
        while True:
            at = self.now + int(time.monotonic() - self.started)
            try:
                status, _, body = self.get(url, {"Accept": "application/json, text/html",
                                                 "User-Agent": "bounty-scope"})
            except Refused as refused:
                self.note(url, 0, 0, at)
                raise FetchFailed(source, str(refused)) from None
            except OSError:
                status, body = 0, b""
            self.note(url, status, len(body), at)
            if status not in passing and status < 500:
                return status, body
            waits = later if status == 429 else soon
            if not waits:
                raise FetchFailed(source, f"status {status}" if status else "no answer")
            time.sleep(waits.pop(0))

    def data(self, source, url, kind):
        """The `data` of an answer, which has to be a `kind`, and its `links`. A single object
        may also come without `data` around it: the documentation shows a program with it, and
        the API sends one without."""
        status, body = self.ask(source, url)
        if status != 200:
            hint = ", HackerOne refuses the username or the token" if status == 401 else ""
            raise FetchFailed(source, f"status {status}{hint}")
        try:
            answer = json.loads(body.decode("utf-8"))
        except (ValueError, RecursionError):
            raise FetchFailed(source, "the answer is not JSON") from None
        if not isinstance(answer, dict):
            raise FetchFailed(source, "the answer has an unknown shape")
        if kind is dict and "data" not in answer and isinstance(answer.get("attributes"), dict):
            return answer, {}
        if "data" not in answer:
            raise FetchFailed(source, "the answer holds no data")
        data, links = answer["data"], answer.get("links") or {}
        if not isinstance(data, kind) or not isinstance(links, dict):
            raise FetchFailed(source, "the answer has an unknown shape")
        return data, links

    def program(self):
        program, _ = self.data("program", API + self.handle, dict)
        fields = program.get("attributes")
        handle = fields.get("handle") if isinstance(fields, dict) else None
        if not isinstance(handle, str) or handle.lower() != self.handle.lower():
            raise FetchFailed("program", "the answer is about another program")
        sound("program", program)
        return program

    def rows(self, source):
        """All rows of a list. One that has more pages is read twice: a row that is removed
        meanwhile moves another one to a page that was already read."""
        rows, pages = self.pages(source)
        if pages > 1:
            before, (rows, _) = rows, self.pages(source)
            if {str(r["id"]) for r in rows} != {str(r["id"]) for r in before}:
                raise FetchFailed(source, "the list changed while it was read")
        return rows

    def pages(self, source):
        """The rows of all pages, and how many pages there were. Reading goes on while there is
        a next page, even after a short one: a server may hand out fewer rows than asked for.
        It also goes on after a full page when none so far named a last one."""
        rows, seen, last = [], set(), 0
        for number in range(1, MAX_PAGES + 1):
            page, links = self.data(source, f"{API}{self.handle}/{source}?page%5Bsize%5D={PAGE}"
                                            f"&page%5Bnumber%5D={number}", list)
            for row in page:
                id_ = row.get("id") if isinstance(row, dict) else None
                if not (usable(id_, "[0-9]{1,20}") if source == "structured_scopes"
                        else usable(id_)):
                    raise FetchFailed(source, "a row has no id")
                sound(source, row)
                if str(id_) in seen:
                    raise FetchFailed(source, "a row came twice, so others may be missing")
                seen.add(str(id_))
            rows += page
            named = re.search(r"page(?:%5B|\[)number(?:%5D|\])=([0-9]{1,9})",
                              str(links.get("last")), re.I)
            last = max(last, int(named[1]) if named else 0)
            if links.get("next"):
                continue
            if number < last:
                raise FetchFailed(source, f"only {number} of {last} pages came")
            # HackerOne has no more than MAX_PAGES for a list, so a full last one may be cut.
            if len(page) != PAGE or last and number < MAX_PAGES:
                return rows, number
        raise FetchFailed(source, f"more than {MAX_PAGES} pages")

    def bounty_table(self):
        """What the program pays, or None. No rule rests on it, so it stops no sync: the log of
        requests says whether there is no table or no answer."""
        try:
            return self.data("bounty_table", f"{API}{self.handle}/bounty_table", dict)[0]
        except FetchFailed:
            return None

    def core(self, copy):
        """The core ineligible page, or `copy` when that is whole and under a day old."""
        try:
            status, body = self.ask("core", CORE)
            if status != 200:
                raise FetchFailed("core", f"status {status}")
            text = article(body)
            if "ineligible" not in text.lower():
                raise FetchFailed("core", "the page is not the list of ineligible findings")
            return {"url": CORE, "fetched_at": self.now, "text": text, "sha256": seal(text)}
        except FetchFailed:
            if (isinstance(copy, dict) and copy.get("url") == CORE
                    and type(copy.get("fetched_at")) is int
                    and 0 <= self.now - copy["fetched_at"] <= DAY
                    and isinstance(copy.get("text"), str)
                    and copy.get("sha256") == seal(copy["text"])):
                return copy
            raise


def to_disk(path):
    """So that a file, or the names in a folder, are still there after a power cut."""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def take(handle, folder, *, get, core, now, log=None):
    """Writes one snapshot into a new folder under `folder`, named by its time, and returns
    that. `get` is network(token_file), `core` the last core.json or None, `now` in epoch
    seconds. program.json and bounty_table.json hold the object inside `data`. Every request
    is also added to the file `log`, whether the snapshot comes to an end or not."""
    if not re.fullmatch(HANDLE, handle):
        raise FetchFailed("handle", "not a program's handle")
    run = Run(handle, get, now, log)
    name = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(run.now))
    target, part = Path(folder, name), Path(folder, f".{name}.part")
    if target.exists():
        raise FetchFailed("snapshot", "there is one from this second already")

    files = {"program": run.program()}
    files |= {source: run.rows(source) for source in LISTS}
    files["bounty_table"] = run.bounty_table()
    files["core"] = run.core(core)
    files["meta"] = {"handle": handle, "fetched_at": run.now, "requests": run.log}

    shutil.rmtree(part, ignore_errors=True)
    part.mkdir(parents=True)
    try:
        for name, value in files.items():
            (part / f"{name}.json").write_text(json.dumps(value, indent=1) + "\n")
            to_disk(part / f"{name}.json")
        to_disk(part)
        part.rename(target)
        to_disk(folder)
    finally:
        shutil.rmtree(part, ignore_errors=True)
    return target
