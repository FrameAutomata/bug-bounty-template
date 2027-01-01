"""What the program's text says: one row per method and bug type, each resting on a line.

The stricter source always wins. Nothing here allows a host, a path or a repo, and an
`allowed` that a line gives is a proposal: state.py holds it back until the user agrees.
The reader's rows are believed only as far as the line they quote. Keywords ("tripwires")
catch what the reader leaves out, so text that misleads it can only make a method stricter.
A bug type that it calls wanted may at worst turn out not to be rewarded.
"""

import functools
import hashlib
import json
import math
import re
from pathlib import Path

from bounty_scope import assets
from bounty_scope.text import (LONGEST, LONGEST_SENTENCE, bare, clean, governed, level,
                               normalise, plain, sentences, split, visible, warnings)

STRICTEST = ("banned", "unclear", "not_rewarded", "allowed")
# What a line with this verdict says against a row. More of it is stricter.
SAYS = {"allowed": (), "not_rewarded": ("not rewarded",), "unclear": ("unclear",),
        "banned": ("unclear", "banned")}
# HackerOne's own words and what the program excludes. A permission does not come from there.
NEVER_PERMITS = {"core", "standard", "exclusion"}
MOST_DENIES = 5000  # hosts and paths that the text names, counted by line
MOST_PATHS = 50_000  # the same paths, each counted on every host it is for

NOT = r"(?:do|does|did|is|are|was|can|could|should|would|must|may|might|will|wo|ca) ?n[o']t"
# A cross or a no-entry sign, as a symbol or by its name without the underscore.
CROSS = "[\u274c\u274e\u2716-\u2718\u26d4\U0001f6ab]|:(?:x|noentry\\w*):"
# With the subject on the same line, enough to ask the user.
RESTRICTS = re.compile(
    rf"\b(?:{NOT}|not|dont|cant|no|nor|none|never|only|must|unless|except\w*|without|"
    r"limit(?:ed|s)?|prohibit\w*|forbid\w*|ban(?:s|ned)?|avoid\w*|refrain\w*|disallow\w*|"
    r"den(?:y|ied)|exclu\w+|restrict\w*|ineligible|unacceptable|illegal|unauthori[sz]ed|"
    r"unwelcome|permission|consent|approval|confidential\w*|non-?disclosure|stop|cease|halt|"
    r"paus\w+|suspend\w*|closed|out[- ]of[- ]scope|off[- ]limits)\b|" + CROSS)
# Says that something is out: enough for a heading to speak for the list below it, and to
# deny a host that is named on the line.
EXCLUDES = re.compile(
    rf"\b(?:{NOT}|dont|never|not (?:\w+ ){{0,2}}(?:scope|eligible|allowed|accepted|permitted|"
    r"rewarded|authori[sz]ed|interested)|no (?:bounty|reward|testing)|out[- ]of[- ]scope|"
    r"off[- ]limits|exclu\w+|ineligible|unacceptable|prohibit\w*|forbid\w*|ban(?:s|ned)|avoid\w*|"
    r"refrain\w*|disallow\w*|remov(?:ed|ing)|retired|no longer|non-?(?:qualifying|eligible))\b|"
    + CROSS)
# How a heading starts that takes its part out of an exclusion above it.
IN_SCOPE = re.compile(r"in[- ]scope\b")
EXCEPTS = re.compile(
    r"\b(?:unless|except(?:ion|ions|ing)?|without|other than|only (?:if|when)|"
    r"(?:no|non|low)[- ](?:\w+ )?(?:sensitive|impact|security)|demonstrat\w+)\b")

COUNTS = {word: n for n, word in enumerate(
    "zero one two three four five six seven eight nine ten eleven twelve".split())} | {
    "fifteen": 15, "twenty": 20, "thirty": 30, "fifty": 50, "sixty": 60, "hundred": 100,
    "a hundred": 100, "one hundred": 100, "thousand": 1000, "a thousand": 1000,
    "one thousand": 1000}
COUNT = r"\d[\d,]*(?:\.\d+)?|" + "|".join(sorted(COUNTS, key=len, reverse=True))
SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
RATE = re.compile(
    rf"(?<!\d[,.])\b(?>({COUNT}))\)? ?(?:(?:(?:\w+ )?(?:requests?|reqs?|queries|calls|hits) ?"
    rf"(?:an?|each|every|per|/)|per|/) ?(?:({COUNT}) )?"
    r"(s|sec|seconds?|m|min|minutes?|h|hr|hours?|d|days?)|rps)\b")

RULES_PAGE = re.compile(r"rules|scope|criteria|ineligible|terms|guideline|restriction|exclusion")
BARE_PATH = re.compile(r"(?<![\w/.:<@})\]*-])/[A-Za-z][^\s\"'<>()|`,]*")
FILE = re.compile(r"\{F(\d{1,20})\}")  # how HackerOne's markdown names an attached file
ADDRESS = re.compile(r"(?:\[([^\[\]]*)\]\()?(https?://[^\s()<>\"']+)")


def load_vocab():
    return json.loads(Path(__file__).with_name("vocab.json").read_text(encoding="utf-8"))


# The sources

def fields(thing):
    """The attributes of a JSON:API object, with or without the `data` around it."""
    return thing.get("data", thing)["attributes"]


def name_of(kind, row):
    id_ = str(row["id"])
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", id_):
        raise ValueError(f"a {kind} has an id that is none")
    return f"{kind}:{id_}"


def sources(snapshot):
    """Every text that can hold a rule, as numbered lines."""
    program = fields(snapshot["program"])
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", program["handle"]):
        raise ValueError("the program has a handle that is none")
    page = f"https://hackerone.com/{program['handle']}"
    found = []

    def add(name, link, *texts, **more):
        lines = [line for text in texts for line in split(text)]
        if any(line.strip() for line in lines):
            found.append({"id": name, "link": link, "lines": lines, **more})

    def each(kind, rows, link, *keys):
        for row in sorted(rows, key=lambda r: (len(str(r["id"])), str(r["id"]))):
            about, more = row["attributes"], {}
            if kind == "scope":
                more["note_on"] = assets.shown(about["asset_identifier"])
            if kind == "update":  # so that the user sees how old a line is
                day = re.match(r"\d{4}-\d\d-\d\d(?!\d)", str(about.get("created_at")))
                more["posted"] = day[0] if day else "on an unknown day"
            add(name_of(kind, row), link, *(about.get(key) for key in keys), **more)

    for name in ("policy", "introduction", "credential_instructions"):
        add(name, f"{page}?type=team", program.get(name))
    each("scope", snapshot["structured_scopes"], f"{page}/policy_scopes", "instruction")
    each("exclusion", snapshot["scope_exclusions"], page, "category", "details")
    for n, (standard, why) in enumerate(standards(program), 1):
        add(f"standard:{n}", page, standard, why)
    each("update", snapshot["updates"], f"{page}/updates", "title", "message")
    add("core", clean(snapshot["core"]["url"]), snapshot["core"]["text"])
    if len({s["id"] for s in found}) != len(found):
        raise ValueError("two texts have the same id")
    return found


def standards(program):
    """The HackerOne standards the program does not follow, each with its reason."""
    def named(text):
        return text if any(map(str.strip, split(text))) else "a standard without a name"

    return [(named(s.get("platform_standard")), s.get("justification"))
            for s in program.get("platform_standards_exclusions") or []] + [
            (named(s), None) for s in program.get("exemplary_standards_exclusions") or []]


# Words

class Words:
    """Which methods and bug types a normalised line is about."""

    def __init__(self, vocab):
        def rules(entries):
            return {k: re.compile(rf"\b(?:{'|'.join(e['words'])})\b") for k, e in entries.items()}
        self.vocab = vocab
        self.method_words, self.type_words = rules(vocab["methods"]), rules(vocab["types"])
        self.rate = re.compile(rf"\b(?:{'|'.join(vocab['rate'])})\b")
        self.cwe = {c: k for k, e in vocab["types"].items() for c in e.get("cwe", ())}

    def methods(self, line):
        return [name for name, words in self.method_words.items() if words.search(line)]

    def types(self, line):
        found = []
        for name, words in self.type_words.items():
            # Taken out, so that "self-XSS" is not also a line about XSS.
            line, hits = words.subn(" ; ", line)
            if hits:
                found.append(name)
        return found

    def type_of(self, *names):
        """The one bug type that a CWE, an id or a weakness name stands for, or None."""
        names = [normalise(str(n)) for n in names if n]
        for name in names:
            if name in self.cwe or name in self.vocab["types"]:
                return self.cwe.get(name, name)
        spaced = [name.replace("-", " ") for name in names]
        # "Rate limiting" stands for issues with it.
        for name in (*names, *spaced, *(f"{name} issues" for name in spaced)):
            if len(found := self.types(name)) == 1:
                return found[0]
        return None


def rates(line):
    """Every limit a normalised line states, as (count, seconds)."""
    for count, every, unit in RATE.findall(line):
        yield number(count), (every and number(every) or 1) * SECONDS[unit[:1] or "s"]


def excuse(line):
    """The line, when it names an exception to what it says."""
    return clean(line) if EXCEPTS.search(normalise(line)) else None


def counts(line):
    """Every number on a normalised line, in digits or in words."""
    return {number(count) for count in re.findall(rf"\b(?:{COUNT})\b", line)}


def number(text):
    return COUNTS[text] if text in COUNTS else float(text.replace(",", ""))


# The rows

class Book:
    """The sources, and what was found on their lines. Lines count from 1; 0 is no line."""

    def __init__(self, texts, misquoted):
        self.misquoted = misquoted  # as in reader.validate
        self.texts = {s["id"]: s for s in texts}
        self.warned = {s["id"]: warnings(s["lines"]) for s in texts if s["id"] != "core"}
        self.above = {s["id"]: governed(s["lines"], EXCLUDES.search, s["id"].startswith("update:"),
                                        lambda words: IN_SCOPE.match(words)
                                        and not RESTRICTS.search(words)) for s in texts}
        self.groups = {s["id"]: {i + 1: [j + 1 for j in group] for group in sentences(s["lines"])
                                 for i in group} for s in texts}
        self.found, self.notices = {}, {}

    def line(self, source, n):
        return self.texts[source]["lines"][n - 1] if n else ""

    def quote(self, source, n):
        """The line, in `note_on` the asset when it stands in the note on one, and in `posted`
        the day of an update."""
        text = self.texts.get(source, {})
        more = {key: text[key] for key in ("note_on", "posted") if key in text}
        return {"source": source, "line": n, "quote": clean(self.line(source, n)),
                "link": text.get("link", ""), **more}

    def sha(self, source, n):
        """Stands for a line with all that decides what it says: its source, the heading above
        it and the rows of its sentence. An answer to the line lapses when any of it changes."""
        rows = (normalise(self.line(source, row)) for row in self.groups[source][n])
        text = "\n".join([source, normalise(self.under(source, n)), *rows])
        return hashlib.sha256(text.encode()).hexdigest()

    def heading(self, source, n):
        """The line above that rules this one out, or 0."""
        above = self.above[source][n - 1]
        return 0 if above is None else above + 1

    def add(self, row, source, n, verdict, by, unless=None):
        self.found.setdefault(row, {}).setdefault((source, n, verdict, by), unless)

    def notice(self, code, source="", n=0, rows=(), **more):
        note = self.notices.setdefault(
            (code, source, n), {"code": code, **self.quote(source, n), "rows": [], **more})
        note["rows"] += rows

    def row(self, id_, default="allowed", basis="line", permits=True):
        """The row for `id_`: its strictest evidence, or else the default. With `permits`
        a line that allows is evidence too."""
        found = self.found.get(id_, {})
        counted = {v for _, _, v, by in found if by != "default" and (permits or v != "allowed")}
        verdict = min(counted, key=STRICTEST.index, default=None)
        excuses = [unless for key, unless in found.items() if key[2] == verdict]
        misquoted = self.misquoted.get(id_, [])
        lines = {*(normalise(self.line(source, n)) for source, n, _, _ in found),
                 *(quote for quote, _ in misquoted)}
        claims, bans = self.claims(id_)
        return {"id": id_, "kind": id_.split(":")[0], "verdict": verdict or default,
                "claims": sorted({hashed(claim) for claim in claims}),
                "bans": sorted({hashed(ban) for ban in bans}),
                "misquoted": min((v for _, v in misquoted), key=STRICTEST.index, default=None),
                # An exception counts only when everything that says no names one.
                "unless": excuses[0] if excuses and all(excuses) else None,
                "evidence": [self.evidence(*key, unless) for key, unless in found.items()],
                "basis": "line" if verdict else basis,
                "approval_sha": hashed(sorted(lines))}

    def evidence(self, source, n, verdict, by, unless):
        """What a line says about a row, with what an earlier reading of it is compared by."""
        # The end of a long heading is what rules the lines below it.
        about = {"unless": bool(unless), "under": visible(self.under(source, n)).strip()[-LONGEST:],
                 "ban": verdict == "banned" and hashed(self.ban(source, n))}
        return {**self.quote(source, n), "verdict": verdict, "by": by,
                **{k: v for k, v in about.items() if v}}

    def under(self, source, n):
        """The words of the heading that rules the line out, or nothing. It can take some rows."""
        above = self.heading(source, n) if n and source in self.above else 0
        return " ".join(self.line(source, row).strip() for row in self.groups[source][above]
                        ) if above else ""

    def ban(self, source, n):
        """What a ban is known by: all rows of its sentence, and the heading above it."""
        rows = self.groups[source][n] if n else ()
        return (" ".join(normalise(self.line(source, row)) for row in rows),
                normalise(self.under(source, n)))

    def claims(self, id_):
        """What each line says against the row, as (line, what), and its bans, as `ban` has them.
        An answer to the row lapses when a line says more than it did, and one to a ban when it
        stands under another heading. A ban also says all that `unclear` does, so what gets milder
        is nothing new. The words of a misquote stand for the line nobody knows."""
        found, bans = set(), set()
        for (source, n, verdict, by), unless in self.found.get(id_, {}).items():
            line, above = normalise(self.line(source, n)), normalise(self.under(source, n))
            found |= {(line, says) for says in SAYS[verdict]}
            if verdict == "not_rewarded" and not unless:
                found.add((line, "without an exception"))
            if verdict != "allowed" and by == "api":
                found.add((line, "a field of HackerOne"))
            if above:
                found.add((line, f"under {above}"))
            if verdict == "banned":
                bans.add(self.ban(source, n))
        for quote, verdict in self.misquoted.get(id_, ()):
            found |= {(quote, says) for says in SAYS[verdict] or SAYS["unclear"]}
            if verdict == "banned":
                bans.add((quote, "misquoted"))
        return found, bans


def hashed(words):
    return hashlib.sha256("\n".join(words).encode()).hexdigest()


class Denies:
    """What the text takes out of scope, kept to what is in scope today. Every line that does
    so is kept, because the user may answer one of them and not the others."""

    def __init__(self, book, hosts):
        self.book, self.table, self.hosts, self.paths = book, hosts, {}, {}
        self.named = set()
        # Once for each line: a long one may name thousands of paths.
        self.said = functools.cache(
            lambda source, n: {"sha": book.sha(source, n), **book.quote(source, n)})
        self.ours = sorted({assets.host_of(h["entry"]) for h in hosts})

    def host(self, name, source, n, by):
        if name in self.ours:
            self.book.notice("exact-asset-named", source, n)
            # The table still lists it, so a keyword is not enough. No line of text can
            # mean a whole wildcard of the table either.
            if by == "tripwire" or "*" in name:
                return
        elif not any(assets.covers(ours, name) for ours in self.ours):
            return
        self.hosts.setdefault((name, source, n), {
            "entry": name, "why": "text", "by": by, **self.said(source, n)})
        self.count(name, source, n)

    def count(self, *named):
        """A hostile text could name so many that no guard gets through them."""
        self.named.add(named)
        if len(self.named) > MOST_DENIES or len(self.paths) > MOST_PATHS:
            raise ValueError("the text names more hosts and paths than can be right")

    def path(self, name, path, source, n, by):
        """Without a name: on the asset whose instruction this is, or else everywhere."""
        path = re.sub(r"(/\*)+$", "", assets.denied_path(path))
        names = [name] if name else [
            assets.host_of(h["entry"]) for h in self.table
            if source == f"scope:{h['asset']}"] or self.ours
        for name in names:
            if not path:
                self.host(name, source, n, by)
            elif "/" in name:
                self.book.notice("path-not-enforced", source, n)
            elif name in self.ours or any(assets.covers(ours, name) for ours in self.ours):
                verb = "deny" if by == "reader" else "unclear"
                self.paths.setdefault((name, path, verb, source, n), {
                    "verb": verb, "host": name, "path": path, "by": by,
                    **self.said(source, n)})
                self.count(path, source, n)

    def tripwire(self, source, n):
        """The addresses on a line that says something is out of scope."""
        named, rest = assets.mentions(assets.plain(bare(self.book.line(source, n))))
        for _, host, path in named:
            if assets.is_repo(host, path):
                self.book.notice("repo-named", source, n)
            if path:
                self.path(host, path, source, n, "tripwire")
            else:
                self.host(host, source, n, "tripwire")
        for path in BARE_PATH.findall(rest):
            if source in {f"scope:{h['asset']}" for h in self.table}:
                self.path(None, path.rstrip(".,:!"), source, n, "tripwire")
            else:
                self.book.notice("path-named", source, n)

    def result(self):
        """With the names above and below, as for an asset that the table excludes."""
        found = {"hosts": self.table, "denied": [self.hosts[k] for k in sorted(self.hosts)]}
        assets.widen(found)
        entries = {}
        for item in found["denied"]:
            entries.setdefault((item["entry"], item["source"], item["line"]), item)
        return [entries[k] for k in sorted(entries)], [self.paths[k] for k in sorted(self.paths)]


def build(snapshot, read, vocab):
    """The rows and restrictions in the program's text. `read` is what reader.validate gave,
    or None while nobody has read the text."""
    program, words, read = fields(snapshot["program"]), Words(vocab), read or {}
    book = Book(sources(snapshot), read.get("misquoted", {}))
    table = assets.generate(snapshot["structured_scopes"])
    denies = Denies(book, table["hosts"])

    quoted = from_reader(book, denies, read, vocab)
    from_program(book, snapshot, program, words)
    from_core(book, vocab, words)
    tripwires(book, denies, words, quoted)
    rates = from_rates(book, read.get("limits", []), words)
    unread(book, [snapshot["program"].get("data", snapshot["program"]),
                  *snapshot["structured_scopes"]], read.get("links", []))
    for asset in table["other"]:
        if not asset["in"] and asset["type"] not in assets.NAME_TYPES:
            book.notice("exclusion-not-understood", f"scope:{asset['asset']}",
                        quote=asset["identifier"])

    rows = [book.row(f"method:{name}", m["silence"],
                     "silence" if m["silence"] == "allowed" else "default",
                     permits=m["silence"] != "allowed")
            for name, m in vocab["methods"].items()]
    headers = {}
    for header in read.get("headers", []):
        name = headers.setdefault(header["name"].lower(), header["name"])
        book.add(f"header:{name}", header["source"], header["line"], "allowed", "reader")
    rows += [book.row("limit:rate", basis="silence")]
    rows += [book.row(f"header:{headers[h]}") for h in sorted(headers)]
    rows += type_rows(book, snapshot, vocab, words)

    denied_hosts, denied_paths = denies.result()
    return {"rows": rows, "rates": rates, "denied_hosts": denied_hosts,
            "denied_paths": denied_paths, "notices": noticed(book, rows),
            "lines": {(source, words) for source, text in book.texts.items()
                      for line in text["lines"] if (words := normalise(clean(line)))},
            "program": {"submission_state": program.get("submission_state"),
                        "gateway": program.get("gateway"),
                        "policy": bool(visible(program.get("policy") or "").strip()),
                        "open_scope": program.get("open_scope") is True}}


def from_reader(book, denies, read, vocab):
    """Takes over the reader's rows. Returns the lines it quoted for each row and source."""
    quoted = {}
    for kind, name in (("method", "methods"), ("type", "bug_types")):
        for r in read.get(name, []):
            row, source, n = f"{kind}:{r['id']}", r["source"], r["line"]
            if r["verdict"] != "allowed":
                book.add(row, source, n, r["verdict"], "reader",
                         r["unless"] or excuse(book.line(source, n)))
            elif source.split(":")[0] in NEVER_PERMITS:
                continue
            else:
                permit(book, row, source, n)
                # Of these nobody is asked, so a word on the line that restricts still counts.
                if kind == "type" or vocab["methods"][r["id"]]["silence"] == "allowed":
                    continue
            quoted.setdefault((row, source), set()).add(n)
    for r in read.get("denied_hosts", []):
        denies.host(r["host"], r["source"], r["line"], "reader")
    for r in read.get("denied_paths", []):
        denies.path(r["host"], r["path"], r["source"], r["line"], "reader")
    for what in read.get("dropped", []):
        # Not on any line of the text, so nobody knows what the program says about it.
        if what.startswith(("method:", "type:", "limit:")):
            book.add(what, "", 0, "unclear", "reader")
        book.notice("reader-row-dropped", rows=[what])
    return quoted


def permit(book, row, source, n):
    """A line that the reader takes for a permission, as far as the line itself can carry one."""
    above, line = book.heading(source, n), book.line(source, n)
    if n - 1 in book.warned[source] or above:
        for at in filter(None, (above, n)):
            book.add(row, source, at, "unclear", "tripwire")
        return
    book.add(row, source, n, "allowed", "reader")
    # The sentence may go on below, whatever the next rows start with, and hold a condition.
    lines = book.texts[source]["lines"]
    for i in range(n, min(n + LONGEST_SENTENCE, len(lines))):
        text = normalise(lines[i])
        if (not text or normalise(lines[i - 1])[-1:] in tuple(".!?:;")
                or level(lines, i) not in (7, 8)):
            break
        limits = RESTRICTS.search(text) or i in book.warned[source]
        book.add(row, source, i + 1, "unclear" if limits else "allowed", "tripwire")
    if row.startswith("type:"):
        return
    if RESTRICTS.search(normalise(line)):
        book.notice("permit-with-limits", source, n)
    if len(visible(line).strip()) > LONGEST:
        book.notice("cut-line", source, n)


def from_program(book, snapshot, program, words):
    """The exclusions that HackerOne holds as fields."""
    for exclusion in snapshot["scope_exclusions"]:
        source = name_of("exclusion", exclusion)
        if source not in book.texts:
            book.notice("exclusion-without-text", source)
        # As a category "Rate limiting" stands for issues with it.
        category = normalise(exclusion["attributes"].get("category") or "") + " issues"
        for name in words.types(category) if source in book.texts else ():
            excuses = filter(None, map(excuse, book.texts[source]["lines"]))
            book.add(f"type:{name}", source, 1, "not_rewarded", "api", next(excuses, None))
    for i, (standard, _) in enumerate(standards(program), 1):
        standard = standard.replace("_", " ")
        one = words.type_of(standard)
        names = [one] if one else words.types(f"{normalise(standard)} issues")
        for name in names:
            for n, line in enumerate(book.texts[f"standard:{i}"]["lines"], 1):
                if line.strip():
                    book.add(f"type:{name}", f"standard:{i}", n, "unclear", "api")
        if not names:
            book.notice("standard-unmapped", f"standard:{i}", 1)
    if program.get("ai_safe_harbor") is True:
        book.notice("ai-safe-harbor", rows=["method:ai-tools"])


def from_core(book, vocab, words):
    """HackerOne's core list. The vocabulary holds the verdict, the page gives the line."""
    ours = {f"{kind}:{name}": entry["core"]
            for kind, entries in (("method", vocab["methods"]), ("type", vocab["types"]))
            for name, entry in entries.items() if "core" in entry}
    for n, line in enumerate(book.texts.get("core", {}).get("lines", []), 1):
        text = normalise(line)
        named = [f"method:{m}" for m in words.methods(text)] + [
            f"type:{t}" for t in words.types(text)]
        ruled_out = text and book.heading("core", n)
        for row in named:
            # Under such a heading also what the vocabulary has no verdict for: a new ban.
            if row in ours or ruled_out:
                book.add(row, "core", n, ours.get(row, "unclear"), "core", excuse(line))
        if ruled_out and not named:
            book.notice("core-unmapped", "core", n)
    for row, verdict in ours.items():
        if not any(by == "core" for *_, by in book.found.get(row, ())):
            book.add(row, "core", 0, verdict, "core")
            book.notice("core-changed", "core", 0, [row])


def tripwires(book, denies, words, quoted):
    """Lines that restrict something and that the reader did not quote for it."""
    mapped = {source for row in book.found.values() for source, *_, by in row if by == "api"}
    known = {(source, row) for row, found in book.found.items() for source, *_ in found}

    def more(source, line):
        return any((source, f"type:{t}") not in known for t in words.types(line))

    # Lines about one bug type often name others in passing. Those are left alone when the
    # reader found them asked for on a line that restricts nothing.
    typed = {(source, n) for (row, source), lines in quoted.items() if row.startswith("type:")
             for n in lines}
    wanted = {row for row, found in book.found.items() for source, n, verdict, by in found
              if (verdict, by) == ("allowed", "reader")
              and not RESTRICTS.search(normalise(book.line(source, n)))}
    for source, text in book.texts.items():
        kind = source.split(":")[0]
        if kind in ("core", "standard"):
            continue
        for group in sentences(text["lines"]):
            line = normalise(" ".join(text["lines"][i] for i in group))
            numbers = [i + 1 for i in group]
            above = book.heading(source, numbers[0])
            out = kind == "exclusion" or above or EXCLUDES.search(line)
            if out:
                for n in numbers:
                    denies.tripwire(source, n)
            elif not RESTRICTS.search(line):
                continue
            # The details of an exclusion often name other types only to explain it.
            if source in mapped and more(source, line):
                book.notice("exclusion-names-more", source, next(
                    (n for n in numbers if more(source, normalise(text["lines"][n - 1]))),
                    numbers[0]))
            passing = wanted if typed.issuperset((source, n) for n in numbers) else ()
            for row in [f"method:{m}" for m in words.methods(line)] + [
                    row for t in words.types(line)
                    if source not in mapped and (row := f"type:{t}") not in passing]:
                if not quoted.get((row, source), set()).issuperset(numbers):
                    for n in filter(None, (above, *numbers)):
                        book.add(row, source, n, "unclear", "tripwire")
        if kind == "exclusion" and not any(
                at == source for row in book.found.values() for at, *_ in row):
            book.notice("exclusion-unmapped", source, 1)


def from_rates(book, limits, words):
    """Every line that states a limit, with that in whole requests per second. Below one it
    is 0."""
    found, row = {}, "limit:rate"

    def limit(count, seconds, source, n, by):
        book.add(row, source, n, "allowed", by)
        if seconds < SECONDS["d"]:
            rate = math.floor(min(count / seconds, 10**6))
            found[source, n] = min(rate, found.get((source, n), rate))
        else:
            book.notice("limit-not-enforced", source, n)

    for r in limits:
        if r["what"] == "accounts" or r["per"] == "endpoint":
            book.notice("limit-not-enforced", r["source"], r["line"])
        if r["what"] != "accounts":
            limit(r["value"], SECONDS[r["what"].removeprefix("per_")[0]],
                  r["source"], r["line"], "reader")
    known = {key[:2] for key in book.found.get(row, ())}
    for source, text in book.texts.items():
        if source.split(":")[0] in NEVER_PERMITS:
            continue
        for n, line in enumerate(map(normalise, text["lines"]), 1):
            if "rate-limit-missing" in words.types(line):
                continue
            stated = list(rates(line))
            for count, seconds in stated:
                limit(count, seconds, source, n, "tripwire")
            if (not stated and (source, n) not in known
                    and words.rate.search(line) and RESTRICTS.search(line)):
                book.add(row, source, n, "unclear", "tripwire")
    return [{"rate": rate, "sha": book.sha(source, n), **book.quote(source, n)}
            for (source, n), rate in found.items()]


def unread(book, things, marked):
    """Pages and files that may hold rules and that nobody here reads, and lines that are
    aimed at an AI or hidden from people."""
    for source, warned in book.warned.items():
        for i, code in warned.items():
            book.notice(code, source, i + 1)
    listed = set()
    for thing in things:
        files = (thing.get("relationships") or {}).get("attachments") or {}
        for file in files.get("data") or []:
            title = (file.get("attributes") or {}).get("file_name")
            title = clean(title or "a file without a name")
            if asset := thing["attributes"].get("asset_identifier"):
                title = f"{title}, with the asset {assets.shown(asset)}"
            book.notice("unread-attachment", name_of("attachment", file), quote=title)
            listed.add(str(file["id"]))
    for link in marked:
        if link["holds"] in ("rules", "scope", "exclusions"):
            book.notice("unread-link", link["source"], link["line"])
    for source, text in book.texts.items():
        for n, line in enumerate(text["lines"], 1):
            if set(FILE.findall(line)) - listed and source != "core":
                book.notice("unread-attachment", source, n)
            for title, url in ADDRESS.findall(plain(line)) if source != "core" else ():
                host = re.split(r"[/?#:]", url.split("://", 1)[1].lower())[0]
                if (not ("." + host).endswith((".hackerone.com", ".hackerone-user-content.com"))
                        and RULES_PAGE.search(f"{title} {url}".lower())):
                    book.notice("unread-link", source, n)


def type_rows(book, snapshot, vocab, words):
    listed, others = set(), []
    for weakness in sorted(snapshot["weaknesses"], key=lambda w: name_of("weakness", w)):
        about, source = weakness["attributes"], name_of("weakness", weakness)
        title = about.get("name") or "a weakness without a name"
        if name := words.type_of(about.get("external_id"), title):
            listed.add(name)
            continue
        book.texts[source] = {"lines": [clean(title)], "link": ""}
        row = "type:other-" + source.split(":")[1]
        book.add(row, source, 1, "unclear", "default")
        others.append(book.row(row, "unclear", "default"))
    rows = []
    for name, entry in vocab["types"].items():
        parent = entry.get("parent")
        for key, unless in book.found.get(f"type:{parent}", {}).items():
            if key[2] != "allowed":
                book.add(f"type:{name}", *key, unless)
        on_list = {name, parent} & listed
        rows.append(book.row(f"type:{name}", "allowed" if on_list else "unclear",
                             "listed" if on_list else "default", permits=False))
    return rows + others


def noticed(book, rows):
    """The notices, each with the rows that rest on its line, in the order of the text."""
    by_line = {}
    for row in rows:
        for e in row["evidence"]:
            by_line.setdefault((e["source"], e["line"]), set()).add(row["id"])
    order = {source: n for n, source in enumerate(book.texts)}
    for note in book.notices.values():
        resting = by_line.get((note["source"], note["line"]), set()) if note["line"] else set()
        note["rows"] = sorted(resting | set(note["rows"]))
    return sorted(book.notices.values(),
                  key=lambda n: (order.get(n["source"], -1), n["line"], n["code"]))
