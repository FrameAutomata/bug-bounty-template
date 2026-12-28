"""What is active: the program's current data, held back by what the user decided.

A restriction applies as soon as the program states it and stays until the user drops it.
Anything that allows more waits for the user. merge() is the one place that decides this;
the rest of the file reads and writes the state and the decisions.
"""

import contextlib
import fcntl
import hashlib
import json
import os
import re
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

from bounty_scope.assets import covers, host_of, network
from bounty_scope.text import normalise, visible

ACTS = {"allow", "skip", "own", "deny", "permit", "refuse", "drop"}
STRICTNESS = {"allowed": 0, "not_rewarded": 2, "unclear": 3, "banned": 4}
# `all` never answers these.
ASKED_ALONE = {"method:ai-tools", "method:automated-scanning", "method:brute-force"}
# Whatever the rules engine says, these are not allowed without the user's word.
NEVER_SILENT = ASKED_ALONE | {"method:dos", "method:social-engineering"}
# In full, because a program of the same name may stand earlier in a user's PATH.
DECIDE = "sudo /run/current-system/sw/bin/program-rules"
REASONS = {
    "ai-tools": "AI tools are not allowed for this program, or the user has not answered yet.",
    "unread-text": "The program's text changed and has not been read yet.",
    "submission": "The program is not open for reports.",
    "gateway": "The program requires HackerOne's VPN, and the user has not confirmed it.",
}


class Refused(Exception):
    """Stops the command. The message is ours and safe to print."""


class Roots(NamedTuple):
    state: Path = Path("/var/lib/bounty-scope")
    decisions: Path = Path("/var/lib/bounty-decisions")

    def home(self, handle):
        return self.state / checked_handle(handle)


# --- text -----------------------------------------------------------------------------

def shown(value):
    """Untrusted text as one line that cannot move the cursor, reorder or hide anything."""
    return " ".join(visible(" ".join(str("" if value is None else value).split())).split())


def name(value):
    """The same for a host, repo or asset, where a lookalike letter must show."""
    return shown(value).encode("ascii", "backslashreplace").decode()


def place(e):
    """Where a line stands. In the note on an asset, that asset is named."""
    note = f", in the note on {name(e['note_on'])[:80]}" if e.get("note_on") else ""
    return name(e["source"]) + (f" {name(e['line'])}" if e["line"] else "") + note


def weakness(row):
    """HackerOne's name for a type that has only a number, or "". `row` is a row or an item."""
    lines = row.get("evidence") or [*row.get("quotes", []), *row.get("was_quotes", [])]
    return next((e["quote"] for e in lines if e["source"].startswith("weakness:")), "")


def digest(value):
    text = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def ownable(entry):
    """Only a name or a range that can be one person's: never `*`, `*.com` or a URL."""
    if net := network(entry):
        return net.prefixlen >= 8
    return re.fullmatch(r"(\*\.)?([a-z0-9_-]+\.)+[a-z][a-z0-9-]*", entry) is not None


def related(own, entry):
    """Whether two entries overlap or share a domain. Then `own` is no machine of the
    user's, whatever they answered, and the program's rules hold for it."""
    entry = host_of(entry)
    return (covers(own, entry, True) or covers(entry, own, True)
            or not network(own) and own.split(".")[-2:] == entry.split(".")[-2:])


# --- merge ----------------------------------------------------------------------------

class Said:
    """The user's decisions. The last one on a key counts, but a `deny` holds until a
    later `drop`."""

    def __init__(self, decisions):
        self.last, self.denied, self.lines = {}, {}, {}
        for d in decisions:
            self.last[d["key"]] = d
            if d["act"] == "deny":
                self.denied[d["key"]] = None
            elif d["act"] == "drop":
                self.denied.pop(d["key"], None)

    def act(self, key):
        return self.last.get(key, {}).get("act")

    def agreed(self, act, key, sha):
        """Whether the user answered exactly the question that `sha` stands for."""
        d = self.last.get(key, {})
        return bool(sha) and d.get("act") == act and d.get("sha") == sha

    def lifted(self, x):
        """Whether the user said that the line `x` rests on takes nothing away. `lines` has
        the question that each line of today raises."""
        return self.agreed("permit", f"line {x.get('sha')}", self.lines.get(x.get("sha")))


def merge(generated, built, previous, decisions):
    """(active, pending). `previous` is the last rules.json, or None."""
    said, before = Said(decisions), previous or {}
    seen, lines = before.get("snapshot") or "", built["lines"]
    items = []
    text = {kind: built[key] for kind, key in (
        ("host", "denied_hosts"), ("path", "denied_paths"), ("rate", "rates"))}
    takes = {}
    for kind, entries in text.items():
        for x in entries:
            takes.setdefault(x["sha"], {})[deny_key(kind, x)] = None
    # A yes to a line holds for all that it takes away today, and until the line goes. Without
    # a reading nobody knows which lines went, so none is forgotten then.
    stood = before.get("lines", {})
    since = {**(stood if built.get("unread") else {}),
             **{sha: stood.get(sha, seen) for sha in takes}}
    said.lines = {sha: digest([sha, sorted(keys), since[sha]]) for sha, keys in takes.items()}
    # What the text takes away, but for the lines that the user lifted.
    text = {kind: [x for x in entries if not said.lifted(x)] for kind, entries in text.items()}

    def denies(kind, current):
        old = [x for x in before.get({"host": "denied", "path": "paths", "repo": "repos"}[kind], [])
               if not x.get("in")]
        kept, asked = keep_denies(kind, current, old, said, seen, lines)
        items.extend(asked)
        return kept

    denied = denies("host", generated["denied"] + text["host"])
    paths = denies("path", generated["paths"] + text["path"])
    repos_out = denies("repo", [r for r in generated["repos"] if r["in"] is not True])

    hosts, asked = allows("host", generated["hosts"], denied, said)
    items += asked
    repos_in, asked = allows("repo", [r for r in generated["repos"] if r["in"] is True],
                             repos_out, said)
    items += asked

    own = sorted(key.removeprefix("host ") for key, d in said.last.items()
                 if d["act"] == "own" and key.startswith("host ") and key not in denied
                 and ownable(key.removeprefix("host ")))
    for entry in own:
        hosts.setdefault(f"host {entry}", {"entry": entry, "asset": None, "type": "OWN",
                                           "pays": False, "max_severity": None})
    table = [x["entry"] for x in generated["hosts"] + generated["denied"]]
    own = [e for e in own if not any(related(e, entry) for entry in table)]

    rates, asked = settle_rate(text["rate"], before.get("rates", []), said, seen, lines)
    items += asked
    items += ask_lines(text, takes, said.lines, {
        *said.denied, *(deny_key("host", x) for x in generated["denied"]),
        *(deny_key("path", x) for x in generated["paths"])})
    rows, asked = settle_rows(built, before.get("rows", []), said, seen)
    items += asked
    states, closed, asked = settle_program(built["program"], before.get("states", {}), said, seen)
    items += asked
    for i in items:
        if i["key"].startswith("row ") and any(e.get("note_on") for e in i["quotes"]):
            i["hosts"] = len(generated["hosts"])  # a row holds for all of them

    active = {
        "methods": {r["id"].removeprefix("method:"): r["verdict"]
                    for r in rows if r["kind"] == "method"},
        "rate": min((r["rate"] for r in rates), default=None), "rates": rates,
        "headers": [r["id"].removeprefix("header:") for r in rows if r["kind"] == "header"],
        "own": own, "closed": closed, "states": states, "lines": since,
        "open_scope": built["program"].get("open_scope") is True, "rows": rows,
        "hosts": in_order(hosts), "denied": in_order(denied), "paths": in_order(paths),
        "repos": in_order({**repos_in, **repos_out}),
    }
    bases = [r["basis"] for r in rows if r["verdict"] == "allowed"]
    items.sort(key=lambda i: ("all", "alone", "pick").index(i["ask"]))
    pending = {"items": [i for i in items if "said" not in i],
               "answered": [i for i in items if "said" in i], "notices": built["notices"],
               "counts": {b: bases.count(b) for b in ("listed", "silence")}}
    return active, pending


def in_order(found):
    return [found[key] for key in sorted(found)]


def item(key, yes, no, ask, sha=None, **detail):
    """One question. `ask`: `all` may answer it, it is asked `alone`, or only in `pick`. With
    `said` it is an earlier answer that the user may change."""
    return {"key": key, "yes": yes, "no": no, "ask": ask, "sha": sha, **detail}


def deny_key(kind, x):
    return {"host": lambda: f"host {x['entry']}", "repo": lambda: f"repo {x['repo']}",
            "path": lambda: f"path {x['host']} {x['path']}", "rate": lambda: f"rate {x['rate']}"
            }[kind]()


def line_of(x):
    """What a line is known by, wherever it stands in its source and however it is marked up."""
    return x.get("source"), normalise(x.get("quote") or "")


def users_deny(key):
    kind, what = key.split(" ", 1)
    if kind == "host":
        return {"entry": what, "asset": None, "why": "user"}
    if kind == "repo":
        return {"repo": what, "asset": None, "in": False, "pays": False,
                "host_is_target": False, "why": "user"}
    host, path = what.split(" ", 1)
    return {"verb": "deny", "host": host, "path": path, "asset": None, "why": "user"}


def ask_lines(text, takes, shas, fixed):
    """One question for each line that excludes something or sets the rate. It names all that
    the line takes away, since a yes counts for all of it. A line is left out when everything
    stays anyway, for another reason: `fixed`, or a lower rate."""
    lowest = min((r["rate"] for r in text["rate"]), default=None)
    alone, quotes = set(), {}
    for kind, entries in text.items():
        for x in entries:
            if deny_key(kind, x) not in fixed and x.get("rate") in (None, lowest):
                alone.add(x["sha"])
            quotes.setdefault(x["sha"], {})[x["line"]] = {
                k: x.get(k) for k in ("source", "line", "quote", "link", "note_on", "by")}
    asked = [item(f"line {sha}", "permit", None, "pick", shas[sha], takes=list(takes[sha]),
                  quotes=[quotes[sha][n] for n in sorted(quotes[sha])]) for sha in alone]
    return sorted(asked, key=lambda i: (i["quotes"][0]["source"], i["quotes"][0]["line"]))


def keep_denies(kind, current, previous, said, seen, lines):
    """Every deny of today, the user's own, and earlier ones until they are dropped."""
    kept, asked = {}, []
    for x in current:
        key = deny_key(kind, x)
        if key not in kept or x.get("verb") == "deny":
            kept[key] = x
    for key in said.denied:
        if key.startswith(kind + " ") and key not in kept:
            kept[key] = users_deny(key)
            asked.append(item(key, "drop", None, "pick", said="deny"))
    today = {(deny_key(kind, x), line_of(x)) for x in current}
    for old in previous:
        key = deny_key(kind, old)
        waits = next((x for x in (old.get("waits"), "gone" in old and old)
                      if x and (key, line_of(x)) not in today), None)
        if said.lifted(old) and old.get("waits"):
            old = old["waits"]
        new = kept.get(key)
        if old.get("why") == "user" or said.lifted(old):
            continue
        # Denied as strictly as before. If the deny was waiting for an answer, a yes to the line
        # that denies it now does not answer that.
        if new and new.get("verb") in ("deny", old.get("verb")):
            if waits and new.get("why") != "user":
                kept[key] = {**new, "waits": {k: v for k, v in waits.items() if k != "waits"}}
            continue
        # The last snapshot that had it is part of the question, so that this answer does
        # not also lift the same deny when it comes back and vanishes again.
        gone = old.get("gone") or seen
        sha = digest([key, gone])
        if not said.agreed("drop", key, sha):
            kept[key] = {**old, "gone": gone}
            still = line_of(old) in lines  # then only the last reading left it out
            asked.append(item(key, "drop", None, "pick" if still else "all", sha, still=still,
                              was_quotes=[old] if old.get("quote") else []))
    return kept, asked


def allows(kind, current, denied, said):
    """The entries of today's table that the user allowed."""
    active, asked = {}, []
    for x in current:
        key = deny_key(kind, x)
        if key in denied:
            continue
        if said.act(key) in ("allow", "own"):
            active[key] = x
            continue
        about = {"covered": bool(x.get("covered")), **{k: x.get(k) for k in (
            "asset", "type", "pays", "max_severity", "listed")}}
        if said.act(key) == "skip":
            asked.append(item(key, "allow", None, "pick", said="skip", **about))
            continue
        alone = about["covered"] or about["type"] == "OTHER"
        asked.append(item(key, "allow", "skip", "alone" if alone else "all", **about))
    return active, asked


def strictness(row):
    # An exception makes the same verdict milder: check-scope then says ask and not no.
    excused = row["verdict"] == "not_rewarded" and row.get("unless")
    return STRICTNESS[row["verdict"]] - bool(excused)


def stands(row, lines):
    """Whether a line that gave the row its verdict is still in the text."""
    return any(e["verdict"] == row["verdict"] and line_of(e) in lines for e in row["evidence"])


def stated(row):
    """A row of rules.json with the program's own verdict, where the user refused it."""
    return {**{k: v for k, v in row.items() if k != "refused"},
            "verdict": row.get("refused", row["verdict"])}


def settle_rows(built, previous, said, seen):
    # Without letter case, in which the name of a header may change.
    old = {r["id"].lower(): stated(r) for r in previous}
    noticed = {id for n in built["notices"] for id in n["rows"]}
    rows, items, ids = [], [], set()
    for row in map(stated, built["rows"]):
        if (id := row["id"].lower()) in ids:
            raise ValueError("two rows with one id")
        ids.add(id)
        active, asked = settle_row(row, old.get(id), said, seen, built["lines"])
        rows.append(active)
        if asked:
            if row["id"] in noticed:
                asked["ask"] = "alone" if asked["ask"] == "all" else asked["ask"]
                asked["noticed"] = True
            items.append(asked)
    for id, row in old.items():
        # check-scope asks about a row it does not know, so only what demands something stays.
        header = row["kind"] == "header"
        if id in ids or not header and row["verdict"] not in ("banned", "not_rewarded"):
            continue
        key, gone = f"row {row['id']}", row.get("gone") or seen
        sha = digest([key, gone])
        if not said.agreed("drop", key, sha):
            still = stands(row, built["lines"])
            rows.append({**row, "gone": gone, "still": still})
            items.append(item(key, "drop", None, "pick" if still else "all", sha, still=still,
                              now=None, was="required" if header else row["verdict"], quotes=[],
                              was_quotes=row["evidence"]))
    return sorted(rows, key=lambda r: r["id"]), items


def settle_row(row, old, said, seen, lines):
    """The row as it is active, and the question it raises, if any."""
    key, now, text = f"row {row['id']}", row["verdict"], row["approval_sha"]
    # An answer holds for these lines as they have stood since that snapshot. When they change
    # and change back, it does not come back to life.
    since = old.get("since", "") if old and old["approval_sha"] == text else seen
    row = {**{k: v for k, v in row.items() if k not in ("gone", "still")}, "since": since}
    sha = digest([text, since]) if text and since else text
    milder = strictness(row) < (strictness(old) if old else 0)
    detail = {"now": now, "was": old["verdict"] if old else None, "quotes": row["evidence"]}
    if row["kind"] == "limit" and now == "unclear":  # settle_rate sees only what gives a number
        if said.agreed("permit", key, sha):
            return {**row, "verdict": "allowed"}, None
        return row, item(key, "permit", None, "alone", sha, **detail)
    if row["kind"] not in ("method", "type"):
        return row, None
    by_api = any(e["by"] == "api" and e["verdict"] != "allowed" for e in row["evidence"])
    if said.agreed("permit", key, sha) and not by_api:
        return {**row, "verdict": "allowed"}, None

    needs_word = now == "allowed" and (row["basis"] not in ("listed", "silence")
                                       or row["id"] in NEVER_SILENT)
    ask = "alone" if row["id"] in ASKED_ALONE else "all"
    active = {**row, "verdict": "unclear"} if needs_word else row
    if said.act(key) == "refuse" and said.last[key]["sha"] in (None, sha):
        return ({**active, "verdict": "banned", "refused": active["verdict"]},
                item(key, "permit", None, "pick", sha, said="refuse", **detail))
    if milder:
        gone = old.get("gone") or seen
        change = digest([key, gone, now, row.get("unless"), text])
        if not said.agreed("drop", key, change):
            # A method that was only unclear has nothing to lose, so its question stays.
            still = stands(old, lines) and not (needs_word and old["verdict"] == "unclear")
            active = {**old, "approval_sha": text, "since": since, "gone": gone, "still": still}
            ask, detail["still"] = "pick" if still else ask, still
            if list(map(line_of, old["evidence"])) != list(map(line_of, row["evidence"])):
                detail["was_quotes"] = old["evidence"]
            if not needs_word:
                return active, item(key, "drop", None, ask, change, **detail)
    if needs_word:
        return active, item(key, "permit", "refuse", ask, sha, **detail)
    excused = now == "not_rewarded" and row.get("unless")
    if (now in ("unclear", "banned") or excused) and sha and not by_api:
        ask = "alone" if now == "unclear" and row["kind"] == "method" else "pick"
        return active, item(key, "permit", "refuse", ask, sha, **detail)
    return active, None


def settle_rate(current, previous, said, seen, lines):
    """The lines that the rate rests on: today's, and earlier ones that held it lower until the
    user agrees to more."""
    for r in current + previous:
        if type(r["rate"]) is not int or r["rate"] < 0:
            raise ValueError("the rate is not a whole number")
    now = min((r["rate"] for r in current), default=None)
    today = {(r["sha"], r["rate"]) for r in current}
    old = [{**r, "gone": r.get("gone") or seen} for r in previous
           if not said.lifted(r) and (r["sha"], r["rate"]) not in today]
    held = [r for r in old if now is None or r["rate"] < now]
    # These limit nothing beside today's rate, but they would again without it.
    current = current + [r for r in old if r not in held]
    key = f"rate {'none' if now is None else now}"
    sha = digest([key, [r["gone"] for r in held]])
    if not held or said.agreed("allow", key, sha):
        return current, []
    still = any(line_of(r) in lines for r in held)
    return current + held, [item(
        key, "allow", None, "pick" if still else "all", sha, still=still, now=now,
        was=min(r["rate"] for r in held), quotes=[r for r in current if r["rate"] == now],
        was_quotes=held)]


def settle_program(program, previous, said, seen):
    """Codes that close the gate until the user answers for exactly this value. `states` holds
    since when it has been so: the next pause is another one."""
    states, closed, items = {}, [], []
    for key, value, fine in (
            ("submission", program.get("submission_state"), "open"),
            ("gateway", program.get("gateway"), False)):
        if type(value) is type(fine) and value == fine:
            continue
        old = previous.get(key)
        since = old["since"] if old and old["value"] == value else seen
        states[key] = {"value": value, "since": since}
        sha = digest([key, value, since])
        if not said.agreed("permit", key, sha):
            closed.append(key)
            items.append(item(key, "permit", None, "alone", sha, now=value))
    return states, closed, items


def gate(active, text_sha, read_sha):
    codes = []
    if not text_sha or read_sha != text_sha:
        codes.append("unread-text")
    if active["methods"].get("ai-tools") != "allowed":
        codes.append("ai-tools")
    codes += active["closed"]
    return {"open": not codes, "reasons": [{"code": c, "text": REASONS[c]} for c in codes]}


# --- files ----------------------------------------------------------------------------

def checked_handle(handle):
    if not isinstance(handle, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", handle):
        raise Refused("that is not a program handle")
    return handle


def stamp(now):
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def freshness(line, now):
    """"" when testing may go on, otherwise the code of what stops it."""
    match = re.fullmatch(r"(ok|blocked) ([0-9]{1,12}) (-|[a-z]+(?:-[a-z]+)*)\n?", line or "")
    if not match or (match[1] == "ok") != (match[3] == "-"):
        return "unreadable"
    if match[1] == "blocked":
        return match[3]
    age = now - int(match[2])
    return "stale" if age > 86400 else "future" if age < -300 else ""


def write(path, text):
    """Replaces the file in one step. A link at `path` is replaced, not followed."""
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with open(fd, "w", encoding="utf-8") as file:
            file.write(text)
            file.flush()
            os.fchmod(fd, 0o644)
            os.fsync(fd)
        os.replace(temp, path)
    except BaseException:
        os.unlink(temp)
        raise


@contextlib.contextmanager
def locked(path, *, create=True, wait=900):
    """One writer at a time. Only the owner and root can open the file and so hold it."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | (os.O_CREAT if create else 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileNotFoundError:
        raise Refused("there is no data for this program yet. Run sync-program first") from None
    try:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise Refused("a sync or an approval is running; try again") from None
                time.sleep(0.1)
        yield
    finally:
        os.close(fd)


def lines_of(path):
    try:
        return path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    except (OSError, UnicodeError):
        raise Refused(f"{path} cannot be read") from None


def read_decisions(root, handle):
    path = root / f"{checked_handle(handle)}.jsonl"
    found = []
    for number, line in enumerate(lines_of(path), 1):
        try:
            d = json.loads(line)
            good = (set(d) == {"at", "act", "key", "sha"} and d["act"] in ACTS
                    and all(isinstance(d[k], str) for k in ("at", "key"))
                    and isinstance(d["sha"], str | None))
        except (ValueError, TypeError):
            good = False
        if not good:
            raise Refused(f"{path} line {number} is not a decision")
        found.append(d)
    return found


def add_decisions(root, handle, new):
    """Rewrites the file with the new lines at its end: a cut-off line would block it all."""
    lines = [json.dumps(d, sort_keys=True) for d in read_decisions(root, handle) + new]
    write(root / f"{handle}.jsonl", "".join(line + "\n" for line in lines))


def read_folders(root):
    found = []
    for number, line in enumerate(lines_of(root / "folders"), 1):
        handle, _, folder = line.partition("\t")
        if (not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", handle) or not folder.startswith("/")
                or "\t" in folder):
            raise Refused(f"{root / 'folders'} line {number} is not a handle and a folder")
        found.append((handle, Path(folder)))
    return found


def add_folder(root, handle, folder):
    """A folder has one program. The last import counts."""
    found = {f: h for h, f in read_folders(root)} | {folder: checked_handle(handle)}
    write(root / "folders", "".join(f"{h}\t{f}\n" for f, h in found.items()))


def find_folder(root, where):
    """(handle, folder) of the imported folder that `where` is in, or None."""
    here = Path(os.path.realpath(where))
    found = [(h, f) for h, f in read_folders(root) if f == here or f in here.parents]
    return max(found, key=lambda x: len(x[1].parts), default=None)
