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
from bounty_scope.text import visible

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
        self.last, self.denied = {}, {}
        for d in decisions:
            self.last[d["key"]] = d
            if d["act"] == "deny":
                self.denied[d["key"]] = None
            elif d["act"] == "drop":
                self.denied.pop(d["key"], None)
        rates = [key for key, d in self.last.items() if key.startswith("rate ")]
        self.rate = max(rates, key=lambda k: decisions.index(self.last[k]), default=None)

    def act(self, key):
        return self.last.get(key, {}).get("act")

    def agreed(self, act, key, sha):
        """Whether the user answered exactly the question that `sha` stands for."""
        d = self.last.get(key, {})
        return bool(sha) and d.get("act") == act and d.get("sha") == sha


def merge(generated, built, previous, decisions):
    """(active, pending). `previous` is the last rules.json, or None."""
    said, before = Said(decisions), previous or {}
    seen = before.get("snapshot") or "-"
    items = []

    def denies(kind, current):
        old = [x for x in before.get({"host": "denied", "path": "paths", "repo": "repos"}[kind], [])
               if not x.get("in")]
        kept, asked = keep_denies(kind, current, old, said, seen)
        items.extend(asked)
        return kept

    denied = denies("host", generated["denied"] + built["denied_hosts"])
    paths = denies("path", generated["paths"] + built["denied_paths"])
    repos_out = denies("repo", [r for r in generated["repos"] if r["in"] is not True])

    covered = {n["entry"] for n in generated["notes"] if n["code"] == "covered-by-exclusion"}
    hosts, asked = allows("host", generated["hosts"], denied, said, covered)
    items += asked
    repos_in, asked = allows("repo", [r for r in generated["repos"] if r["in"] is True],
                             repos_out, said, covered)
    items += asked

    own = sorted(key.removeprefix("host ") for key, d in said.last.items()
                 if d["act"] == "own" and key.startswith("host ") and key not in denied
                 and ownable(key.removeprefix("host ")))
    for entry in own:
        hosts.setdefault(f"host {entry}", {"entry": entry, "asset": None, "type": "OWN",
                                           "pays": False, "max_severity": None})
    table = [x["entry"] for x in generated["hosts"] + generated["denied"]]
    own = [e for e in own if not any(related(e, entry) for entry in table)]

    rows, asked = settle_rows(built, before.get("rows", []), said, seen)
    items += asked
    rate, asked = settle_rate(built, before.get("rate"), said)
    items += asked
    headers, asked = settle_headers(built["headers"], before.get("headers", []), said)
    items += asked
    closed, asked = settle_program(built["program"], said)
    items += asked

    active = {
        "methods": {r["id"].removeprefix("method:"): r["verdict"]
                    for r in rows if r["kind"] == "method"},
        "rate": rate, "headers": headers, "own": own, "closed": closed,
        "open_scope": built["program"].get("open_scope") is True, "rows": rows,
        "hosts": in_order(hosts), "denied": in_order(denied), "paths": in_order(paths),
        "repos": in_order({**repos_in, **repos_out}),
    }
    bases = [r["basis"] for r in rows if r["verdict"] == "allowed"]
    items.sort(key=lambda i: ("all", "alone", "pick").index(i["ask"]))
    pending = {"items": items, "notices": built["notices"],
               "counts": {b: bases.count(b) for b in ("listed", "silence")}}
    return active, pending


def in_order(found):
    return [found[key] for key in sorted(found)]


def item(key, yes, no, ask, sha=None, **detail):
    """One question. `ask`: `all` may answer it, it is asked `alone`, or only in `pick`."""
    return {"key": key, "yes": yes, "no": no, "ask": ask, "sha": sha, **detail}


def deny_key(kind, x):
    return {"host": lambda: f"host {x['entry']}", "repo": lambda: f"repo {x['repo']}",
            "path": lambda: f"path {x['host']} {x['path']}"}[kind]()


def users_deny(key):
    kind, what = key.split(" ", 1)
    if kind == "host":
        return {"entry": what, "asset": None, "why": "user"}
    if kind == "repo":
        return {"repo": what, "asset": None, "in": False, "pays": False,
                "host_is_target": False, "why": "user"}
    host, path = what.split(" ", 1)
    return {"verb": "deny", "host": host, "path": path, "asset": None, "why": "user"}


def keep_denies(kind, current, previous, said, seen):
    """Every deny of today, the user's own, and earlier ones until they are dropped."""
    kept, asked = {}, []
    for x in current:
        key = deny_key(kind, x)
        if key not in kept or x.get("verb") == "deny":
            kept[key] = x
    for key in said.denied:
        if key.startswith(kind + " "):
            kept.setdefault(key, users_deny(key))
    for old in previous:
        key = deny_key(kind, old)
        new = kept.get(key)
        # Here because of a decision, or still denied as strictly as before.
        if old.get("why") == "user" or (new and new.get("verb") in ("deny", old.get("verb"))):
            continue
        # The last snapshot that had it is part of the question, so that this answer does
        # not also lift the same deny when it comes back and vanishes again.
        gone = old.get("gone") or seen
        sha = digest([key, gone])
        if not said.agreed("drop", key, sha):
            kept[key] = {**old, "gone": gone}
            asked.append(item(key, "drop", None, "all", sha, gone=gone))
    return kept, asked


def allows(kind, current, denied, said, covered):
    """The entries of today's table that the user allowed."""
    active, asked = {}, []
    for x in current:
        key = deny_key(kind, x)
        if key in denied or said.act(key) == "skip":
            continue
        if said.act(key) in ("allow", "own"):
            active[key] = x
            continue
        is_covered = (x.get("entry") or x.get("repo")) in covered
        alone = is_covered or x.get("type") == "OTHER"
        asked.append(item(key, "allow", "skip", "alone" if alone else "all",
                          covered=is_covered, **{k: x.get(k) for k in
                                                 ("asset", "type", "pays", "max_severity")}))
    return active, asked


def strictness(row):
    # An exception makes the same verdict milder: check-scope then says ask and not no.
    excused = row["verdict"] == "not_rewarded" and row.get("unless")
    return STRICTNESS[row["verdict"]] - bool(excused)


def settle_rows(built, previous, said, seen):
    old = {r["id"]: r for r in previous}
    noticed = {id for n in built["notices"] for id in n["rows"]}
    rows, items, ids = [], [], set()
    for row in built["rows"]:
        if row["id"] in ids:
            raise ValueError("two rows with one id")
        ids.add(row["id"])
        active, asked = settle_row(row, old.get(row["id"]), said, seen)
        rows.append(active)
        if asked:
            if row["id"] in noticed:
                asked["ask"] = "alone" if asked["ask"] == "all" else asked["ask"]
                asked["noticed"] = True
            items.append(asked)
    for id, row in old.items():
        # check-scope asks about a row it does not know, so only what says no has to stay.
        if id in ids or row["verdict"] not in ("banned", "not_rewarded"):
            continue
        key, gone = f"row {id}", row.get("gone") or seen
        sha = digest([key, gone])
        if said.agreed("drop", key, sha):
            continue
        rows.append({**row, "gone": gone})
        if said.act(key) != "refuse":
            items.append(item(key, "drop", None, "all", sha, gone=gone, now=None,
                              was=row["verdict"], quotes=[], was_quotes=row["evidence"]))
    return sorted(rows, key=lambda r: r["id"]), items


def settle_row(row, old, said, seen):
    """The row as it is active, and the question it raises, if any."""
    row = {k: v for k, v in row.items() if k != "gone"}
    key, now, sha = f"row {row['id']}", row["verdict"], row["approval_sha"]
    milder = strictness(row) < (strictness(old) if old else 0)
    if row["kind"] not in ("method", "type"):
        return row, None  # settle_rate, settle_headers and settle_program decide these
    if said.act(key) == "refuse":
        return {**row, "verdict": "banned"}, None
    by_api = any(e["by"] == "api" and e["verdict"] != "allowed" for e in row["evidence"])
    if said.agreed("permit", key, sha) and not by_api:
        return {**row, "verdict": "allowed"}, None

    needs_word = now == "allowed" and (row["basis"] not in ("listed", "silence")
                                       or row["id"] in NEVER_SILENT)
    detail = {"now": now, "was": old["verdict"] if old else None, "quotes": row["evidence"]}
    ask = "alone" if row["id"] in ASKED_ALONE else "all"
    active = {**row, "verdict": "unclear"} if needs_word else row
    if milder:
        gone = old.get("gone") or seen
        change = digest([key, gone, now, row.get("unless"), sha])
        if not said.agreed("drop", key, change):
            active = {**old, "approval_sha": sha, "gone": gone}
            detail["was_quotes"] = old["evidence"]
            if not needs_word:
                return active, item(key, "drop", None, ask, change, gone=gone, **detail)
    if needs_word:
        return active, item(key, "permit", "refuse", ask, sha, **detail)
    if now in ("unclear", "banned") and sha and not by_api:
        ask = "alone" if now == "unclear" and row["kind"] == "method" else "pick"
        return active, item(key, "permit", "refuse", ask, sha, **detail)
    return active, None


def settle_rate(built, old, said):
    now = built["rate"]
    for rate in (now, old):
        if rate is not None and (type(rate) is not int or rate < 0):
            raise ValueError("the rate is not a whole number")
    if old is None or (now is not None and now <= old):
        return now, []
    key = f"rate {'none' if now is None else now}"
    if said.rate == key and said.act(key) == "allow":
        return now, []
    quotes = [e for r in built["rows"] if r["id"] == "limit:rate" for e in r["evidence"]]
    return old, [item(key, "allow", None, "all", now=now, was=old, quotes=quotes)]


def settle_headers(current, previous, said):
    names, items = {h.lower(): h for h in current}, []
    for header in previous:
        key = f"row header:{header}"
        sha = digest([key, "gone"])
        if header.lower() in names or said.agreed("drop", key, sha):
            continue
        names[header.lower()] = header
        items.append(item(key, "drop", None, "all", sha, gone=True, now=None, was="required",
                          quotes=[]))
    return sorted(names.values()), items


def settle_program(program, said):
    """Codes that close the gate until the user answers for exactly this value."""
    closed, items = [], []
    for key, value, fine in (
            ("submission", program.get("submission_state"), "open"),
            ("gateway", program.get("gateway"), False)):
        if type(value) is type(fine) and value == fine:
            continue
        sha = digest([key, value])
        if not said.agreed("permit", key, sha):
            closed.append(key)
            items.append(item(key, "permit", None, "alone", sha, now=value))
    return closed, items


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
    found = dict.fromkeys([*read_folders(root), (checked_handle(handle), folder)])
    write(root / "folders", "".join(f"{h}\t{f}\n" for h, f in found))


def find_folder(root, where):
    """(handle, folder) of the imported folder that `where` is in, or None."""
    here = Path(os.path.realpath(where))
    found = [(h, f) for h, f in read_folders(root) if f == here or f in here.parents]
    return max(found, key=lambda x: len(x[1].parts), default=None)
