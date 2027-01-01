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
# The user's word on whether the program's text may go to the reader, and on AI tools.
READER, AI_TOOLS = "reader", "row method:ai-tools"
# In full, because a program of the same name may stand earlier in a user's PATH.
DECIDE = "sudo /run/current-system/sw/bin/program-rules"
REASONS = {
    "ai-tools": "AI tools are not allowed for this program, or the user has not answered yet.",
    "unread-text": "The program's text changed and has not been read yet.",
    "reader-off": "The program's text is not sent to Claude, because the user or the program is"
                  " against it. So nobody has read its rules.",
    "submission": "The program is not open for reports.",
    "gateway": "The program requires HackerOne's VPN, or HackerOne does not say whether it does,"
               " and the user has not confirmed it.",
    "policy": "HackerOne sent no policy text for this program, and the user has not confirmed that"
              " it has none.",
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
    """Where a line stands. In the note on an asset, that asset is named, and for an update its
    day."""
    note = f", in the note on {name(e['note_on'])[:80]}" if e.get("note_on") else ""
    note += f", posted {name(e['posted'])}" if e.get("posted") else ""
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

def slot(act, key):
    """A `drop` of a row is about an old rule of the program. The user's own word on the row
    stands beside it."""
    return f"drop {key}" if act == "drop" and key.startswith("row ") else key


class Said:
    """The user's decisions. The last one on a key counts, but a `deny` holds until a
    later `drop`."""

    def __init__(self, decisions):
        self.last, self.denied = {}, {}
        self.lines, self.takes = {}, {}  # for each line of today: its question, what it names
        for d in decisions:
            self.last[slot(d["act"], d["key"])] = d
            if d["act"] == "deny":
                self.denied[d["key"]] = None
            elif d["act"] == "drop":
                self.denied.pop(d["key"], None)

    def act(self, key):
        return self.last.get(key, {}).get("act")

    def agreed(self, act, key, sha):
        """Whether the user answered exactly the question that `sha` stands for."""
        d = self.last.get(slot(act, key), {})
        return bool(sha) and d.get("act") == act and d.get("sha") == sha

    def dropped(self, key):
        """The last drop of an older rule of this row, to see whether another one came."""
        return [self.last.get(slot("drop", key), {}).get(k) or "" for k in ("at", "sha")]

    def lapsed(self, key, ended=None):
        """Whether the user's last word on the row is a no that was about other lines than those
        of today. After a later drop that is no news. `ended` is what `dropped` gave when the no
        stopped counting: it can have come back to life in between."""
        if self.act(key) != "refuse":
            return False
        if ended is not None:
            return ended == self.dropped(key)
        return self.dropped(key)[0] < self.last[key]["at"]

    def lifted(self, kind, x):
        """Whether the user said that the line `x` rests on takes nothing away. That holds for
        what the question names, and not for what the last reading left out."""
        sha = x.get("sha")
        return deny_key(kind, x) in self.takes.get(sha, ()) and self.agreed(
            "permit", f"line {sha}", self.lines.get(sha))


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
    # A yes to a line holds for all that it takes away today, and until the line goes. A text that
    # nobody has read ends none: testing is blocked then, and it counts only for the same words.
    stood = before.get("lines", {})
    since = {**(stood if built.get("unread") else {}),
             **{sha: stood.get(sha, seen) for sha in takes}}
    said.takes = takes
    said.lines = {sha: digest([sha, sorted(keys), since[sha]]) for sha, keys in takes.items()}
    # What the text takes away, but for the lines that the user lifted.
    text = {kind: [x for x in entries if not said.lifted(kind, x)]
            for kind, entries in text.items()}

    def denies(kind, current):
        old = [x for x in before.get({"host": "denied", "path": "paths", "repo": "repos"}[kind], [])
               if not x.get("in")]
        kept, asked = keep_denies(kind, current, old, said, seen, lines)
        items.extend(asked)
        return kept

    # Since when the table has had each entry. One that comes back is a new one, so that an
    # old yes does not count for it.
    listed = before.get("listed", {})
    listed = {key: listed.get(key, seen) for key in (
        *(deny_key("host", x) for x in generated["hosts"]),
        *(deny_key("repo", r) for r in generated["repos"] if r["in"] is True))}

    denied = denies("host", generated["denied"] + text["host"])
    paths = denies("path", generated["paths"] + text["path"])
    repos_out = denies("repo", [r for r in generated["repos"] if r["in"] is not True])

    hosts, asked = allows("host", generated["hosts"], denied, said, listed)
    items += asked
    repos_in, asked = allows("repo", [r for r in generated["repos"] if r["in"] is True],
                             repos_out, said, listed)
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
        if "was_quotes" in i:
            i["was_quotes"] = [{**e, "stands": line_of(e) in lines} for e in i["was_quotes"]]
        if i.get("was_quotes") and built.get("unread"):
            i["unread"] = True
        if i["key"] == AI_TOOLS:
            i["sends"] = sends(said, rows, i["yes"])
            i["withheld"] = any(no[0] == "refused" for no in unanswered(said, bans(said, rows)))
            i["past_ban"] = any(hides_ban(r, [*i["quotes"], *i.get("was_quotes", ())])
                                for r in rows if f"row {r['id']}" == AI_TOOLS)

    active = {
        "methods": {r["id"].removeprefix("method:"): r["verdict"]
                    for r in rows if r["kind"] == "method"},
        "rate": min((r["rate"] for r in rates), default=None), "rates": rates,
        "headers": [r["id"].removeprefix("header:") for r in rows if r["kind"] == "header"],
        "own": own, "closed": closed, "states": states, "lines": since,
        "listed": listed,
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
    `said` it is an earlier answer that the user may change. A no is kept with `no_sha`, when
    there is one: it holds longer than a yes."""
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
                k: x.get(k) for k in ("source", "line", "quote", "link", "note_on", "posted", "by")}
    asked = [item(f"line {sha}", "permit", None, "pick", shas[sha], takes=list(takes[sha]),
                  quotes=[quotes[sha][n] for n in sorted(quotes[sha])]) for sha in alone]
    return sorted(asked, key=lambda i: (i["quotes"][0]["source"], i["quotes"][0]["line"]))


def bundle(reasons):
    """One entry for all that takes the same thing away. The strictest stands in it and the
    others in `also`, because each may go at another time."""
    first, *rest = sorted(reasons, key=lambda x: x.get("verb") == "unclear")
    return {**first, "also": rest} if rest else first


def unbundle(x):
    return [{k: v for k, v in x.items() if k != "also"}, *x.get("also", ())]


def keep_denies(kind, current, previous, said, seen, lines):
    """Every deny of today, the user's own, and earlier ones until they are dropped."""
    today, asked = {}, []
    for x in current:
        today.setdefault(deny_key(kind, x), {}).setdefault((line_of(x), x.get("verb")), x)
    kept = {key: bundle(reasons.values()) for key, reasons in today.items()}
    for key in said.denied:
        if key.startswith(kind + " ") and key not in kept:
            kept[key] = users_deny(key)
            asked.append(item(key, "drop", None, "pick", said="deny"))
    for old in previous:
        key = deny_key(kind, old)
        # What denied it before and does so no longer, or not as strictly.
        now = today.get(key, {})
        gone = [{**x, "gone": x.get("gone") or seen} for x in unbundle(old)
                if x.get("why") != "user" and not said.lifted(kind, x)
                and not any((line_of(x), verb) in now for verb in ("deny", x.get("verb")))]
        # Of the lines that are gone too, the last one stands for all. The table is no line, and
        # what comes from it has no source.
        stand = [x for x in gone if line_of(x) in lines]
        table = [x for x in gone if not x.get("source")]
        gone = stand + [x for x in gone if x not in stand and x not in table][:1] + table[:1]
        if not gone:
            continue
        new = kept.get(key)
        if new and (new.get("verb") == "deny" or new.get("why") == "user"
                    or all(x.get("verb") == new.get("verb") for x in gone)):
            # Denied as strictly as before. A yes to what denies it now does not answer the rest.
            kept[key] = bundle([*unbundle(new), *gone])
            continue
        # The last snapshot that had it is part of the question, so that this answer does
        # not also lift the same deny when it comes back and vanishes again.
        sha = digest([key, [x["gone"] for x in gone]])
        if not said.agreed("drop", key, sha):
            unclear = unbundle(new) if new else []  # what blocks it after a yes too
            kept[key] = bundle([*gone, *unclear])
            # When its line still stands, only the last reading left it out, or finds it milder.
            held = "gone" if not stand else "milder" if {*map(line_of, stand)} <= {
                line for line, _ in now} else "left out"
            asked.append(item(key, "drop", None, "pick" if stand else "all", sha,
                              still=bool(stand), held=held, table=bool(table), quotes=unclear,
                              was_quotes=[x for x in gone if x.get("quote")]))
    return kept, asked


def allows(kind, current, denied, said, listed):
    """The entries of today's table that the user allowed since they are in it."""
    active, asked = {}, []
    for x in current:
        key = deny_key(kind, x)
        if key in denied:
            continue
        sha = digest([key, listed[key]])
        if said.agreed("allow", key, sha) or said.act(key) == "own":
            active[key] = x
            continue
        about = {"covered": bool(x.get("covered")), **{k: x.get(k) for k in (
            "asset", "type", "pays", "max_severity", "listed")}}
        if said.act(key) == "skip":
            asked.append(item(key, "allow", None, "pick", sha, said="skip", **about))
            continue
        alone = about["covered"] or about["type"] == "OTHER"
        asked.append(item(key, "allow", "skip", "alone" if alone else "all", sha,
                          was="lapsed" if said.act(key) == "allow" else None, **about))
    return active, asked


def strictness(row):
    """Of a row, or of one of its lines. An exception makes the same verdict milder: check-scope
    then says ask and not no."""
    excused = row["verdict"] == "not_rewarded" and row.get("unless")
    return STRICTNESS[row["verdict"]] - bool(excused)


def against(evidence):
    return [e for e in evidence if e["verdict"] != "allowed"]


def verdicts(evidence):
    """How strict each line is at most."""
    found = {}
    for e in evidence:
        found[line_of(e)] = max(found.get(line_of(e), 0), strictness(e))
    return found


def milder(e, today):
    """Whether today's reading does not have an earlier line, or finds it milder."""
    now = today.get(line_of(e))
    return now is None or now < strictness(e)


def with_older(evidence, older):
    """The evidence, with what an older reading says of a line instead of what this one does. A
    field of HackerOne is no reading, so it stays, and so does a line with a heading that the
    older reading did not see."""
    known = {(line_of(e), e.get("under")) for e in older}
    lines = {line for line, _ in known}
    return [e for e in evidence if line_of(e) not in lines or e["by"] == "api"
            or e.get("under") and (line_of(e), e["under"]) not in known] + [
        e for e in older if e["by"] != "api" or e not in evidence]


def earlier_lines(row, today):
    """What an earlier row rests on. While an older rule was held in its place, `beside` has the
    lines that were read then. Those that say the same today say nothing about before."""
    own = verdicts(row["evidence"])
    return with_older(row["evidence"], [
        e for e in row.get("beside", ()) if milder(e, own) and milder(e, today)])


def left_out(evidence, lines, today):
    """Lines that still stand, and that the last reading left out or finds milder. No reading
    leaves out a field of HackerOne: without it in today's evidence, its words are about
    something else."""
    return [e for e in evidence if e.get("quote") and e["by"] != "api" and line_of(e) in lines
            and milder(e, today)]


def stands(row, lines, today):
    """(still, held) for an earlier row. `still` is whether the text has a line of it of which
    today's reading makes less. `held` is what became of the lines that its verdict rests on, and
    the screens go by that. A row that waits for the user has no line against it, and then each
    of its lines counts as standing."""
    evidence = [e for e in earlier_lines(row, today) if e.get("quote")]
    still = bool(left_out(against(evidence) or evidence, lines, today))
    demands = row["kind"] == "header"
    rests_on = [e for e in evidence if demands or strictness(e) == strictness(row)]
    if left := left_out(rests_on, lines, today):
        return still, "milder" if all(line_of(e) in today for e in left) else "left out"
    gone = rests_on and not any(line_of(e) in lines for e in rests_on)
    return still, "gone" if gone else "waits"


def hides_ban(row, shown):
    """Whether an earlier ban on AI tools counts that is not among the lines on the screen."""
    return bool(set(row["past_bans"]) - {e.get("ban") for e in shown})


def told(row, old, seen):
    """What the program itself says, whatever the user answered: `claims` has what each line says
    against the row, and `bans` since when each ban has stood."""
    before = (old or {}).get("program", {}).get("bans", {})
    # The reader is an AI tool itself, so there its word counts even with a wrong quote.
    lost = f"row {row['id']}" == AI_TOOLS and row.get("misquoted") == "banned"
    verdict = "banned" if lost else row["verdict"]
    bans = row.get("bans") or ([row["approval_sha"]] if verdict == "banned" else [])
    return {"verdict": verdict, "unless": row["unless"], "claims": row.get("claims", []),
            "misquoted": row.get("misquoted"), "bans": {ban: before.get(ban, seen) for ban in bans}}


def stated(row):
    """A row of rules.json with the program's own verdict, where the user refused it."""
    return {**{k: v for k, v in row.items() if k != "refused"},
            "verdict": row.get("refused", row["verdict"])}


def settle_rows(built, previous, said, seen):
    # Without letter case, in which the name of a header may change.
    old = {r["id"].lower(): stated(r) for r in previous}
    for r in previous:
        if "refused" in r:  # until now the user's no counted
            under = old[r["id"].lower()]
            under["ended"] = said.dropped(f"row {r['id']}")
            if under["verdict"] == "allowed":  # or the no would end without a question
                under["verdict"] = "unclear"
    noticed = {id for n in built["notices"] for id in n["rows"]}
    rows, items, ids = [], [], set()
    for row in map(stated, built["rows"]):
        if (id := row["id"].lower()) in ids:
            raise ValueError("two rows with one id")
        ids.add(id)
        active, asked = settle_row(row, old.get(id), said, seen, built["lines"])
        if "gone" in row and (row["kind"] == "header" or active["verdict"] != "allowed"):
            # Without a reading the earlier rows stand in, and their lines are still gone.
            active |= {k: row[k] for k in ("gone", "held", "beside") if k in row}
        rows.append(active)
        if asked:
            if row["id"] in noticed:
                asked["ask"] = "alone" if asked["ask"] == "all" else asked["ask"]
                asked["noticed"] = True
            items.append(asked)
    for id, row in old.items():
        key, gone = f"row {row['id']}", row.get("gone") or seen
        header, lapsed = row["kind"] == "header", said.lapsed(key, row.get("ended"))
        # check-scope asks about a row it does not know, so only what demands something stays, and
        # what the user said never to: on the program's list it would be allowed without a word.
        if id in ids or not (header or lapsed or row["verdict"] in ("banned", "not_rewarded")):
            continue
        sha = digest([key, gone])
        if not said.agreed("drop", key, sha):
            still, held = stands(row, built["lines"], {})  # no row of today has it
            rows.append(marked({**row, "gone": gone, "held": held}, key, said, lapsed))
            items.append(item(key, "drop", None, "pick" if still else "alone" if lapsed else "all",
                              sha, still=still, held=held, lapsed=lapsed, now=None,
                              was="required" if header else row["verdict"], quotes=[],
                              was_quotes=earlier_lines(row, {})))
    return sorted(rows, key=lambda r: r["id"]), items


def marked(row, key, said, lapsed):
    """The row, with a mark when the user's no to it ended and no later answer took note of it."""
    row = {k: v for k, v in row.items() if k != "ended"}
    return {**row, "ended": said.dropped(key)} if lapsed else row


def excluded_by_api(row):
    return any(e["by"] == "api" and e["verdict"] != "allowed" for e in row["evidence"])


def past_bans(old, program):
    """Bans that are no longer in the text and that the user never answered. The text stays away
    from the reader for them too."""
    if not old or old["verdict"] == "allowed":
        return {}
    left = {**old.get("past_bans", {}), **old["program"]["bans"]}
    return {ban: at for ban, at in left.items() if ban not in program["bans"]}


def settle_row(row, old, said, seen, lines):
    """The row as it is active, and the question it raises, if any."""
    key, now, text = f"row {row['id']}", row["verdict"], row["approval_sha"]
    # For a text that nobody has read, the earlier row stands in.
    program = row.get("program") or told(row, old, seen)
    before = old.get("program") if old and old["approval_sha"] == text else None
    # A yes holds for these lines as they have stood since that snapshot. When they change and
    # change back, it does not come back to life. The same words can say something stricter,
    # under a new heading for example, and then they count as changed.
    same = (before and strictness(program) <= strictness(before)
            and set(program["claims"]) <= set(before["claims"]))
    since = old.get("since", "") if same else seen
    if before and not same and since == old["since"]:
        since += "+"  # the last snapshot is the one that the old yes counts from
    row = {**{k: v for k, v in row.items()
              if k not in ("gone", "held", "beside", "ended", "claims", "bans", "misquoted")},
           "since": since, "program": program}
    header = row["kind"] == "header"  # its lines are against nothing, but each asks for it
    if old and (header or old["verdict"] != "allowed" and strictness(row) >= strictness(old)):
        before = earlier_lines(old, {})
        row["evidence"] = with_older(row["evidence"], [{**e, "earlier": True} for e in left_out(
            before if header else against(before), lines, verdicts(row["evidence"]))])
    if key == AI_TOOLS:
        row["past_bans"] = past_bans(old, program)
    sha = digest([text, since]) if text and since else text
    detail = {"now": now, "was": old["verdict"] if old else None, "quotes": row["evidence"],
              "misquoted": program["misquoted"], "unless": row.get("unless")}
    if row["kind"] == "limit" and now == "unclear":  # settle_rate sees only what gives a number
        if said.agreed("permit", key, sha):
            return {**row, "verdict": "allowed"}, None
        return row, item(key, "permit", None, "alone", sha, **detail)
    if row["kind"] == "limit":
        return hold(row, old, said, seen, lines, key, sha, detail)
    if row["kind"] not in ("method", "type"):
        return row, None
    if said.agreed("permit", key, sha) and not excluded_by_api(row):
        return {**row, "verdict": "allowed"}, None
    active, asked = hold(row, old, said, seen, lines, key, sha, detail)
    if said.act(key) == "refuse" and said.last[key]["sha"] in (None, text):
        # The user's no lies on top. An older rule below it still waits to be dropped, and a yes
        # shows its lines too.
        return ({**active, "verdict": "banned", "refused": active["verdict"]},
                item(key, "permit", None, "pick", sha, said="refuse", **detail))
    lapsed = said.lapsed(key, (old or {}).get("ended"))
    if lapsed and not asked and active["verdict"] in ("unclear", "not_rewarded"):
        # A field of HackerOne came, and nobody is asked about those. The no lies on top until a
        # question can say that it ended.
        return {**active, "verdict": "banned", "refused": active["verdict"]}, None
    if asked and lapsed:
        asked.update(lapsed=True, ask="alone" if asked["ask"] == "all" else asked["ask"])
    return marked(active, key, said, lapsed), asked


def hold(row, old, said, seen, lines, key, sha, detail):
    """The row and its question, where no yes of the user settles it: an earlier rule that was
    stricter holds until it is dropped. What the question shows goes into `detail`."""
    now, text, program, since = (row[k] for k in ("verdict", "approval_sha", "program", "since"))
    by_api = excluded_by_api(row)
    needs_word = now == "allowed" and row["kind"] != "limit" and (
        row["basis"] not in ("listed", "silence") or row["id"] in NEVER_SILENT)
    ask = "alone" if row["id"] in ASKED_ALONE else "all"
    active = {**row, "verdict": "unclear"} if needs_word else row
    detail["no_sha"] = text
    today = verdicts(row["evidence"])
    # It has waited for an answer all along, and nothing went away.
    waits = needs_word and old and old["verdict"] == "unclear" and all(
        not e.get("quote") or not milder(e, today)
        or e["verdict"] == "allowed" and line_of(e) in lines for e in old["evidence"])
    if strictness(row) < (strictness(old) if old else 0) and not waits:
        gone = old.get("gone") or seen
        change = digest([key, gone, now, row.get("unless"), text])
        if said.agreed("drop", key, change):
            active = {**active, "past_bans": {}} if "past_bans" in active else active
        else:
            still, held = stands(old, lines, today)
            detail.update(still=still, held=held)
            fresh = ("approval_sha", "since", "program", "past_bans")
            active = {**old, **{k: row[k] for k in fresh if k in row}, "gone": gone,
                      "held": held, "beside": with_older(
                          against(row["evidence"]), left_out(old.get("beside", ()), lines, today))}
            # `all` sets aside no line that stands. A method that was only unclear has nothing to
            # lose, so it is still asked.
            if still:
                ask = "alone" if needs_word and old["verdict"] == "unclear" else "pick"
            older = earlier_lines(old, today)
            if [(line_of(e), e["verdict"]) for e in older] != [
                    (line_of(e), e["verdict"]) for e in row["evidence"]]:
                detail["was_quotes"] = older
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
    today = {(line_of(r), r["rate"]) for r in current}
    old = [{**r, "gone": r.get("gone") or seen} for r in previous
           if not said.lifted("rate", r) and (line_of(r), r["rate"]) not in today]
    held = [r for r in old if now is None or r["rate"] < now]
    # These limit nothing beside today's rate, but they would again without it.
    current = current + [r for r in old if r not in held]
    key = f"rate {'none' if now is None else now}"
    sha = digest([key, [r["gone"] for r in held]])
    if not held or said.agreed("allow", key, sha):
        return current, []
    was, stand = min(r["rate"] for r in held), [r["rate"] for r in held if line_of(r) in lines]
    return current + held, [item(
        key, "allow", None, "pick" if stand else "all", sha, still=bool(stand), now=now, was=was,
        held="left out" if was in stand else "gone",
        quotes=[r for r in current if r["rate"] == now], was_quotes=held)]


def settle_program(program, previous, said, seen):
    """Codes that close the gate until the user answers for exactly this value. `states` holds
    since when it has been so: the next pause is another one."""
    states, closed, items = {}, [], []
    for key, value, fine in (
            ("submission", program.get("submission_state"), "open"),
            ("gateway", program.get("gateway"), False), ("policy", program.get("policy"), True)):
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


def bans(said, rows):
    """Each no to AI tools that stands: the user's, and each ban of the program."""
    found = [["refused", said.last[AI_TOOLS]["at"]]] if said.act(AI_TOOLS) == "refuse" else []
    for row in rows:
        if f"row {row['id']}" == AI_TOOLS and row["verdict"] != "allowed":
            left = {**row["past_bans"], **row["program"]["bans"]}
            found += [["banned", ban, left[ban]] for ban in sorted(left)]
    return found


def answer_to(found):
    """What a yes to the reader is kept with: every no that was on the screen."""
    return " ".join(map(digest, found))


def unanswered(said, found):
    """A yes to the reader holds for each no that stood when it was given, and for no later one."""
    known = said.last[READER]["sha"] if said.act(READER) == "permit" else None
    return [no for no in found if digest(no) not in (known or "").split()]


def withheld(said, found):
    """Whether the program's text has to stay away from the reader, which is an AI too."""
    return said.act(READER) == "refuse" or bool(unanswered(said, found))


def sends(said, rows, yes):
    """Whether this yes to the question on AI tools takes back the last no to the reader."""
    now = bans(said, rows)
    kept = [] if yes == "permit" else [no for no in now if no[0] == "refused" or any(
        no[1] in row["program"]["bans"] for row in rows if f"row {row['id']}" == AI_TOOLS)]
    return bool(unanswered(said, now)) and not unanswered(said, kept)


def gate(active, text_sha, read_sha, off=False):
    codes = []
    if not text_sha or read_sha != text_sha:
        codes.append("reader-off" if off else "unread-text")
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
