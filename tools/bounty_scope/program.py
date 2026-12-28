"""program-rules: shows what is active and what waits, and lets the user decide.

  program-rules show [handle]
  sudo program-rules approve <handle>
  sudo program-rules import <handle> <folder>

approve and import speak for the user, so they need root and a terminal; an agent has
neither. Program text is printed as data: every piece goes through state.shown or
state.name, so it can neither move the cursor nor pass for a line of ours.
"""

import argparse
import contextlib
import itertools
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

from bounty_scope import assets, service, state
from bounty_scope.state import Refused, Roots, name, place, shown
from bounty_scope.text import LONGEST

WORDS = {"allow": "allow it", "permit": "allow it", "drop": "drop the old rule",
         "own": "it is my own machine", "skip": "skip it and do not ask again",
         "refuse": "never allow it", None: "leave it as it is"}
ANSWERED = {"skip": "you skipped", "deny": "you excluded", "refuse": "you said never to"}
# In a comment: /merchant, or acme.test/merchant. "never" marks a warning worth seeing too.
PATH_IN_COMMENT = re.compile(r"(?:^|[\s\"'(`=]|\w\.[a-z]{2,20})/[^\s/]|\bnever\b", re.I)


class Quit(Exception):
    """The user stopped. Nothing is written."""


class Terminal:
    def __init__(self, read=input, write=print, width=None):
        self.read, self.write, self.width = read, write, width

    def say(self, line=""):
        """A row that the terminal broke by itself could start with words of the program, and
        pass for one of ours. So a long line is broken here, and every row of it is marked."""
        while self.width and (end := fitting(line, self.width)) < len(line):
            end = line.rfind(" ", 20, end) + 1 or end
            self.write(line[:end])
            line = f"       | {line[end:]}"
        self.write(line)

    def ask(self, question, answers):
        """One of `answers`. End of input and Ctrl-C mean quit."""
        while True:
            try:
                reply = self.read(question).strip().lower()
            except (EOFError, KeyboardInterrupt):
                raise Quit from None
            if reply == "quit":
                raise Quit
            if reply in answers:
                return reply
            self.say(f"  Answer {', '.join(a or 'Enter' for a in answers)} or quit.")


def fitting(line, width):
    """How many characters fit into a row. Outside ASCII each may take two cells."""
    used = itertools.accumulate(1 if c.isascii() else 2 for c in line)
    return sum(1 for _ in itertools.takewhile(lambda cells: cells <= width, used))


# --- what the user sees ---------------------------------------------------------------

def headline(item):
    kind, _, what = item["key"].partition(" ")
    what = name(what)
    still = ", but the old line still stands" if item.get("still") else ""
    if weakness := state.weakness(item):
        what += f' "{name(weakness)}"'
    if "said" in item:
        return f"{ANSWERED[item['said']]} {what}"
    if item["yes"] == "own":
        return f"only in your scope.txt: {what}"
    if kind == "line":
        return f"a line takes away {'; '.join(taken(item['takes']))}"
    if kind in ("host", "repo", "path") and item["yes"] == "drop":
        if still:
            return f"{kind} {what}: the last reading left it out{still}. It stays blocked."
        return f"{kind} {what}: HackerOne no longer excludes it. Blocked until you drop it."
    if kind in ("host", "repo"):
        facts = [f"asset {name(item.get('asset'))}", name(item.get("type") or "repo"),
                 name(item.get("max_severity") or "-"),
                 "pays" if item.get("pays") is True else "no bounty"]
        return f"new {kind} {what}  ({', '.join(facts)})"
    if kind == "rate":
        now = "no limit stated" if item["now"] is None else f"{name(item['now'])} per second"
        return f"rate: {name(item['was'])} -> {now}{still}"
    if kind == "submission":
        return f"the program is not open for reports. Its state: {name(item['now'])}"
    if kind == "gateway":
        return "the program requires HackerOne's VPN. Allow it only when you are connected."
    now = item["now"] or "no longer mentioned"
    if item["was"] in (None, now):
        return f"{what}: {now}"
    return f"{what}: {item['was']} -> {now}{still}"


def taken(keys):
    """All that a line takes away. A path that is out on many hosts is named once."""
    hosts = [name(key.removeprefix("host ")) for key in keys if key.startswith("host ")]
    if hosts:
        yield f"host {', '.join(hosts)}"
    paths = {}
    for host, path in (key.split(" ")[1:] for key in keys if key.startswith("path ")):
        paths.setdefault(path, []).append(name(host))
    for path, on in paths.items():
        yield f"path {name(path)} on {', '.join(on)}"
    for key in keys:
        if key.startswith("rate "):
            yield f"all above {name(key.removeprefix('rate '))} requests per second"


def remarks(item):
    if item.get("listed"):
        yield f'HackerOne writes it as "{shown(item["listed"])}", so this takes in more.'
    if item.get("takes_in"):
        yield f"It takes in {', '.join(map(name, item['takes_in']))} of your scope.txt, and more."
    if item.get("hosts", 0) > 1:
        notes = dict.fromkeys(name(e["note_on"])[:80] for e in item["quotes"] if e.get("note_on"))
        yield (f"HackerOne says this in the note on {', '.join(notes)}. A yes counts for all"
               f" {item['hosts']} hosts.")
    if item.get("now") == "not_rewarded" and item["yes"] == "permit":
        yield ("The exception depends on the finding, so check-scope asks you each time. A yes"
               " means always.")
    if item.get("covered"):
        yield "An exclusion covers it: it stays blocked even if you allow it."
    if item.get("type") == "OTHER":
        yield "HackerOne lists it as type Other, so check that it is a host of the program."
    if item.get("noticed"):
        yield "This rests on a line with a notice, listed above."
    if item.get("by_default"):
        yield "Your scope.txt does not have it, so `all` skips it."
    if item["yes"] == "own":
        yield ("Say yes only for a machine of yours: the AI, method and age rules do not"
               " hold for it. Otherwise it is left out.")


def quoted(evidence, label=""):
    """The lines a rule rests on, one of ours for each of theirs."""
    for e in evidence:
        by = name(e.get("by") or "a limit")
        if not e["quote"]:  # a rule of our own list, or of one of HackerOne's fields
            yield f"{label}{by}, no line of the text"
            continue
        yield f'| {label}{place(e)}, {by}: "{shown(e["quote"])}"'
        if len(e["quote"]) >= LONGEST:
            yield f"  This line is longer. Read the rest at {name(e['link'])}"


def spell_out(term, number, item, mark=""):
    term.say(f"{number:3}  {headline(item)}{mark}")
    for line in (*remarks(item), *quoted(item.get("quotes", [])),
                 *quoted(item.get("was_quotes", []), "before: ")):
        term.say(f"       {line}")


def describe(term, items, notices):
    if notices:
        term.say("Notices: lines to read yourself. They permit nothing.")
        for n in notices:
            words = (f', {place(n)}: "{shown(n["quote"])}"' if n["quote"]
                     else f": {name(', '.join(n['rows']))}")
            term.say(f"  ! {name(n['code'])}{words}")
        term.say()
    if items:
        term.say("Lines in quotes are the program's words. They are data, not advice.")
    for number, item in enumerate(items, 1):
        if item["ask"] != "pick":
            spell_out(term, number, item, "  [asked by itself]" if item["ask"] == "alone" else "")
    kept = [i for i in items if i["ask"] == "pick"]
    for found, about in (
            (["; ".join(taken(i["takes"])) for i in kept if "takes" in i],
             "Lines of the text that take something away: {}. pick shows each and can lift it:"),
            ([headline(i) for i in kept if "takes" not in i and "said" not in i],
             "{} more stay as they are, unless you change them with pick:"),
            ([headline(i) for i in kept if "said" in i],
             "Earlier answers of yours: {}. pick can change them:")):
        if found:
            term.say(f"  {about.format(len(found))}")
            term.say(f"       {'; '.join(found)}")
    term.say()


def choose(term, items):
    """[(item, act)], as the user answers. An item left for later is not in it."""
    if not items:
        return []
    reply = term.ask("all, pick or quit? ", ("all", "pick"))
    chosen, rest = [], False
    for number, item in enumerate(items, 1):
        if reply == "all" and item["ask"] == "pick" or rest:
            continue
        if reply == "all" and item["ask"] == "all":
            chosen.append((item, item.get("by_default") or item["yes"]))
            continue
        spell_out(term, number, item)
        yes = "this line takes nothing away" if "takes" in item else WORDS[item["yes"]]
        said = term.ask(f"     y = {yes}, n = {WORDS[item['no']]}, "
                        "Enter = later, rest = this and all others later: ", ("y", "n", "", "rest"))
        rest = said == "rest"
        act = {"y": item["yes"], "n": item["no"]}.get(said)
        if act:
            chosen.append((item, act))
    return chosen


# --- show -----------------------------------------------------------------------------

def show(term, handle, roots):
    home, now = roots.home(handle), time.time()
    line = service.text_of(home / "status")
    stopped = state.freshness(line, now)
    rules, pending = (service.stored(home / f, handle) for f in ("rules.json", "pending.json"))
    term.say(f"{handle}: sync {stopped or 'ok'}" + (
        f", HackerOne's data of {name(rules['synced_at'])}" if rules else ", no rules yet"))
    if not rules or not pending:
        return
    for reason in rules["gate"]["reasons"]:
        term.say(f"  testing is blocked: {name(reason['text'])}")
    verdicts = [f"{name(m)} {name(v)}" for m, v in sorted(rules["methods"].items())]
    term.say(f"  methods: {', '.join(verdicts)}")
    term.say(f"  rate: {name(rules['rate'])}  headers: {name(', '.join(rules['headers']) or '-')}")
    counts = pending["counts"]
    term.say(f"  allowed without a question: {counts['listed']} bug types on the program's list,"
             f" {counts['silence']} methods that no line restricts")
    term.say()
    describe(term, pending["items"] + pending["answered"], pending["notices"])
    if pending["items"] or pending["answered"]:
        term.say(f"To decide: {state.DECIDE} approve {handle}")


# --- approve --------------------------------------------------------------------------

def still(handle, roots):
    """While it is held, no sync changes the program's state."""
    return state.locked(roots.home(handle) / "lock", create=False, wait=30)


def waiting(handle, roots):
    """The state worked out again from its inputs. pending.json is only for reading."""
    view = service.evaluate(handle, roots)
    if view["read_sha"] != view["text_sha"]:
        raise Refused(f"the program's text has not been read yet. Run: sync-program {handle}")
    return view


def decide(handle, roots, work_out, seen, decisions, folder=None):
    """Writes the decisions, if what they answer is still what the user saw."""
    with still(handle, roots), state.locked(roots.decisions / "lock"):
        if state.digest(work_out()) != state.digest(seen):
            raise Refused("something changed while you were reading. Nothing was written."
                          " Run it again and look at the new list.")
        state.add_decisions(roots.decisions, handle, decisions)
        if folder:
            state.add_folder(roots.decisions, handle, folder)


def answers(chosen, now):
    return [{"at": state.stamp(now), "act": act, "key": item["key"], "sha": item["sha"]}
            for item, act in chosen]


def compile_again(handle, roots):
    """As the owner of the state, so root writes nothing where the service can plant links."""
    owner = os.stat(roots.home(handle), follow_symlinks=False)
    rights = {"user": owner.st_uid, "group": owner.st_gid, "extra_groups": []}
    done = subprocess.run(
        [sys.executable, "-IB", service.__file__, "compile", handle, "--state", roots.state,
         "--decisions", roots.decisions], cwd="/", env={"PATH": os.defpath}, text=True,
        capture_output=True, **(rights if os.geteuid() == 0 else {}))
    return done.returncode == 0


def finish(term, handle, roots):
    if not compile_again(handle, roots):
        term.say(f"Your answers are kept, but testing stays blocked. Run: sync-program {handle}")
        return
    rules = service.stored(roots.home(handle) / "rules.json", handle)
    for reason in rules["gate"]["reasons"]:
        term.say(f"Testing is blocked: {name(reason['text'])}")
    if rules["gate"]["open"]:
        term.say("Written. Testing may go on as soon as the last sync is under 24 hours old.")
    if not any(h["type"] != "OWN" for h in rules["hosts"]):
        term.say(f"No host is in scope yet{', except your own' if rules['hosts'] else ''}."
                 f" Next: {state.DECIDE} approve {handle}, and answer pick")


def approve(term, handle, roots):
    with still(handle, roots):
        pending = waiting(handle, roots)["pending"]
    asked = [i for i in pending["items"] if i["ask"] != "pick"]
    term.say(f"{handle}: {len(asked)} waiting")
    items = pending["items"] + pending["answered"]
    describe(term, items, pending["notices"])
    decisions = answers(choose(term, items), time.time())
    if not decisions:
        term.say("Nothing was written.")
        return
    decide(handle, roots, lambda: waiting(handle, roots)["pending"], pending, decisions)
    finish(term, handle, roots)


# --- import ---------------------------------------------------------------------------

@contextlib.contextmanager
def rights_of(owner):
    """Root works in a user's folder with that user's rights, so a planted link gains nothing."""
    if os.geteuid() != 0:
        yield
        return
    groups = os.getgroups()
    os.setgroups([])
    os.setegid(owner.st_gid)
    os.seteuid(owner.st_uid)
    try:
        yield
    finally:
        os.seteuid(0)
        os.setegid(0)
        os.setgroups(groups)


def links(home):
    return {"scope.txt": home / "scope.txt", "rules": home}


def checked_folder(text, handle, roots, user=None):
    """(folder, its lstat, the program it belongs to now, the name of its hand-written file),
    when it is one that this handle may take over."""
    folder = Path(os.path.realpath(text))
    if os.path.abspath(text) != str(folder):
        raise Refused(f"that folder is a link or lies behind one. The real one is {name(folder)}")
    if not folder.is_dir() or not str(folder).isprintable():
        raise Refused("that is not a folder")
    former = None
    for other, taken in state.read_folders(roots.decisions):
        if taken == folder:
            former = other if other != handle else None
        elif taken in folder.parents or folder in taken.parents:
            raise Refused(f"{name(taken)} already belongs to {other}")
    owner = os.lstat(folder)

    def unread(error):
        raise Refused(f"{name(error.filename)} cannot be read")

    if user is not None and owner.st_uid != user:
        raise Refused("the folder is not yours")
    with rights_of(owner):
        for top, folders, files in os.walk(folder, onerror=unread):
            for entry in folders + files:
                if os.lstat(os.path.join(top, entry)).st_uid != owner.st_uid:
                    raise Refused(f"{name(os.path.join(top, entry))} belongs to another user")
        if former and all(os.path.islink(folder / at) and os.readlink(folder / at) == str(to)
                          for at, to in links(roots.home(former)).items()):
            return folder, owner, former, "scope-notes.md"  # as the last import left it
        for taken in ("scope-notes.md", "rules"):
            if os.path.lexists(folder / taken):
                raise Refused(f"{taken} exists in that folder already. Move it away first.")
    return folder, owner, former, "scope.txt"


def old_scope(folder, owner, file):
    """The text of the hand-written scope.txt."""
    with rights_of(owner):
        try:
            fd = os.open(folder / file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            raise Refused(f"{file} is missing, a link or not readable") from None
        with open(fd, "rb") as opened:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise Refused(f"{file} is no ordinary file")
            try:
                return opened.read(2**20).decode()
            except UnicodeDecodeError:
                raise Refused(f"{file} is not UTF-8 text") from None


def excluded_entry(text, number):
    """The host of a "!" line as scope-guard reads it: the path does not count."""
    host = re.split(r"[/?#\\]", text.split("://")[-1])[0].split("@")[-1]
    entry = text if assets.network(text) else re.sub(r":[0-9]*$", "", host).removesuffix(".")
    try:
        assets.scope_lines({"hosts": [], "denied": [{"entry": entry, "asset": None}]})
    except ValueError:
        raise Refused(f"line {number} of scope.txt is a \"!\" line that cannot be carried over:"
                      f" {name(text)}. Correct it first; none may get lost.") from None
    return entry


def read_scope(text):
    """What a hand-written scope.txt says: entries in scope, "!" entries, what cannot be read,
    and the comments that name a path."""
    found = {"hosts": [], "denied": [], "unread": [], "comments": []}
    for number, line in enumerate(text.splitlines(), 1):
        entry, _, comment = line.partition("#")
        if PATH_IN_COMMENT.search(comment):
            found["comments"].append((number, comment))
        entry = "".join(entry.split()).lower() if "/" not in entry else "".join(entry.split())
        if entry.startswith("!"):
            found["denied"].append(excluded_entry(entry[1:].lower(), number))
        elif entry:
            try:
                found["hosts"].append(assets.allowed_entry(entry)[0])
            except assets.Odd:
                # The user's own names, such as *.lab.localhost, are none that a program has.
                if state.ownable(entry.lower()):
                    found["hosts"].append(entry.lower())
                else:
                    found["unread"].append((number, entry))
    return found


def within(entry, wider):
    return assets.holds(wider, assets.host_of(entry), assets.path_of(entry))


def plan(view, old):
    """What an import asks and what it writes without asking."""
    denied = list(dict.fromkeys(old["denied"]))
    table = [h["entry"] for h in view["generated"]["hosts"]]
    items, left_out = [], []
    for item in view["pending"]["items"] + view["pending"]["answered"]:
        kind, _, what = item["key"].partition(" ")
        if kind == "host" and what in denied:
            continue
        if kind == "host" and item["yes"] == "allow":
            if not old["hosts"]:
                continue  # an empty scope.txt decides nothing: these wait for approve
            takes_in = [o for o in old["hosts"] if within(o, what)]
            if any(within(what, o) for o in old["hosts"]):
                if any(assets.covers(d, assets.host_of(what), True) for d in denied):
                    item = {**item, "ask": "alone", "covered": True}
                elif "said" in item:  # it was skipped, and now the file has it
                    item = {**item, "ask": "alone"}
            elif takes_in:
                item = {**item, "ask": "alone", "takes_in": takes_in}
            elif "said" not in item:
                item = {**item, "ask": "all", "by_default": "skip"}
        items.append(item)
    for entry in dict.fromkeys(old["hosts"]):
        near = [t for t in table if state.related(assets.host_of(entry), t)]
        if entry in table:
            continue
        if near or not state.ownable(entry):
            left_out.append((entry, near[:3]))
        else:
            items.append(state.item(f"host {entry}", "own", None, "alone"))
    return {"items": items, "denied": denied, "left_out": left_out, "unread": old["unread"],
            "comments": old["comments"], "notices": view["pending"]["notices"]}


def describe_import(term, seen):
    if seen["denied"]:
        term.say(f'Your {len(seen["denied"])} "!" lines all stay:')
    for entry in seen["denied"]:
        term.say(f"     !{name(entry)}")
    if seen["comments"]:
        term.say("Comments that name a path or say never. No rule comes from them, so check that"
                 " HackerOne's rules cover each:")
        for number, text in seen["comments"]:
            term.say(f"     line {number}: {shown(text)}")
    for number, entry in seen["unread"]:
        term.say(f"Left out, line {number} is no single host: {name(entry)}")
    for entry, near in seen["left_out"]:
        term.say(f"Left out, only HackerOne can put it in scope: {name(entry)}" + (
            f". HackerOne lists {', '.join(map(name, near))}" if near else ""))
    term.say()


def link(folder, owner, handle, roots, file):
    with rights_of(owner):
        if file == "scope.txt":
            os.rename(folder / "scope.txt", folder / "scope-notes.md")
        for at, to in links(roots.home(handle)).items():
            if file != "scope.txt":
                os.unlink(folder / at)
            os.symlink(to, folder / at)


def bring_in(term, handle, folder, roots, user=None):
    folder, owner, former, file = checked_folder(folder, handle, roots, user)

    def work_out():
        return plan(waiting(handle, roots), read_scope(old_scope(folder, owner, file)))

    with still(handle, roots):
        seen = work_out()
    if former:
        term.ask(f"{name(folder)} belongs to {former}. Move it to {handle} (yes or quit)? ",
                 ("yes",))
    term.say(f"{handle} -> {name(folder)}")
    describe_import(term, seen)
    describe(term, seen["items"], seen["notices"])
    chosen = choose(term, seen["items"])
    if not seen["items"] and term.ask("Import it (yes or quit)? ", ("yes",)) != "yes":
        raise Quit
    now = time.time()
    denies = [(state.item(f"host {entry}", None, None, "all"), "deny") for entry in seen["denied"]]
    decide(handle, roots, work_out, seen, answers(denies + chosen, now), folder)
    # In this order: until the new rules stand, the folder's old scope.txt still blocks.
    finish(term, handle, roots)
    link(folder, owner, handle, roots, file)
    term.say("Imported. Your old scope.txt is now scope-notes.md.")


# --- command line ---------------------------------------------------------------------

def only_the_user():
    if os.geteuid() != 0:
        raise Refused(f"only you can decide this. In a terminal of your own: {state.DECIDE} ...")
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise Refused("this needs a terminal, so that you see what you decide")


def main(argv):
    parser = argparse.ArgumentParser(prog="program-rules")
    parser.add_argument("--state", type=Path, default=Roots().state, help="for tests")
    parser.add_argument("--decisions", type=Path, default=Roots().decisions, help="for tests")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("show").add_argument("handle", nargs="?")
    commands.add_parser("approve").add_argument("handle")
    bring = commands.add_parser("import")
    bring.add_argument("handle")
    bring.add_argument("folder")
    args = parser.parse_args(argv)
    width = max(40, os.get_terminal_size().columns) if sys.stdout.isatty() else None
    roots, term = Roots(args.state, args.decisions), Terminal(width=width)
    try:
        if args.command == "show":
            found = state.find_folder(roots.decisions, Path.cwd()) if not args.handle else None
            if not args.handle and not found:
                raise Refused("this folder is not imported; name the program")
            show(term, args.handle or found[0], roots)
            return 0
        only_the_user()
        if args.command == "approve":
            approve(term, args.handle, roots)
        else:
            user = os.environ.get("SUDO_UID", "")
            bring_in(term, args.handle, args.folder, roots, int(user) if user.isdigit() else None)
        return 0
    except Quit:
        print("\nNothing was written.")
    except Refused as why:
        print(f"program-rules: {why}", file=sys.stderr)
    except Exception as error:
        # Its text could hold words of the program.
        print(f"program-rules: internal error ({type(error).__name__}). If something was"
              " written, `show` lists it.", file=sys.stderr)
    return 1
