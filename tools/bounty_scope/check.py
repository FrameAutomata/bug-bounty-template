"""check-scope: may this target be tested for this bug type with this method?

  check-scope [--json] [--record findings/x.md] <url or repo> <bug type or -> <method>

Exit 0 yes, 10 no, 11 ask the user. Any other exit is an error and counts as no. This only
explains the rules: the guards enforce them, and a yes does not override a block.
"""

import argparse
import contextlib
import difflib
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

from bounty_scope import assets, rules, service, state
from bounty_scope.state import Refused, Roots, name, place, shown
from bounty_scope.text import normalise

EXIT = {"yes": 0, "no": 10, "ask": 11}
HERE = Path(__file__).resolve().parent
HEADING = "## Scope check"
SCANNING = {"automated-scanning", "brute-force"}
# These choose their own paths, so path-guard refuses them on a host that has rules for paths.
SELF_DRIVEN = {"nuclei", "katana", "arjun"}


def reason(effect, what, text, evidence=()):
    return {"effect": effect, "what": what, "text": text, "evidence": list(evidence)}


# --- the target -----------------------------------------------------------------------

def guard(script, args, given, folder):
    """Output of one of the guards that also run as hooks, or None when it refused."""
    hooks = Path(os.environ.get("BOUNTY_GUARDS") or HERE.parent.parent / ".claude/hooks")
    run = ["bash"] if script == "scope-guard" else [sys.executable, "-I"]
    try:
        done = subprocess.run(
            [*run, hooks / script, *args], input=given, text=True, capture_output=True, timeout=90,
            env={"PATH": os.environ.get("PATH", os.defpath), "CLAUDE_PROJECT_DIR": str(folder)})
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return None
    return done.stdout if done.returncode == 0 else None


def path_guard(folder, home, *args):
    extra = folder / "paths.txt"
    paths = [home / "paths.txt", *([extra] if extra.is_file() else [])]
    given = ["--scope", home / "scope.txt", *(a for p in paths for a in ("--paths", p)), *args]
    return guard("path-guard", given, "", folder) or ""


def address(url):
    """(host, path) as a guard would read them, for explanations and never for a yes."""
    # The query may hold another address, so only a scheme at the start is one.
    rest = re.split(r"[?#]", re.sub(r"\A[^/?#\\]*://", "", url))[0]
    host, _, path = rest.replace("\\", "/").partition("/")
    return re.sub(r":[0-9]*$", "", host.lower().rsplit("@", 1)[-1]).removesuffix("."), path


def check_url(url, active, handle, folder, roots):
    if not re.fullmatch(r"[!-~]{1,2000}", url):
        return reason("no", "target", "that is no plain address. Write it in ASCII without spaces.")
    kept = guard("scope-guard", ["--filter"], url + "\n", folder)
    if kept is None:
        return reason("no", "target", "the scope guard refused to answer, so nothing is in scope.")
    host, path = address(url)
    near = [h for h in active["hosts"] if assets.holds(h["entry"], host, path)]
    if kept.splitlines() == [url]:
        # The longest entry is the most specific one, and that decides whether it pays.
        h = max(near, key=lambda h: len(h["entry"]), default=None)
        if not h:
            return reason("yes", "host", "in scope. The address does not show under which entry,"
                          " so check whether it pays.")
        if h["type"] == "OWN":
            return reason("yes", f"host:{name(h['entry'])}", "your own machine.")
        pays = "pays" if h["pays"] is True else "does NOT pay"
        return reason("yes", f"host:{h['asset']}", f"{name(h['entry'])}, asset {name(h['asset'])},"
                      f" {pays}, max {name(h['max_severity'] or '-')}")
    if guard("scope-guard", ["--filter-hosts"], url + "\n", folder) == url + "\n":
        return check_path(url, folder, roots.home(handle))
    listed = guard("scope-guard", ["--list"], "", folder)
    out = [e[1:] for e in (listed or "!*").splitlines() if e.startswith("!")]
    if any(assets.covers(entry, host, True) for entry in out):
        return reason("no", "host", "the host is out of scope.")
    if active["open_scope"] is True:
        return reason("ask", "open-scope", "the host is not listed, but the program takes reports"
                      " on other assets. Show the user why the company seems to own it.")
    return not_listed("host", lambda e: assets.covers(assets.host_of(e), host, True), handle, roots)


def check_path(url, folder, home):
    """Why an in-scope host was refused: a path rule, or a limit to other paths."""
    said = path_guard(folder, home, f"--check={url}")
    verdict, _, _, comment = (said.split("\n")[0].split("\t") + [""] * 4)[:4]
    where = f" ({name(comment)})" if comment else ""
    if verdict == "unclear":
        return reason("ask", "path", f"the rules for this path are unclear{where}.")
    if verdict == "outside":
        return reason("no", "path", "the host is in scope only for other paths.")
    return reason("no", "path", f"the path is out of scope{where}.")


def has_path_rules(host, folder, home):
    """As path-guard sees it: a host and its www twin share their rules."""
    twin = host.removeprefix("www.") if host.startswith("www.") else f"www.{host}"
    ruled = [line.split("\t")[1] for line in path_guard(folder, home, "--list").splitlines()]
    return any(assets.covers(entry, h, True) for entry in ruled for h in (host, twin))


def not_listed(kind, matches, handle, roots):
    pending = service.stored(roots.home(handle) / "pending.json", handle) or {"items": []}
    waits = any(i["yes"] == "allow" and i["key"].startswith(kind + " ")
                and matches(i["key"].split(" ", 1)[1]) for i in pending["items"])
    return reason("no", kind, f"the {kind} is not in scope." + (
        " HackerOne lists it, and it waits for the user's approval." if waits else ""))


def repo_named(text):
    """github.com/org/name for any way to write a repo's address, or None."""
    m = assets.ADDRESS.fullmatch(assets.as_url(text.strip()))
    return assets.repo_of(m[2], m[4], organisation=False)[0] if m else None


def is_repo(entry, repo, denied=False):
    """Whole path parts count. An excluded entry also takes what lies below it."""
    if denied:
        return (repo.lower() + "/").startswith(entry.lower().removesuffix("*").rstrip("/") + "/")
    if entry.endswith("/*"):
        return repo.rpartition("/")[0] == entry.removesuffix("/*")
    return entry == repo


def check_repo(text, active, handle, roots):
    repo = repo_named(text)
    if not repo:
        return reason("no", "repo", "that is no repo address. Write host/organisation/name.")
    for r in active["repos"]:
        if r["in"] is not True and is_repo(r["repo"], repo, denied=True):
            return reason("no", f"repo:{r['asset']}", f"{name(r['repo'])} is out of scope.")
    found = [r for r in active["repos"] if r["in"] is True and is_repo(r["repo"], repo)]
    if not found:
        return not_listed("repo", lambda e: is_repo(e, repo), handle, roots)
    r = max(found, key=lambda r: len(r["repo"]))
    pays = "pays" if r["pays"] is True else "does NOT pay"
    return reason("yes", f"repo:{r['asset']}",
                  f"{name(r['repo'])}, asset {name(r['asset'])}, {pays}")


# --- rows -----------------------------------------------------------------------------

HELD = {  # what became of the lines of an earlier rule, as in state.stands
    "milder": "the last reading finds the line milder, but nobody dropped the rule",
    "left out": "the last reading left the line out, but nobody dropped the rule",
    "gone": "the text that was read last no longer has the line, but nobody dropped the rule",
    "waits": "a change waits for the user's answer"}


def by_row(row, what):
    """A row's verdict as an answer. Only a bug type can be `no` because it is not paid."""
    if row is None:
        return reason("ask", what, "there is no rule about it.")
    verdict = row["verdict"]
    gone = (" (the user said never)" if "refused" in row
            else f" ({HELD[row['held']]})" if "gone" in row else "")
    if verdict == "not_rewarded" and row["kind"] == "type":
        if row.get("unless"):
            return reason("ask", what, f'not rewarded, except: "{shown(row["unless"])}"{gone}',
                          row["evidence"])
        return reason("no", what, f"not rewarded{gone}", row["evidence"])
    effect = {"allowed": "yes", "banned": "no"}.get(verdict, "ask")
    basis = {"listed": ": on the program's list, and no line is against it",
             "silence": ": no line is against it", "default": ": no line answers it"}
    text = verdict.replace("_", " ") + basis.get(row["basis"], "") + gone
    return reason(effect, what, text, row["evidence"])


def unknown(what, given, known):
    close = difflib.get_close_matches(given.lower(), known, 3, 0) if len(given) <= 100 else []
    return reason("ask", what, f"unknown name. The nearest are: {', '.join(close) or '-'}")


def check_type(given, rows, vocab):
    known = {i.removeprefix("type:") for i in rows if i.startswith("type:")}
    found = given.lower() if given.lower() in known else rules.Words(vocab).type_of(given)
    # A type without a name of ours goes by the one that HackerOne's list has.
    found = found or next((id.removeprefix("type:") for id, row in rows.items() if given.strip()
                           and normalise(state.weakness(row)) == normalise(given)), None)
    if not found:
        return [unknown("type", given, sorted(known | set(vocab["types"])))]
    answers = [by_row(rows.get(f"type:{found}"), f"type:{found}")]
    parent = rows.get(f"type:{vocab['types'].get(found, {}).get('parent')}")
    if parent and parent["verdict"] == "banned":
        answers.append(by_row(parent, parent["id"]))
    return answers


def methods_named(given, vocab):
    """A method, or every method that a tool such as ffuf stands for."""
    given = given.lower()
    if given in vocab["methods"]:
        return [given]
    return [m for m, entry in vocab["methods"].items() if given in entry["tools"]]


# --- the answer -----------------------------------------------------------------------

def check(target, bug_type, method, handle, folder, roots, now):
    home = roots.home(handle)
    stopped = state.freshness(service.text_of(home / "status"), now)
    active = None if stopped else service.stored(home / "rules.json", handle)
    # The guard's own words for what stops testing.
    stop = json.loads(guard("scope-guard", ["--program"], "", folder) or '{"stop": ""}')["stop"]
    if not active or active["read_sha"] != active["text_sha"] or not active["text_sha"]:
        text = stop or "the rules are missing or not up to date. Run sync-program."
        return answer([reason("no", "sync", text)], target, bug_type, method, active, now)

    vocab, rows = rules.load_vocab(), {r["id"]: r for r in active["rows"]}
    methods = methods_named(method, vocab)
    if "code-review" in methods:
        found = [check_repo(target, active, handle, roots)]
    else:
        found = [check_url(target, active, handle, folder, roots)]
    host = address(target)[0]
    own = any(assets.covers(entry, host) for entry in active["own"])
    if stop and active["gate"]["open"] and not own and "code-review" not in methods:
        found.append(reason("no", "guard", stop))  # such as a required header that is missing
    if active["rate"] == 0 and SCANNING & set(methods):
        found.append(reason("no", "rate", "the program allows less than one request per second,"
                            " so no scanners and no loops."))
    if SCANNING & set(methods) and has_path_rules(host, folder, home):
        named = method.lower() in SELF_DRIVEN
        found.append(reason("no" if named else "yes", "path rules", "this host has rules for"
                            f" paths, so the guards refuse {', '.join(sorted(SELF_DRIVEN))} here."))
    for code in active["closed"]:
        found.append(reason("ask" if code in ("gateway", "policy") else "no", code,
                            state.REASONS.get(code, "the program is closed.")))
    if not methods:
        found.append(unknown("method", method, sorted(vocab["methods"])))
    if not own or "code-review" in methods:
        found += [by_row(rows.get(f"method:{m}"), f"method:{m}")
                  for m in dict.fromkeys(["ai-tools", *methods])]
    if bug_type != "-":
        found += check_type(bug_type, rows, vocab)
    return answer(found, target, bug_type, method, active, now)


def answer(reasons, target, bug_type, method, active, now):
    effects = {r["effect"] for r in reasons}
    return {"answer": "no" if "no" in effects else "ask" if effects != {"yes"} else "yes",
            "checked_at": state.stamp(now), "target": target, "type": bug_type, "method": method,
            "rules": active["snapshot"] if active else None, "reasons": reasons,
            "limits": {"rate": active["rate"], "headers": active["headers"], "unclear": any(
                r["id"] == "limit:rate" and r["verdict"] != "allowed" for r in active["rows"])}
            if active else None}


def explain(said):
    yield f"{said['answer']}  (rules of {name(said['rules'] or 'no sync')})"
    for r in said["reasons"]:
        yield f"  {r['effect']:4} {name(r['what'])}: {shown(r['text'])}"
        for e in r["evidence"]:
            yield (f'         {place(e)}: "{shown(e["quote"])}"'
                   f"  {name(e['link'])}")
    if said["limits"]:
        rate, headers = said["limits"]["rate"], ", ".join(said["limits"]["headers"])
        rate = "no rate stated" if rate is None else f"{rate} requests per second"
        odd = " (a line about it is unclear: see rules.md)" if said["limits"]["unclear"] else ""
        yield f"  limits: {rate}{odd}; headers: {name(headers) or 'none'}"
    if said["answer"] != "yes":
        yield "  This is a stop. Tell the user." if said["answer"] == "no" else \
            "  Ask the user. Until they answer, this means no."
    yield "  The guards still decide. A yes does not override a block."


# --- --record -------------------------------------------------------------------------

def line_for(said):
    """One line of Markdown. The arguments may be anything, so nothing in them is markup."""
    def cell(value):
        return re.sub(r"[|`<>\[\]*_\\]", lambda m: f"&#{ord(m[0])};", name(value)[:300])
    rows = ", ".join(cell(r["what"]) for r in said["reasons"])
    return (f"- {said['checked_at']} {said['answer']} | {cell(said['target'])} |"
            f" {cell(said['type'])} | {cell(said['method'])} | {rows} |"
            f" rules {cell(said['rules'])}")


def with_line(text, line):
    """The finding with the line at the end of its "Scope check" section."""
    lines = text.rstrip("\n").split("\n") if text.strip() else []
    if HEADING not in lines:
        note = "<!-- added by check-scope --record; newest last -->"
        return "\n".join([*lines, *([""] if lines else []), HEADING, note, line, ""])
    end = lines.index(HEADING) + 1
    while end < len(lines) and not re.match(r"#{1,2} ", lines[end]):
        end += 1
    while not lines[end - 1].strip():
        end -= 1
    return "\n".join([*lines[:end], line, *lines[end:], ""])


@contextlib.contextmanager
def opened(path, flags, **more):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, **more)
    try:
        yield fd
    finally:
        os.close(fd)


def record(where, said, folder):
    """Adds the answer to a file in findings/. Every step is taken from the folder before it
    and follows no link, so neither `..` nor a planted link leads out."""
    inside = where.removeprefix(f"{folder}/").removeprefix("./")
    if not re.fullmatch(r"findings(/[A-Za-z0-9_][A-Za-z0-9._-]*){1,5}\.md", inside):
        raise Refused("--record takes only a name such as findings/open-redirect.md")
    *folders, file = inside.split("/")
    try:
        if folders == ["findings"]:
            (folder / "findings").mkdir(exist_ok=True)
        with contextlib.ExitStack() as stack:
            at = stack.enter_context(opened(folder, os.O_RDONLY | os.O_DIRECTORY))
            for part in folders:
                at = stack.enter_context(opened(part, os.O_RDONLY | os.O_DIRECTORY, dir_fd=at))
            replace(at, file, said)
    except OSError as error:
        raise Refused(f"nothing was recorded: {error.strerror}") from None


def replace(at, file, said):
    old, mode = "", 0o644
    with contextlib.suppress(FileNotFoundError):
        with opened(file, os.O_RDONLY | os.O_NONBLOCK, dir_fd=at) as fd:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise Refused("nothing was recorded: that is no ordinary file")
            old = os.read(fd, info.st_size).decode("utf-8", "surrogateescape")
            mode = info.st_mode & 0o777
    # A new file put in its place, so a second name of the old one keeps its content.
    temp = f".{file}.{os.getpid()}"
    with opened(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode=mode, dir_fd=at) as fd:
        try:
            with open(fd, "wb", closefd=False) as new:
                new.write(with_line(old, line_for(said)).encode("utf-8", "surrogateescape"))
            os.rename(temp, file, src_dir_fd=at, dst_dir_fd=at)
        except OSError:
            os.unlink(temp, dir_fd=at)
            raise


# --- command line ---------------------------------------------------------------------

def main(argv):
    parser = argparse.ArgumentParser(prog="check-scope", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target")
    parser.add_argument("type")
    parser.add_argument("method")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--record", metavar="findings/x.md")
    parser.add_argument("--state", type=Path, default=Roots().state)
    parser.add_argument("--decisions", type=Path, default=Roots().decisions)
    args = parser.parse_args(argv)
    roots, now = Roots(args.state, args.decisions), time.time()
    try:
        found = state.find_folder(roots.decisions, Path.cwd())
        if found:
            handle, folder = found
            said = check(args.target, args.type, args.method, handle, folder, roots, now)
        else:
            said = answer([reason("no", "folder", "this folder is not imported, so there are no"
                                  " rules to check. The user runs program-rules import.")],
                          args.target, args.type, args.method, None, now)
        if args.record and found:
            record(args.record, said, folder)
        elif args.record:
            raise Refused("nothing was recorded: this folder is not imported")
    except Refused as why:
        print(f"check-scope: {why}", file=sys.stderr)
        return 1
    except Exception as error:
        print(f"check-scope: internal error ({type(error).__name__}); that counts as no",
              file=sys.stderr)
        return 1
    print(json.dumps(said, indent=1) if args.json else "\n".join(explain(said)))
    return EXIT[said["answer"]]
