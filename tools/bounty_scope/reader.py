"""Asks a model what the program's text says, and checks every word of the answer.

The model has no tools and sees only the text. What it says is as untrusted as the text:
validate() keeps a row only if its quote stands in the source, and the form has no field
that could allow a host, a path or a repo.
"""

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from bounty_scope import assets
from bounty_scope.rules import counts, load_vocab
from bounty_scope.state import digest
from bounty_scope.text import bare, clean, normalise

PROMPT = Path(__file__).resolve().with_name("reader-prompt.md")
MOST_ROWS, LONGEST = 2000, 5000
# A shorter quote could stand anywhere. A whole line may be as short as it likes.
SHORTEST = 12
# How a row that could not be checked is named in `dropped`.
DROPPED = {"methods": "method:{id}", "bug_types": "type:{id}", "limits": "limit:rate",
           "denied_hosts": "denied-host", "denied_paths": "denied-path",
           "headers": "header", "links": "link"}


def fields(**kinds):
    """An object with exactly these fields: a type, a list of types or a tuple of values."""
    return {"type": "object", "additionalProperties": False, "required": list(kinds),
            "properties": {name: kind if isinstance(kind, dict) else {"enum": list(kind)}
                           if isinstance(kind, tuple) else {"type": kind}
                           for name, kind in kinds.items()}}


def form(vocab):
    """The JSON Schema of the reader's answer: a list of rows for each kind of rule."""
    line, maybe = {"source": "string", "quote": "string"}, ["string", "null"]
    return fields(**{name: {"type": "array", "items": fields(**row)} for name, row in {
        "methods": {"id": tuple(vocab["methods"]), "verdict": ("allowed", "unclear", "banned"),
                    **line, "unless_quote": maybe},
        "bug_types": {"id": tuple(vocab["types"]), "verdict": (
            "allowed", "not_rewarded", "unclear", "banned"), **line, "unless_quote": maybe},
        "denied_hosts": {"host": "string", **line},
        "denied_paths": {"host": maybe, "path": "string", **line},
        "limits": {"what": ("per_second", "per_minute", "per_hour", "per_day", "accounts"),
                   "value": "number", "per": ("program", "endpoint"), **line},
        "headers": {"name": "string", **line},
        "links": {"url": "string", "holds": (
            "rules", "scope", "exclusions", "terms", "docs", "other"), "source": "string"},
    }.items()})


SCHEMA = form(load_vocab())


class BadForm(Exception):
    """The reader gave nothing usable, so the text counts as unread. The message is ours."""


def default_command(claude="claude"):
    """The real reader. The caller may put a sandbox in front of it."""
    return [claude, "-p", "--safe-mode", "--tools", "", "--strict-mcp-config",
            "--disallowedTools", "mcp__*", "--disable-slash-commands",
            "--no-session-persistence", "--permission-prompts", "none",
            "--model", "claude-opus-5-6", "--max-turns", "4", "--max-budget-usd", "2",
            "--system-prompt-file", str(PROMPT),
            "--output-format", "json", "--json-schema", json.dumps(SCHEMA)]


def seal(sources):
    """The hash of what the reader sees and of all that decides what is made of it. When it
    changes, the text counts as unread."""
    texts = [{"id": s["id"], "lines": s["lines"]} for s in sources]
    return digest([texts, PROMPT.read_text(encoding="utf-8"), SCHEMA, load_vocab()])


def call(sources, command, seconds=600):
    """Runs the reader on the sources and returns its form, not yet checked."""
    # Escaped, so that half a surrogate pair in the text cannot stop the encoder.
    text = json.dumps({"sources": [{"id": s["id"], "lines": s["lines"]} for s in sources]})
    keep = {name: os.environ[name] for name in ("HOME", "PATH") if name in os.environ}
    try:
        with tempfile.TemporaryDirectory() as empty:
            done = subprocess.run(command, input=text.encode(), capture_output=True, cwd=empty,
                                  env=keep, timeout=seconds)
    except subprocess.TimeoutExpired:
        raise BadForm(f"the reader took longer than {seconds} seconds") from None
    except OSError as error:
        raise BadForm(f"the reader did not start ({type(error).__name__})") from None
    try:
        out = json.loads(done.stdout)
    except (ValueError, RecursionError):
        out = None
    wrapped = isinstance(out, dict) and {"is_error", "structured_output"} & set(out)
    if wrapped and out.get("is_error") is not False:
        raise BadForm(trouble(out))  # first, since Claude Code also ends with 1 then
    if done.returncode:
        raise BadForm(f"the reader stopped with exit code {done.returncode}")
    out = out.get("structured_output") if wrapped else out
    if not isinstance(out, dict):
        raise BadForm("the reader gave no form")
    return out


def trouble(out):
    """Why Claude Code gave no form, in our words. Its own can hold some of the text."""
    status, kind = out.get("api_error_status"), str(out.get("subtype"))
    if type(status) is int:
        return {401: "Claude refused the token", 403: "Claude does not allow this token to do it",
                429: "the plan's limit is used up, or Claude is busy",
                529: "Claude is overloaded"}.get(status, "Claude gave an error") + f" ({status})"
    return {"error_max_budget_usd": "the reading reached its cost limit",
            "error_max_turns": "Claude gave no good form in the tries it has",
            }.get(kind, "the reader reported an error")


def check(value, schema, longest, where="the form"):
    """The part of JSON Schema that SCHEMA uses."""
    kinds = schema.get("type", [])
    fits = {"object": isinstance(value, dict), "array": isinstance(value, list),
            "string": isinstance(value, str), "null": value is None,
            "number": type(value) in (int, float) and abs(value) < 1e15}
    if kinds and not any(fits[kind] for kind in ([kinds] if isinstance(kinds, str) else kinds)):
        raise BadForm(f"{where} has the wrong type")
    if "enum" in schema and value not in schema["enum"]:
        raise BadForm(f"{where} holds a value that is not on its list")
    if isinstance(value, str) and len(value) > longest:
        raise BadForm(f"{where} is too long")
    if isinstance(value, list):
        if len(value) > MOST_ROWS:
            raise BadForm(f"{where} has too many rows")
        for item in value:
            check(item, schema["items"], longest, where)
    if isinstance(value, dict):
        if set(value) - set(schema["properties"]) or set(schema["required"]) - set(value):
            raise BadForm(f"{where} has other fields than the schema")
        for key, item in value.items():
            check(item, schema["properties"][key], longest, key)


def matching(quote, lines):
    """The numbers of the lines that hold a quote, the first of each wording. The lines are
    normalised, so markdown, letter case and typographic quotes do not matter."""
    quote, numbers = normalise(quote), {}
    for n, line in enumerate(lines, 1):
        if quote and (quote == line or len(quote) >= SHORTEST and quote in line):
            numbers.setdefault(line, n)
    return list(numbers.values())


def stands(word, line):
    """Whether `word` stands on the line as it is, and not as a part of a longer one."""
    return re.search(rf"(?<![\w-]){re.escape(word)}(?![\w-])", bare(line), re.I)


def hosts(text):
    return {host for _, host, _ in assets.mentions(assets.plain(bare(text)))[0]}


# What to keep of a row, given the line it quotes, or None when the line does not say it.

def denied_host(row, line):
    named = hosts(row["host"])
    return {"host": min(named)} if len(named) == 1 and named <= hosts(line) else None


def denied_path(row, line):
    path, host = row["path"], hosts(row["host"] or "") & hosts(line)
    if not re.fullmatch(r"/.*\w.*", path) or not re.search(
            re.escape(path) + r"(?![\w-])", bare(line)):
        return None
    # A host that the line does not name is not believed: then the path counts everywhere.
    return {"path": path, "host": min(host) if len(host) == 1 else None}


def limit(row, line):
    if row["value"] not in counts(normalise(line)):
        return None
    return {key: row[key] for key in ("what", "value", "per")}


def header(row, line):
    name = row["name"].strip().removesuffix(":")
    good = re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{1,63}", name) and stands(name, line)
    return {"name": good[0]} if good else None


KEEP = {"denied_hosts": denied_host, "denied_paths": denied_path, "limits": limit,
        "headers": header, "links": lambda row, line: {"holds": row["holds"]}}


def against_ai(raw):
    """Whether the reader says that the text bans AI tools. It is one itself, so this counts even
    when a quote or the rest of its form does not check out."""
    rows = raw.get("methods") if isinstance(raw, dict) else None
    return any(isinstance(row, dict) and (row.get("id"), row.get("verdict")) == (
        "ai-tools", "banned") for row in (rows if isinstance(rows, list) else ()))


def validate(raw, sources):
    """The form with a line number for every quote. What did not check out is in `dropped`, and
    for each rule in `misquoted` with the words and the verdict that the reader gave."""
    # A quote may be a whole line, however long that is.
    check(raw, SCHEMA, max([LONGEST, *(len(line) for s in sources for line in s["lines"])]))
    texts = {s["id"]: s["lines"] for s in sources}
    compared = {id_: [normalise(line) for line in lines] for id_, lines in texts.items()}
    form = {name: [] for name in SCHEMA["properties"]} | {
        "dropped": [], "misquoted": {}, "against_ai": against_ai(raw)}

    def judged(row, _):
        at = matching(row["unless_quote"] or "", compared[row["source"]])
        return {"id": row["id"], "verdict": row["verdict"],
                "unless": clean(texts[row["source"]][at[0] - 1]) if at else None}

    for name, rows in raw.items():
        for row in rows:
            lines = texts.get(row["source"], [])
            if name == "links":
                numbers = [n for n, line in enumerate(lines, 1) if stands(row["url"], line)][:1]
            else:
                numbers = matching(row["quote"], compared.get(row["source"], []))
            kept = [{**item, "source": row["source"], "line": n} for n in numbers
                    if (item := KEEP.get(name, judged)(row, lines[n - 1]))]
            form[name] += kept
            if not kept:
                form["dropped"].append(what := DROPPED[name].format(**row))
                form["misquoted"].setdefault(what, []).append(
                    (normalise(row.get("quote", "")), row.get("verdict", "unclear")))
    return form
