"""Turns HackerOne's scope table into hosts, paths and repos.

Only structured fields are read. An asset's instruction may take something away, never
add it. All of it is untrusted: what comes out was matched against a pattern here, and the
`identifier` of an `other` asset is only cleaned of characters a terminal would act on.
Nothing here fetches or writes.
"""

import functools
import ipaddress
import re
import unicodedata
from collections import Counter, namedtuple
from fnmatch import fnmatchcase
from urllib.parse import unquote

HOST_TYPES = {"URL", "DOMAIN", "WILDCARD", "IP_ADDRESS", "CIDR", "OTHER"}
# Names of apps and things. com.acme.app and Acme.app read like hosts and are none.
NAME_TYPES = {"APPLE_STORE_APP_ID", "TESTFLIGHT", "OTHER_IPA", "GOOGLE_PLAY_APP_ID",
              "OTHER_APK", "WINDOWS_APP_STORE_APP_ID", "DOWNLOADABLE_EXECUTABLES",
              "HARDWARE", "SMART_CONTRACT"}
OTHER_TYPES = {"SOURCE_CODE", "API", "AI_MODEL", "AWS_CLOUD_CONFIG", "AZURE_CLOUD_CONFIG"}
SEVERITIES = {"none", "low", "medium", "high", "critical"}
CODE_HOSTS = {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"}
ANY_CASE = {"github.com", "gitlab.com"}
REASONS = ("table", "parent", "below", "instruction")

# Under a two-letter ending these are open to anybody: *.co.uk, *.com.br. Not the full
# public suffix list; the user sees every host before it counts.
SECOND_LEVEL = set("ac co com edu go gob gouv gov gub id ind info ltd me mil ne net nom or org "
                   "plc sch web".split())
# Never a program's: this machine and the network around it.
LOCAL_NAMES = {"localhost", "local", "internal", "intranet", "lan", "home", "corp", "arpa"}
LOCAL_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3")]

LABEL = r"[a-z0-9_*](?:[a-z0-9_*-]{0,61}[a-z0-9_*])?"
# The last label starts with a letter or holds a wildcard, so 1.2.3 is no host.
NAME = rf"(?:{LABEL}\.)+(?:[a-z][a-z0-9-]*[a-z0-9]|(?=[a-z0-9_-]*\*){LABEL})"
NO_DOTS = r"(?!\.\.?(?:/|\Z))"
PATH = rf"(?:/{NO_DOTS}[A-Za-z0-9._~@+:,=*-]+)+"
REPO_PART = rf"{NO_DOTS}[A-Za-z0-9._-]+"

# One address and nothing else, for what may come into scope.
ADDRESS = re.compile(r"(?:([a-z]+)://)?([^\s/?#@:\\]+)(:[0-9]{1,5})?([/?#].*)?", re.I)
# An address somewhere in a text, for what goes out of scope. An e-mail address is none.
MENTION = re.compile(r"(?<![\w*.@-])(?:([a-z][a-z0-9+.-]{0,20})://(?:[^\s/?#\\]*@)?)?"
                     r"(?>((?:[\w*-]+\.)+[\w*-]+))(?!@)(:[0-9]+)?"
                     r"([/?#\\][^\s\"'<>`|,;()]*)?", re.I)
IP_RANGE = re.compile(r"(?<![\w.-])((?:[0-9]{1,3}\.){3})([0-9]{1,3})\s*[-\u2013]\s*"
                      r"((?:[0-9]{1,3}\.){3})?([0-9]{1,3})(?![\w.])")
# {id}, <id>, [id] and /:id
FILL_IN = re.compile(r"\{[\w -]*\}|<[\w -]*>|\[[\w -]*\]|(?<=/):\w+(?=/|\Z)")

Asset = namedtuple("Asset", "id type identifier instruction allowed pays severity")


class BadRow(ValueError):
    """The table does not look like HackerOne's, so nothing can be read from it."""


class Odd(Exception):
    """An identifier in scope that gives no entry. Holds the reason."""


def read(row):
    try:
        fields, id_ = row["attributes"], str(row["id"])
        identifier, instruction = fields["asset_identifier"], fields.get("instruction") or ""
        type_, severity = fields.get("asset_type"), fields.get("max_severity")
        allowed, pays = fields.get("eligible_for_submission"), fields.get("eligible_for_bounty")
    except (KeyError, TypeError, AttributeError):
        raise BadRow("a row of the scope table lacks its id or identifier") from None
    if not (re.fullmatch(r"[0-9]{1,20}", id_) and isinstance(identifier, str)
            and isinstance(instruction, str)):
        raise BadRow("a row of the scope table has an id or text of the wrong kind")
    if not (isinstance(type_, str) and re.fullmatch(r"[A-Z][A-Z_]{0,39}", type_)):
        type_ = "UNKNOWN"
    severity = severity if isinstance(severity, str) and severity in SEVERITIES else None
    return Asset(id_, type_, identifier, instruction, allowed is True, pays is True, severity)


# --- hosts ----------------------------------------------------------------------------

@functools.lru_cache(maxsize=4096)
def network(text):
    """The IPv4 address or range `text`, or None. 010.0.0.1 is none: it can be read two ways."""
    if not re.fullmatch(r"[0-9.]+(/[0-9]|/[1-3][0-9])?", text):
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def host_name(text):
    """A host, pattern or IPv4 range as the guards write it, or None."""
    name = text.lower().removesuffix(".")
    if net := network(name):
        return str(net).removesuffix("/32")
    good = len(name) < 254 and "**" not in name and re.search("[a-z]", name)
    return name if good and re.fullmatch(NAME, name) else None


def allowed_host(text):
    if re.search(r"[{}<>\[\]$]|(^|\.)(your|my)[-_]|(^|\.)your[^.]*\.[^.]+\.", text, re.I):
        raise Odd("placeholder")
    name = host_name(text)
    net = network(name) if name else None
    if net and not any(net.overlaps(n) for n in LOCAL_NETS):
        return name
    if net or not name:
        raise Odd("unparsed")
    if name.endswith(".*"):
        raise Odd("trailing-wildcard")
    # What stands after the last wildcard has to be somebody's own domain.
    own = name.rpartition("*")[2].partition(".")[2] if "*" in name else name
    first, _, rest = own.partition(".")
    if (not rest or name.rpartition(".")[2] in LOCAL_NAMES
            or ("*" in name and len(rest) == 2 and first in SECOND_LEVEL)):
        raise Odd("unparsed")
    return name


def denied_host(text):
    """Like host_name, for an exclusion: also other alphabets and 203.0.113.*."""
    def in_ascii(label):
        if label.isascii():
            return label
        if "*" in label:
            return re.sub(r"[^\0-\x7f]+", "*", label)
        return "xn--" + label.encode("punycode").decode()

    name = re.sub(r"\*+", "*", ".".join(in_ascii(label) for label in text.lower().split(".")))
    if re.fullmatch(r"([0-9]{1,3}\.){1,3}(\*\.)*\*", name):
        octets = [label for label in name.split(".") if label != "*"]
        name = ".".join(octets + ["0"] * (4 - len(octets))) + f"/{8 * len(octets)}"
    return host_name(name)


def covers(entry, name, excluding=False):
    """True when the guards count `name`, a host or a pattern, as part of `entry`. In an
    exclusion a `*` may span dots."""
    ours, theirs = network(entry), network(name)
    if ours or theirs:
        return bool(ours and theirs and theirs.subnet_of(ours))
    if not excluding and "*" in entry.removeprefix("*.") and entry.count(".") != name.count("."):
        return False
    return fnmatchcase(name, entry)


def host_of(entry):
    """The host of an entry, which may be https://host/path or a range."""
    return entry.removeprefix("https://").split("/")[0] if entry.startswith("https://") else entry


# --- paths and repos ------------------------------------------------------------------

def denied_path(path):
    """`path` as paths.txt can hold it, with a `*` for whatever it cannot. Empty when that
    leaves the whole host."""
    path = re.split(r"[?#]", path)[0]
    for _ in range(5):
        path = unquote(path)
    parts = []
    for part in re.sub(r";[^/]*", "*", path.replace("\\", "/")).split("/"):
        if part == "..":
            parts = parts[:-1]
        elif part not in ("", "."):
            parts.append(re.sub(r"[^A-Za-z0-9._~@+:,=-]+", "*", part))
    return "/" + "/".join(parts) if any(p != "*" for p in parts) else ""


def repo_of(host, path, organisation=True):
    """(github.com/org/name, whether more followed) for an address, or (None, False). An
    organisation's own page stands for all its repos."""
    host, path = host_name(host) or "", re.split(r"[?#]", path or "")[0]
    if host.removeprefix("www.") in CODE_HOSTS:
        host = host.removeprefix("www.")
    parts = [p for p in (path.lower() if host in ANY_CASE else path).split("/") if p]
    if host == "github.com" and parts[:1] == ["orgs"]:
        parts = parts[1:2]
    end = 2 if host == "github.com" else next(
        (i for i, p in enumerate(parts) if p in ("-", "tree", "blob", "src")), len(parts))
    name = parts[:end]
    if len(name) == 1 and organisation and host in CODE_HOSTS:
        name.append("*")
    if not host or "*" in host or len(name) < 2 or {".", ".."} & set(parts):
        return None, False
    repo = "/".join(name).removesuffix(".git")
    if not re.fullmatch(rf"{REPO_PART}(/{REPO_PART})*(/\*)?", repo) or "/" not in repo:
        return None, False
    return f"{host}/{repo}", len(parts) > end


def is_repo(host, path):
    """True when an address is a repo's whatever type the asset has."""
    return host.lower().removeprefix("www.") in CODE_HOSTS or (path or "").endswith(".git")


# --- what an identifier says ----------------------------------------------------------

def as_url(text):
    """git@host:org/name written as an address."""
    return re.sub(r"(?<![\w.@-])(?:ssh://)?git@([\w.-]+)[:/]", r"ssh://\1/", text)


def shown(identifier):
    """Fit for a terminal and one line. It is still text the program wrote."""
    return " ".join("".join(c if c.isprintable() else " " for c in identifier).split())[:300]


def why_not(identifier, why="unparsed"):
    words = re.search(r"\s", identifier.strip()) or not re.search(r"[.*:/]", identifier)
    return "prose" if words else why


def allowed_entry(piece):
    """The entry for one identifier in scope, and codes for what the entry leaves unsaid."""
    if re.fullmatch(r"[0-9.]+/[0-9]+", piece):
        return allowed_host(piece), []
    m = ADDRESS.fullmatch(piece)
    if not m or (m[1] or "https").lower() not in ("http", "https", "ws", "wss"):
        raise Odd("unparsed")
    host, unsaid = allowed_host(m[2]), ["port-dropped"] if m[3] else []
    path, query = re.fullmatch(r"([^?#]*)(.*)", FILL_IN.sub("*", m[4] or "")).groups()
    if path in ("", "/", "/*") and not query:
        return host, unsaid
    path = path.removesuffix("/")
    if ("*" in host or not re.fullmatch(PATH, path) or not path.strip("/*")
            or re.search(r"[^/]\*|\*[^/]", path)):
        raise Odd("unparsed")
    return f"https://{host}{path}", unsaid + (["query-dropped"] if query else [])


def plain(text):
    """Untrusted text with invisible characters gone, look-alikes folded and a `*` for
    every {placeholder}."""
    text = unicodedata.normalize("NFKC", text).replace("\u3002", ".")
    text = "".join("" if unicodedata.category(c) == "Cf" else c if c.isprintable() else " "
                   for c in text)
    return FILL_IN.sub("*", as_url(text))


def mentions(text, wider=None):
    """Every address in a plain text as (scheme, host, path), and the text without them. The
    list `wider` gets (code, host) where that takes in more than was written."""
    found, wider = [], [] if wider is None else wider

    def ip_range(m):
        ends = [ipaddress.ip_address(a) for a in (m[1] + m[2], (m[3] or m[1]) + m[4])]
        found.extend((None, host_name(str(net)), "")
                     for net in ipaddress.summarize_address_range(*ends))
        return " "

    def address(m):
        scheme, host, port, path = m[1], m[2], m[3], m[4] or ""
        if not scheme and network(host + path):
            host, path = host + path, ""
        host = denied_host(host)
        if not host:
            return m[0]
        path = re.sub(r"(?<=[^./])[.,:;!]+\Z", "", path)  # the end of a sentence
        found.append((scheme, host, denied_path(path)))
        if port:
            wider.append(("port-dropped", host))
        if path.strip("/*") and not found[-1][2]:
            wider.append(("path-widened", host))
        return " "

    try:
        text = IP_RANGE.sub(ip_range, text)
    except ValueError:
        pass  # not two addresses in order, so they are read one by one
    return found, MENTION.sub(address, text)


# --- the table ------------------------------------------------------------------------

class Found(dict):
    """The lists under construction."""

    def __init__(self):
        super().__init__((k, []) for k in ("hosts", "denied", "paths", "repos", "other", "notes"))

    def add(self, key, asset, **item):
        self[key].append({"asset": asset, **item})

    def note(self, code, asset, entry=""):
        self.add("notes", asset, code=code, entry=entry)

    def repo(self, asset, repo):
        self["repos"].append({"repo": repo, "asset": asset.id, "in": asset.allowed,
                              "pays": asset.allowed and asset.pays})

    def other(self, asset, why):
        self["other"].append({"identifier": shown(asset.identifier), "type": asset.type,
                              "asset": asset.id, "in": asset.allowed, "why": why})


def names_in(found):
    """The hosts of all entries in scope, those limited to a path included."""
    return {host_of(h["entry"]) for h in found["hosts"]}


def allow(asset, found):
    """What the identifier of one asset in scope gives: every piece of it, or nothing."""
    if asset.type != "SOURCE_CODE" and asset.type not in HOST_TYPES:
        return found.other(asset, "type")
    text = as_url(asset.identifier.strip())
    pieces = [p for p in re.split(r"[ ,;]+", text) if p]
    is_code = asset.type == "SOURCE_CODE"
    entries, repos, notes = [], [], []
    try:
        if not pieces or not text.isascii() or not text.isprintable():
            raise Odd("unparsed")
        for piece in pieces:
            m = ADDRESS.fullmatch(piece)
            repo, part = (repo_of(m[2], m[4]) if m and (is_code or is_repo(m[2], m[4]))
                          else (None, False))
            if repo:
                allowed_host(m[2])  # raises Odd
                repos.append(repo)
                notes += [("repo-subpath", repo)] if part else []
            elif is_code:
                raise Odd("unparsed")
            else:
                entry, unsaid = allowed_entry(piece)
                entries.append(entry)
                notes += [(code, entry) for code in unsaid]
    except Odd as odd:
        return found.other(asset, why_not(asset.identifier, odd.args[0]))
    for entry in entries:
        found.add("hosts", asset.id, entry=entry, type=asset.type, pays=asset.pays,
                  max_severity=asset.severity)
    for repo in repos:
        found.repo(asset, repo)
    for code, entry in notes:
        found.note(code, asset.id, entry)


def deny(asset, found):
    """What the identifier of one asset out of scope takes away: whatever can be read."""
    is_code, wider = asset.type == "SOURCE_CODE", []
    names, rest = mentions(plain(asset.identifier), wider)
    if asset.type in NAME_TYPES:
        names = [n for n in names if n[0]]  # com.acme.app is a host only behind https://
    for _, host, path in names:
        repo, part = repo_of(host, path) if is_code or is_repo(host, path) else (None, False)
        if repo:
            found.repo(asset, repo)
        if part:
            wider.append(("repo-subpath", repo))
        if path and not (repo and is_code):  # repo_paths adds the paths of those
            found.add("paths", asset.id, verb="deny", host=host, path=path)
        elif not path:
            found.add("denied", asset.id, entry=host, why="table")
    for code, entry in wider:
        found.note(code, asset.id, entry)
    if not names or re.search(r"\w", rest):  # words are left that a person has to read
        found.other(asset, "type" if asset.type in NAME_TYPES else
                    "prose" if names else why_not(asset.identifier))


def read_instruction(asset, found):
    """What an instruction names: repos and, in a denied row, hosts."""
    ours, repos = names_in(found), {r["repo"] for r in found["repos"] if r["in"]}
    for _, host, path in mentions(plain(asset.instruction))[0]:
        repo = repo_of(host, path, organisation=False)[0] if is_repo(host, path) else None
        if repo and asset.allowed:
            found.note("exact-asset-named" if repo in repos else "repo-in-instruction",
                       asset.id, repo)
        elif asset.allowed:
            pass  # rules.py reads the text of assets in scope
        elif repo in repos or host in ours:
            found.note("exact-asset-named", asset.id, repo if repo in repos else host)
        elif repo:
            found.repo(asset, repo)
        elif any(covers(entry, host) for entry in ours):
            found.add("denied", asset.id, entry=host, why="instruction")
        else:
            found.note("host-in-instruction", asset.id, host)


def widen(found):
    """An excluded *.X takes X along, and X takes *.X, unless an asset in scope is in the way."""
    ours = names_in(found)
    for item in list(found["denied"]):
        entry = item["entry"]
        above, below = entry.removeprefix("*."), "*." + entry
        if entry.startswith("*.") and "." in above and above not in ours:
            found["denied"].append({**item, "entry": above, "why": "parent"})
        elif not (entry.startswith("*") or network(entry)
                  or any(covers(e, name, True) for name in ours for e in (entry, below))):
            found["denied"].append({**item, "entry": below, "why": "below"})


def repo_paths(found):
    """An excluded repo is an excluded path when its host is a target."""
    ours = names_in(found)
    for repo in found["repos"]:
        host, _, name = repo["repo"].partition("/")
        repo["host_is_target"] = any(covers(entry, host) for entry in ours)
        if repo["host_is_target"] and not repo["in"]:
            for path in (f"/{name}", f"/*/{name}"):
                found.add("paths", repo["asset"], verb="deny", host=host, path=path)


def excluded(entry, found):
    """True when an exclusion covers an entry in scope, so that it stays blocked."""
    host = host_of(entry)
    if any(covers(d["entry"], host, True) for d in found["denied"]):
        return True
    path = entry.removeprefix("https://" + host).lower() + "/"
    return host != entry and any(
        covers(p["host"], host, True)
        and fnmatchcase(path, p["path"].lower().removesuffix("/*") + "/*") for p in found["paths"])


def unique(items, key, rank):
    """One item for each key, the lowest by `rank` and then by asset, sorted by key."""
    kept = {}
    for item in sorted(items, key=lambda x: (rank(x), int(x["asset"]))):
        kept.setdefault(tuple(item[k] for k in key), item)
    return [kept[k] for k in sorted(kept)]


def generate(rows):
    """The hosts, paths and repos in the rows of `structured_scopes`. Whatever cannot become
    one of those is in `other` or `notes`: no row goes missing."""
    if not isinstance(rows, list):
        raise BadRow("the scope table is no list")
    table, found = [read(row) for row in rows], Found()
    for asset in table:
        if asset.allowed:
            allow(asset, found)
    whole = {h["entry"] for h in found["hosts"]}
    for host in list(found["hosts"]):
        if host["entry"].startswith("https://") and host_of(host["entry"]) in whole:
            found["hosts"].remove(host)
            found.note("path-in-whole-host", host["asset"], host["entry"])
    for asset in table:
        if not asset.allowed:
            deny(asset, found)
    for asset in table:
        read_instruction(asset, found)
    widen(found)
    repo_paths(found)

    # Listed twice: the row that pays nothing speaks for the entry.
    found["hosts"] = unique(found["hosts"], ["entry"], lambda x: x["pays"])
    found["repos"] = unique(found["repos"], ["repo", "in"], lambda x: x["pays"])
    found["denied"] = unique(found["denied"], ["entry"], lambda x: REASONS.index(x["why"]))
    found["paths"] = unique(found["paths"], ["host", "path"], lambda x: 0)
    found["other"].sort(key=lambda x: int(x["asset"]))

    out = [r["repo"] for r in found["repos"] if not r["in"]]
    for host in found["hosts"]:
        if excluded(host["entry"], found):
            found.note("covered-by-exclusion", host["asset"], host["entry"])
    for repo in found["repos"]:
        if repo["in"] and any(fnmatchcase(repo["repo"], pattern) for pattern in out):
            found.note("covered-by-exclusion", repo["asset"], repo["repo"])
    seen = {item["asset"] for items in found.values() for item in items}
    for asset in table:
        if asset.type not in HOST_TYPES | NAME_TYPES | OTHER_TYPES:
            found.note("unknown-type", asset.id, asset.type)
        if asset.id not in seen:
            found.note("listed-twice", asset.id)
    found["notes"] = unique(found["notes"], ["code", "asset", "entry"], lambda x: 0)
    return {**found, "counts": dict(sorted(Counter(asset.type for asset in table).items()))}


# --- the three files ------------------------------------------------------------------
# Every part is matched again here, since a merged list has other sources too.

HEADER = "# Generated by sync-program for {}. Changes here are overwritten."


def fit(value, pattern):
    if not (isinstance(value, str) and re.fullmatch(pattern, value)):
        raise ValueError("part of a generated line is not what its file can hold")
    return value


def comment(item, *more):
    """Where a line comes from: a row of the table or a line of the policy. A line without
    either is the user's own."""
    if item.get("asset") is not None:
        return "  # " + " ".join(["asset", fit(item["asset"], "[0-9]{1,20}"), *more])
    if item.get("source") is not None:
        source = fit(item["source"], r"[a-z_]{1,40}(:[A-Za-z0-9_-]{1,40})?")
        return f"  # policy {source} {fit(str(item.get('line')), '[0-9]{1,9}')}"
    return ""


def document(lines, handle):
    if handle is not None:
        lines = [HEADER.format(fit(handle, "[A-Za-z0-9_-]{1,64}")), *lines]
    return "".join(line + "\n" for line in lines)


def scope_lines(result, handle=None):
    """The text of scope.txt. With a handle, the header comes first; so in the other two."""
    host = rf"(?:{NAME}|[0-9.]+(?:/[0-9]{{1,2}})?)"
    lines = [fit(h["entry"], rf"{host}|https://{host}{PATH}")
             + comment(h, fit(h["type"], "[A-Z_]{1,40}"), h["max_severity"] or "-",
                       "pays" if h["pays"] else "no-bounty")
             for h in result["hosts"]]
    lines += ["!" + fit(d["entry"], host) + comment(d) for d in result["denied"]]
    return document(lines, handle)


def path_lines(result, handle=None):
    """The text of paths.txt."""
    return document([
        f"{fit(p['verb'], 'deny|unclear')} {fit(p['host'], rf'{NAME}|[0-9.]+')}"
        f" {fit(p['path'], rf'(?!(?:/[*]+)+\Z){PATH}')}{comment(p)}"
        for p in result["paths"]], handle)


def repo_lines(result, handle=None):
    """The text of repos.txt."""
    return document([
        f"{'in' if r['in'] else 'out'} {fit(r['repo'], rf'[a-z0-9.-]+(/{REPO_PART})+(/[*])?')}"
        f" {'pays' if r['pays'] else 'no-bounty'}"
        f" {'target-host' if r['host_is_target'] else 'other-host'}{comment(r)}"
        for r in result["repos"]], handle)
