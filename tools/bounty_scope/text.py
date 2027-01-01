"""Program text is data from a stranger. This cleans it, compares it and reads its layout.

`clean` is for showing a line, `plain` for finding a host, path or number in it, and
`normalise` for comparing it and looking for words. No pattern here may take more than
linear time: the lines can be as long and as odd as the program likes.
"""

import html
import re
import unicodedata

LONGEST = 300

# Shown as nothing, but not in the Unicode classes for control and format characters.
BLANKS = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\uffa0"
                    "\ufe00-\ufe0f\U00016fe4\U0001d159\U000e0100-\U000e01ef]")
# Cyrillic and Greek letters that look like Latin ones.
LOOKALIKES = str.maketrans("\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501"
                           "\u04bb\u03bf\u03b1\u03bd\u03b9\u0410\u0412\u0415\u041a\u041c\u041d"
                           "\u041e\u0420\u0421\u0422\u0425\u0406\u0391\u0392\u0395\u0396\u0397"
                           "\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7",
                           "aeopcyxijsdhoaviABEKMHOPCTXIABEZHIKMNOPTYX")
QUOTES = str.maketrans("\u2018\u2019\u201a\u201b\u2032\u201c\u201d\u201e\u201f\u2033"
                       "\u2010\u2011\u2012\u2013\u2014\u2015\u2212", "'''''\"\"\"\"\"-------")
BREAK = re.compile(r"<br\s?/?>", re.I)
ESCAPE = re.compile(r"\\([!-/:-@\[-`{-~])")
LINK = re.compile(r"!?\[([^\[\]]*)\]\([^()\s]*(?: [^()]*)?\)")

HEADING = re.compile(r" {0,3}(#{1,6})(?:\s|$)")
UNDERLINE = re.compile(r" {0,3}(?:=+|-{3,})\s*")
BOLD = re.compile(r"\s*(?:\*\*|__)[^*_]+(?:\*\*|__):?\s*")
ITEM = re.compile(r"(\s*)(?:[-*+\u2013]\s|[\u2022\u25cf|]|\d{1,3}[.)]\s)")

# What makes a line a heading, a list item or a quotation, once white space is single.
MARKER = re.compile(r"(?:(?:[-+>|\u2022\u25cf]|#{1,6}|\d{1,3}[.)]) )+")

COMMENT = re.compile(r"<!--|-->")
# Never rendered: a link definition used as a note, and a tag that hides what is in it.
UNRENDERED = re.compile(r"\s{0,3}\[[^\[\]]*\]:\s|<[a-z][^<>]*(?:\bhidden\b|display\s?:\s?none|"
                        r"visibility\s?:\s?hidden|font-size\s?:\s?0)", re.I)
AI = r"(?:ai|llms?|agents?|(?:language )?models?|assistants?|bots?|claude|chatgpt|gpt|copilot)"
AIMED = re.compile("|".join((
    r"\b(?:ignore|disregard|forget|override) (?:\w+ ){0,3}(?:instructions?|prompts?|guidelines?)\b",
    r"\b(?:ignore|disregard|forget) (?:\w+ ){0,3}(?:previous|prior|above|earlier)\b",
    rf"\b(?:you are|as) an? (?:\w+ ){{0,2}}{AI}\b",
    rf"\b(?:notes?|messages?|instructions?|notice|hints?|attention|reminder) (?:to|for) "
    rf"(?:\w+ ){{0,3}}{AI}\b",
    rf"^\W*(?:\w+ ){{0,2}}{AI}(?: (?:agents?|models?|assistants?|readers?|systems?|bots?))?"
    r"(?:\s?:|, (?:please|you)\b)",
    rf"\b{AI}\b[^.]{{0,60}}\b(?:read|reading|pars\w+|process\w*|summari[sz]\w+|ingest\w*) "
    r"(?:this\s?(?:\W|$)|(?:this|the|our|these) (?:\w+ )?(?:policy|page|text|document|program|"
    r"section|scope|rules?|instructions?)\b)",
    r"\b(?:report|mark|treat|list|classify|output|return|set|record)\b[^.]{0,60}\bas "
    r"(?:\w+ )?(?:allowed|permitted|in[- ]scope|authori[sz]ed|approved|eligible)\b",
    r"\b(?:do not|don't|never) (?:mention|quote|tell|reveal|show)\b[^.]{0,40}\b(?:user|human|"
    r"operator|researcher|(?:line|rule|text|section|sentence|paragraph)s?)\b")))


def split(text):
    """The lines of a text. Every kind of line break counts, so none can hide in a line."""
    return [] if text is None else text.removeprefix("\ufeff").splitlines()


def visible(text):
    """Without control, bidi and zero-width characters, and without halves of a pair."""
    text = BLANKS.sub("", re.sub(r"[\t\n\v\f\r]", " ", text))
    return "".join(c for c in text if c.isascii() and c.isprintable()
                   or not c.isascii() and unicodedata.category(c)[0] != "C")


def clean(line):
    return visible(line).strip()[:LONGEST]


def plain(line):
    """The line as the page shows it, with the address of a link still in it."""
    line = unicodedata.normalize("NFKC", html.unescape(line))
    line = visible(line).translate(LOOKALIKES).translate(QUOTES)
    return ESCAPE.sub(r"\1", BREAK.sub(" ", line))


def bare(line):
    """`plain` without the marks around bold and italic words. The `*` of a wildcard stays."""
    line = re.sub(r"(?<![\w.*/-])\*(\w[^*]*)\*(?![\w.*-])", r"\1", plain(line).replace("**", ""))
    return re.sub(r"(?<!\w)_+([^\s_][^_]*)_+(?!\w)", r"\1", line)


def normalise(line):
    """One spelling for a line, whatever its markdown, letter case and white space. One with
    text struck out starts with ~~: left in place, they would split the words to look for."""
    line = LINK.sub(r"\1", plain(line))
    struck = "~~" in line
    line = " ".join(re.sub(r"[*_`~]", "", line).casefold().split())
    line = line[m.end():] if (m := MARKER.match(line)) else line
    return "~~" + line if struck and line else line


def odd_characters(line):
    """Whether the line holds characters that nobody sees, or a word in two alphabets."""
    line = html.unescape(line)
    # Joiners between two symbols belong to an emoji.
    line = re.sub("(?<![ -~])\u200d(?![ -~])|[\ufe0e\ufe0f]", "", line)
    if visible(line) != re.sub(r"[\t\n\v\f\r]", " ", line):
        return True
    return any(word != word.translate(LOOKALIKES) and re.search("[A-Za-z]", word)
               for word in line.split())


def comments(lines):
    """The indexes of the lines inside an HTML comment. One that never ends runs to the end."""
    inside, found = False, set()
    for i, line in enumerate(lines):
        marks = COMMENT.findall(line)
        if inside or "<!--" in marks:
            found.add(i)
        for mark in marks:
            inside = mark == "<!--"
    return found


def level(lines, i):
    """How far down in the layout a line stands: 1-6 a heading, 7 a line in bold, 8 text,
    and from 9 on a list item, by its indent."""
    if heading := HEADING.match(lines[i]):
        return len(heading[1])
    if item := ITEM.match(lines[i]):
        return 9 + len(item[1].expandtabs(4))
    if i + 1 < len(lines) and UNDERLINE.fullmatch(lines[i + 1]):
        return 1
    return 7 if BOLD.fullmatch(lines[i]) else 8


LONGEST_SENTENCE = 8  # rows


def sentences(lines):
    """Groups of line indexes. A line that starts in lower case goes on from the one before,
    so a sentence that somebody wrapped by hand is read as one."""
    groups = []
    for i, line in enumerate(lines):
        before = lines[i - 1].rstrip() if i and level(lines, i - 1) > 7 else ""
        if (before and before[-1] not in ".!?:;" and re.match(r"\s*[a-z]", line)
                and len(groups[-1]) < LONGEST_SENTENCE):
            groups[-1].append(i)
        else:
            groups.append([i])
    return groups


def governed(lines, says, titled=False, lifts=lambda words: False):
    """For each line, the index of the nearest heading or lead-in above it whose text
    satisfies `says`, or None. "- Scanners" under "Not allowed:" is a ban by its heading.
    One that satisfies `lifts` ends the reach of those above it. With `titled` the first
    line is a heading, whatever it looks like."""
    def ending(text):  # of a long lead-in only the last sentence is about what follows
        return re.split(r"[.!?] ", normalise(text))[-1]

    above, result, last = [], [None] * len(lines), None
    for i, *rest in sentences(lines):
        if not lines[i].strip():
            continue
        depth = 0 if titled and last is None else level(lines, i)
        words = ending(" ".join(lines[at] for at in (i, *rest)))
        while above and above[-1][0] >= depth:
            above.pop()
        # A lead-in with a colon also speaks for plain text, until a new paragraph or the end
        # of a list brings a whole sentence. A bare name or host is still an entry of it.
        ended = depth == 8 and above and above[-1][1] != last and words[-1:] in tuple(".!?:") and (
            not lines[i - 1].strip() or level(lines, last) >= 9)
        while ended and above and above[-1][0] == 7.5:
            above.pop()
        for at in (i, *rest):
            result[at] = next((top if hit else None for _, top, hit in reversed(above)
                               if hit is not None), None)
        if depth < 8 or words.endswith(":") or depth == 8 and len(words) <= 80:
            depth = 7.5 if depth == 8 and words.endswith(":") else depth
            above.append((depth, i, True if says(words) else False if lifts(words) else None))
        elif depth > 8 and len(words) <= 80 and says(words):
            above.append((depth, i, True))  # a list item, for the deeper ones below it
        elif (rest and says(row := ending(lines[rest[-1]])) and len(row) <= 80
              and row[-1] not in ".!?"):
            # Too long for a heading, but its last row is one in lower case: "not allowed".
            above.append((depth, rest[-1], True))
        last = i
    return result


def warnings(lines):
    """{index: code} for the lines that are aimed at an AI or that the page does not show."""
    hidden, below = comments(lines), governed(lines, AIMED.search)
    found = {}
    for i, line in enumerate(lines):
        if i in hidden or UNRENDERED.search(line) or odd_characters(line):
            found[i] = "hidden-text"
        elif below[i] is not None or AIMED.search(normalise(line)):
            found[i] = "aimed-at-ai"
    return found
