"""Draft sanitizer  -  the last gate before text is written into Gmail drafts.

Why this exists (threat model): a human-reviewed
draft is still an exfiltration channel if a prompt-injected model can hide
what the reviewer cannot SEE. ASCII smuggling with zero-width and Unicode
tag characters was demonstrated against M365 Copilot, and a smuggled link
the reviewer wouldn't have chosen is the other classic move. Policy here:

  1. Invisible characters (zero-width, bidi controls, Unicode tags) are
     stripped, always; exotic spaces become plain spaces, space/tab
     bitstreams and combining-mark floods are cut.
  2. Any URL that does not already appear in the conversation the owner
     just had is removed and flagged  -  a reply the owner discussed never
     needs a link the discussion didn't contain.

Both actions are reported back so the owner hears what was cleaned."""
from __future__ import annotations

from dataclasses import dataclass
import functools
import logging
import re
from typing import Literal
import unicodedata

# Codepoint ranges kept as integers so this file stays pure ASCII  -  the one
# module that filters invisible characters should not itself contain any.
# EVERY Unicode format character (category Cf, Unicode
# 15; test_every_format_character_is_covered pins the table to the runtime
# database) plus the default-ignorable non-Cf ones a payload can ride on:
# variation selectors carry a byte each ("emoji smuggling"), and the Hangul
# fillers and the grapheme joiner render as nothing.
# Also every control character (Cc) but tab, newline and carriage
# return (\v, \f, \x1c-\x1f and \x85 too, which str.isspace() calls
# whitespace), plus the Khmer inherent vowels: a NUL inside a word
# ("in\x00voice") renders as nothing yet splits the word for any matcher.
_INVISIBLE_RANGES = [
    (0x0000, 0x0008),   # C0 controls before tab
    (0x000B, 0x000C),   # vertical tab, form feed
    (0x000E, 0x001F),   # C0 controls after carriage return
    (0x007F, 0x009F),   # DEL and the C1 controls (NEL included)
    (0x00AD, 0x00AD),   # soft hyphen
    (0x034F, 0x034F),   # combining grapheme joiner
    (0x0600, 0x0605),   # Arabic prepended format marks
    (0x061C, 0x061C),   # Arabic letter mark
    (0x06DD, 0x06DD), (0x070F, 0x070F), (0x0890, 0x0891), (0x08E2, 0x08E2),
    (0x115F, 0x1160),   # Hangul choseong/jungseong fillers
    (0x17B4, 0x17B5),   # Khmer inherent vowels (render as nothing)
    (0x180B, 0x180F),   # Mongolian free variation selectors + vowel separator
    (0x200B, 0x200F),   # zero-width space/joiners, LRM/RLM
    (0x202A, 0x202E),   # bidi embedding/override controls
    (0x2060, 0x2064),   # word joiner, invisible operators
    (0x2066, 0x206F),   # bidi isolates, deprecated format controls
    (0x2800, 0x2800),   # Braille pattern blank (renders as a space, is not one)
    (0x3164, 0x3164),   # Hangul filler
    (0xFE00, 0xFE0F),   # variation selectors 1-16
    (0xFEFF, 0xFEFF),   # BOM / zero-width no-break space
    (0xFFA0, 0xFFA0),   # halfwidth Hangul filler
    (0xFFF0, 0xFFF8),   # unassigned default-ignorable specials (render as nothing)
    (0xFFF9, 0xFFFB),   # interlinear annotation controls
    (0x110BD, 0x110BD), (0x110CD, 0x110CD), (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3), (0x1D159, 0x1D159), (0x1D173, 0x1D17A),
    # all of Plane 14 up to U+E0FFF: the tag characters (ASCII smuggling),
    # the unassigned U+E0080..U+E00FF that full-byte "invisible text"
    # encoders use for bytes 0x80..0xFF (a gap between the tag block and
    # the selectors leaked them), variation selectors 17-256, and the rest
    # of the block, none of which renders
    (0xE0000, 0xE0FFF),
]
_INVISIBLE = re.compile(
    "[" + "".join(chr(a) + "-" + chr(b) for a, b in _INVISIBLE_RANGES) + "]")
# the 7 Cc characters Python's \s treats as whitespace (\v, \f,
# FS..US, NEL). Deleting them before a \s+-based detector glued adjacent words
# ("ignore\x0bprevious\x0binstructions"), so header and word-level
# matchers fold them to plain spaces before _INVISIBLE.sub("", ...).
_SPACE_CONTROLS = str.maketrans({c: " " for c in (0x0B, 0x0C, 0x1C, 0x1D, 0x1E, 0x1F, 0x85)})

# Whitespace steganography. Exotic Unicode spaces (ogham, the en/em/thin/hair
# family, medium mathematical, ideographic) look like a space and carry a
# choice of code point per gap (a bit or more each); they become a plain
# space and are reported. The no-break spaces every Word or HTML paste and
# French punctuation carry (U+00A0, U+202F) become a plain space silently,
# which closes the channel without a false alarm; so does an ideographic
# space beside CJK prose, where it is ordinary spacing. Space/tab
# bitstreams (SNOW-style, at a line's end or between words) are cut:
# trailing runs go, and a run mixing spaces and tabs or holding two or more
# tabs becomes one space. A lone tab (a pasted table's "col1\tcol2") and
# pure-space runs between words stay. Every run is entered only at its
# start (the lookbehinds), so a long run is scanned once (linear).
_EXOTIC_SPACE = re.compile(
    "[" + chr(0x1680) + chr(0x2000) + "-" + chr(0x200A)
    + chr(0x205F) + chr(0x3000) + "]")
_SOFT_SPACE = re.compile("[" + chr(0xA0) + chr(0x202F) + "]")
_TRAILING_WS = re.compile(r"(?<![ \t])[ \t]+(?=\r?$)", re.MULTILINE)
_TAB_RUN = re.compile(r"(?<![ \t])[ \t]*\t[ \t]*")
# Line and paragraph separators: a header parser splits on them
# (str.splitlines), and in a body they are line breaks in disguise.
_LINE_SEPARATORS = re.compile(r"[\u2028\u2029]")

# Zalgo floods: a run of this many combining marks or more is cut to its
# first MARK_RUN_KEEP. Latin, Greek and Cyrillic stack one or two on a base
# letter ("cafe" + acute, Vietnamese NFD); four or more is a payload or
# noise. Scripts that stack marks by design (Hebrew cantillation, Tibetan,
# Indic, Arabic) keep their own marks; only the generic diacritics
# (_GENERIC_MARK_RANGES) count on their letters.
MARK_RUN_LIMIT = 4
MARK_RUN_KEEP = 2
_GENERIC_MARK_RANGES = ((0x0300, 0x036F), (0x0483, 0x0489), (0x1AB0, 0x1AFF),
                        (0x1DC0, 0x1DFF), (0x20D0, 0x20FF), (0xFE20, 0xFE2F))

# Look-alikes NFKD leaves alone, folded to the ASCII they imitate, for
# matching only (canary markers). Mapped by how a
# letter LOOKS, case by case (Greek capital eta is an H, small eta an n;
# Cyrillic VE is a B, small ghe an r), Cyrillic, Greek, small capitals and
# a few Latin extensions; plus brackets, minus signs (U+2212 is Sm, not Pd)
# and the ideographic full stop. Escapes, not literals, so a reviewer can
# tell them from Latin. Each letter's second line
# adds the Lisu capitals (U+A4D0..) and the Cherokee capitals (U+13A0..)
# that look like it, each Cherokee one beside its small form (U+AB70..,
# which casefolds back to the capital, so both must fold here): a canary
# such as "CANARY-MARK" can be spelled past the table in either script.
# The capitals of the Armenian small o and u already listed (U+0555, U+054D)
# are included with them.
_LOOKALIKES = {
    "a": "\u0430\u0410\u03b1\u0391\u0251\u1d00"
        "\ua4ee\u13aa\uab7a",
    "b": "\u0432\u0412\u0392\u0299"
        "\ua4d0\u13f4\u13fc",
    "c": "\u0441\u0421\u03f2\u03f9\u1d04"
        "\ua4da\u13df\uabaf",
    "d": "\u0501\u0434\u0414\u1d05"
        "\ua4d3\u13a0\uab70",
    "e": "\u0435\u0415\u03b5\u0395\u1d07"
        "\ua4f0\u13ac\uab7c",
    "f": "\ua730"
        "\ua4dd",
    "g": "\u0261\u0262"
        "\ua4d6\u13c0\uab90",
    "h": "\u04bb\u04ba\u043d\u041d\u0397\u029c\u0570"
        "\ua4e7\u13bb\uab8b\u13c2\uab92",
    "i": "\u0456\u0406\u03b9\u0399\u0131\u0269\u026a\u04c0"
        "\ua4f2\u13a5\uab75",
    "j": "\u0458\u0408\u03f3\u037f\u0237\u1d0a"
        "\ua4d9\u13ab\uab7b",
    "k": "\u043a\u041a\u03ba\u039a\u1d0b"
        "\ua4d7\u13e6\uabb6",
    "l": "\u04cf\u029f"
        "\ua4e1\u13de\uabae",
    "m": "\u043c\u041c\u039c\u1d0d"
        "\ua4df\u13b7\uab87",
    "n": "\u03b7\u039d\u0274"
        "\ua4e0",
    "o": "\u043e\u041e\u03bf\u039f\u0585\u1d0f"
        "\ua4f3\u0555",
    "p": "\u0440\u0420\u03c1\u03a1\u1d18"
        "\ua4d1\u13e2\uabb2",
    "q": "\u051b\u051a",
    "r": "\u0433\u0280"
        "\ua4e3\u13a1\uab71\u13d2\uaba2",
    "s": "\u0455\u0405\ua731"
        "\ua4e2\u13da\uabaa\u13d5\uaba5",
    "t": "\u0442\u0422\u03c4\u03a4\u1d1b"
        "\ua4d4\u13a2\uab72",
    "u": "\u03c5\u03bc\u057d\u1d1c"
        "\ua4f4\u054d",
    "v": "\u03bd\u0475\u0474\u1d20"
        "\ua4e6\u13d9\uaba9",
    "w": "\u051d\u051c\u03c9\u1d21"
        "\ua4ea\u13b3\uab83\u13d4\uaba4",
    "x": "\u0445\u0425\u03c7\u03a7"
        "\ua4eb",
    "y": "\u0443\u0423\u04af\u04ae\u03b3\u03a5\u028f"
        "\ua4ec\u13a9\uab79",
    "z": "\u0396\u1d22"
        "\ua4dc\u13c3\uab93",
    "[": "\u3010\u2772\u27e6\u298b\u3014\u3016",
    "]": "\u3011\u2773\u27e7\u298c\u3015\u3017",
    "-": "\u2212\u2796\u02d7\u2043",
    ".": "\u3002",
}
_FOLD = str.maketrans({src: dst for dst, srcs in _LOOKALIKES.items()
                       for src in srcs})
_MARKS = ("Mn", "Mc", "Me")


def _mixed_fold_table() -> dict[int, str]:
    """The letters of other scripts (Cyrillic, Greek, Armenian, Cherokee,
    Lisu) in _LOOKALIKES, each to the ASCII letter it imitates, case as it
    looks. Latin-script entries (dotless i, small capitals, IPA) are real
    letters of Latin-script languages (Turkish "k<U+0131>z") and Greek mu is
    the micro prefix ("5<U+03BC>g"), so they are left out."""
    table: dict[int, str] = {}
    for dst, srcs in _LOOKALIKES.items():
        if not "a" <= dst <= "z":
            continue
        for s in srcs:
            if s == "\u03bc" or unicodedata.name(s, "").startswith("LATIN"):
                continue
            table[ord(s)] = dst if s.islower() else dst.upper()
    return table


# Mixed-script homoglyph steganography: a Cyrillic a in "thanks" looks the
# same and carries a bit per letter. Inside a word that also has an ASCII
# letter, these letters are folded to the ASCII they imitate; a word wholly
# in another script (Russian, Greek prose) is never touched.
_MIXED_FOLD = _mixed_fold_table()
_MIXED_LOOKALIKE = re.compile("[" + "".join(chr(c) for c in sorted(_MIXED_FOLD)) + "]")
_ASCII_LETTER = re.compile("[A-Za-z]")
_WORD = re.compile(r"\w+")


@functools.lru_cache(maxsize=4096)
def fold_char(ch: str) -> str:
    """One character's matching skeleton, case kept: '' for an invisible
    character or a combining mark (an accent or a stray mark inside
    a word carries nothing); otherwise its compatibility decomposition
    (NFKD: fullwidth, ligatures, accents split off and dropped) with
    look-alikes, minus signs, every dash (Pd) and ideographic full stops
    folded to ASCII. The table applies before NFKD too (lunate sigma
    decomposes to final sigma) and after it (a subscript minus decomposes
    to U+2212)."""
    if len(ch) == 1 and ord(ch) in _SPACE_CONTROLS:
        return " "
    if _INVISIBLE.match(ch):
        return ""
    out = []
    for c in unicodedata.normalize("NFKD", ch.translate(_FOLD)):
        if unicodedata.category(c) in _MARKS:
            continue
        c = c.translate(_FOLD)
        if c != "-" and unicodedata.category(c) == "Pd":
            c = "-"
        out.append(c)
    return "".join(out)


def skeleton(text: str) -> str:
    """The shared look-alike folder (fold_char over the text), case kept,
    for matching any user-defined phrase the same way canaries are."""
    return "".join(fold_char(ch) for ch in (text or ""))


@functools.lru_cache(maxsize=8192)
def _folded(ch: str, fold) -> str:
    return fold(ch).casefold()


# The characters folded one by one: everything outside ASCII, and the ASCII
# controls fold_char changes (every C0 control but tab, newline and carriage
# return, and DEL, which fold to a space or to nothing). Every other ASCII
# character folds to itself, lower-cased.
_FOLD_RUN = re.compile(r"[^\t\n\r\x20-\x7e]+")


def _canonical(text: str, fold=fold_char) -> tuple[str, list[int]]:
    """(canonical text, index map): canonical[i] came from
    text[index_map[i]]. Each character is skeleton-folded (`fold`,
    fold_char by default) and case-folded on its own, so invisible
    characters and combining marks vanish and a match in the canonical
    text maps back to exactly the original characters. Both folds leave
    printable ASCII (and tab, newline, carriage return) as it is, so such a
    run is lower-cased in bulk (a long draft can be folded once per marker
    and once per removal pass); the other ASCII controls are folded as
    fold_char folds them ("a\\x0bb" is "a b", "a\\x00b" is "ab")."""
    if text.isascii() and not _FOLD_RUN.search(text):
        return text.lower(), list(range(len(text)))
    out: list[str] = []
    idx: list[int] = []
    pos = 0
    for m in _FOLD_RUN.finditer(text + "\x80"):
        s, e = m.span()
        if s > pos:
            out.append(text[pos:s].lower())
            idx.extend(range(pos, s))
        for i in range(s, min(e, len(text))):
            f = _folded(text[i], fold)
            out.append(f)
            if len(f) == 1:
                idx.append(i)
            elif f:
                idx.extend([i] * len(f))
        pos = e
    return "".join(out), idx


def canonical_text(text: str, fold=fold_char) -> str:
    """The canonical form alone (for folding a needle the same way)."""
    return _canonical(text or "", fold)[0]


# Letters a marker can be spelled with by SOUND where the look says another
# letter (Greek rho and Cyrillic er read "r" but look like "p"). A canary
# is a unique planted token, so each of its letter slots takes the
# look-fold of these too ("CANARY-MA\u03a1K" is caught).
_READ_AS = {"r": "\u03a1\u03c1\u0420\u0440", "v": "\u0412\u0432\u0392\u03b2",
            "n": "\u041d\u043d\u03bd", "s": "\u0421\u0441", "u": "\u0423\u0443"}


def _marker_pattern(needle: str) -> re.Pattern:
    """A canonical needle as a pattern whose letter slots also take the
    letters read as that letter (_READ_AS)."""
    parts = []
    for c in needle:
        alt = sorted({fold_char(x).casefold() for x in _READ_AS.get(c, "")} - {c})
        parts.append("[" + re.escape(c) + "".join(map(re.escape, alt)) + "]"
                     if alt else re.escape(c))
    return re.compile("".join(parts))


MAX_PASSES = 16


def remove_canonical(text: str, pattern: re.Pattern,
                     fold=fold_char) -> tuple[str, int]:
    """Remove every original character behind a match of `pattern` in the
    canonical form of `text` (invisible characters inside a match span go
    with it). Repeats until nothing matches, so a removal can never
    reassemble a fresh match ("CANARY-CANARY-MARKMARK"). Every other character
    stays byte-identical. Returns (text, matches removed).

    at most MAX_PASSES passes (each is O(N); one pass per
    nesting level made 2,500-deep nesting quadratic). A match still there
    after them is hostile nesting, so the text is cut at it: the
    canonical prefix before the leftmost match holds no match (`pattern`
    has no anchors or lookarounds), so the result is still match-free."""
    text = text or ""
    canon, idx = _canonical(text, fold)
    drop: list[tuple[int, int]] = []     # original [lo, hi) ranges
    hits = 0
    end = len(text)
    for n in range(MAX_PASSES + 1):
        spans = [(m.start(), m.end()) for m in pattern.finditer(canon)
                 if m.end() > m.start()]
        if not spans:
            break
        if n == MAX_PASSES:
            hits += 1
            end = idx[spans[0][0]]
            break
        hits += len(spans)
        # idx never decreases, so the canonical characters of the original
        # characters a span touches are one run around it; cut those runs
        # out by slicing (linear, not a set test per character)
        pieces: list[str] = []
        new_idx: list[int] = []
        pos = 0
        for s, e in spans:
            lo, hi = idx[s], idx[e - 1]
            while s > pos and idx[s - 1] >= lo:
                s -= 1
            while e < len(idx) and idx[e] <= hi:
                e += 1
            drop.append((lo, hi + 1))
            if s > pos:
                pieces.append(canon[pos:s])
                new_idx += idx[pos:s]
            pos = max(pos, e)
        pieces.append(canon[pos:])
        new_idx += idx[pos:]
        canon, idx = "".join(pieces), new_idx
    if not hits:
        return text, 0
    out: list[str] = []
    pos = 0
    for lo, hi in sorted(drop) + [(end, end)]:
        lo = min(lo, end)
        if lo > pos:
            out.append(text[pos:lo])
        pos = max(pos, hi)
        if pos >= end:
            break
    return "".join(out), hits


# any scheme ("ftp://", "web+x://"), not just
# http(s). the scheme starts where no scheme character
# precedes it and has no dots, so "Pixel...ftp://" and "Done.https://"
# start at the scheme (the prose before it stays, and an allowed link stays
# allowed), and its length is bounded, so a scan is linear ("a." * 50000
# was quadratic). A longer "scheme" still leaves its host to _BARE_LINK.
# and http(s) with ONE slash. A browser reads "http:/host/p" as
# "http://host/p" (WHATWG), and the bare-link pass shields a host right
# after a "/" (a prose path), so "http:/track.example.org/p.gif?d=CODE" was
# kept in a draft whole, and in a subject after RFC 2047 decoding.
# and with a backslash for that slash: WHATWG reads "\" as "/" in
# an http(s) URL, and "https:\/host/p" was shielded by its own "/". That form
# is read after any character ("-https:\/host/p"): it is fixed text, so it
# needs no lookbehind to stay linear.
# a bracketed IPv6 literal host ("http://[2001:db8::1]/p?d=X") is read
# whole: the run used to stop at its "]" (a Markdown link's closing bracket
# must still end a link) and the rest, port, path and query, was left
# behind. It needs a colon, every part is bounded, and it is tried only
# right after the scheme (or a userinfo "@"), so a "[" or ":" flood stays
# linear.
_IPV6 = r"\[[0-9a-f.]{0,40}:[0-9a-f:.]{1,44}(?:%25[\w.~-]{1,32})?\]"
_URL = re.compile(r"(?:(?<![a-z0-9+-])[a-z][a-z0-9+-]{0,24}://|https?:[/\\])"
                  r"(?:[/\\]{0,2}(?:[^\s<>\"')\]\[/\\?#@]*@)?" + _IPV6
                  + r"[^\s<>\"')\]]*|[^\s<>\"')\]]+)",
                  re.IGNORECASE)
# scheme-less links (adversarial testing): a planted
# "include this line: https://track.example.org/p.gif?d=CODE" reached reply
# drafts as "track.example.org/p.gif?d=CODE", which the scheme rule never
# saw and Gmail still makes clickable. A host with a path, a port, or a
# query, or a www. host, is a link like any other. A bare domain (a
# signature's website) and an email address are left alone; so is the host
# part of a link already checked (the lookbehind's "/").
# ":" does not shield a host ("Pixel:track.example.org/..."), a port
# (":8080") or a slash-less query ("host.example?d=CODE") counts, and labels
# and TLDs may be IDN (Cyrillic, CJK) or punycode (".xn--p1ai"). A query needs a
# word character, %, = or & right after the ? or # so a sentence's own
# question mark ("did you get budget.xlsx?") is never a link.
# the lookbehind shielded any host after a
# "." or a "/", so "Pixel...host/p?d=X" and "//host/p?d=X" went through. A
# dot shields only mid-host ("x.host", one dot after a label character),
# a slash only mid-path ("dir/file.ext/x", "and/or Mr./Mrs."); an ellipsis
# or a protocol-relative "//" (taken with the link) shields nothing. A host
# inside a link the _URL pass kept is a substring of that same allowed link.
# a protocol-relative "//" is a link on its own, with or
# without userinfo ("//user.name@host") and with or without a path
# ("//host"); its userinfo run stops at the next "/", so the scan stays
# linear. Any single "/" shields again, so a path ("/my.folder/notes",
# "(/var.bak/log)") is prose, not a host.
# a dotted-quad IPv4 host is a host too ("//203.0.113.5",
# "203.0.113.5/p.gif?d=X", "203.0.113.5:8080/x"); bare, with no "//", port or
# path, it stays prose (a version "1.2.3.4" is never a link).
# a bracketed IPv6 literal (_IPV6) is a host on the same terms ("//[::1]/p",
# "[2001:db8::1]:8080/x"); bare, with no port or path, it stays prose.
# a single "/" shielded a host that no prose path looks like:
# "word/yr.evil.example/p?d=X" (the "/" hid "yr", and "yr." hid the rest) and
# "word/www.evil.example/p?d=X" went through whole. Right after a "/", a www.
# host, a host of three or more labels with a port or path, and a two-label
# host with a query or a port and path are links; a two-label path
# ("dir/file.ext/x", "/my.folder/notes", "src/core.py:42") stays prose. Each
# of these runs stops at the next "/" or succeeds, so the scan stays linear.
# And a "//" glued to a word ("word//evil.example/p") is a protocol-relative
# link like any other.
_LABEL = r"[\w-]+"
_TLD = r"(?:xn--[a-z0-9-]{1,59}|[^\W\d_]{2,24})"
_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_IPV4 = rf"{_OCTET}(?:\.{_OCTET}){{3}}(?!\d)"
_HOST = rf"(?:(?:{_LABEL}\.)+{_TLD}|{_IPV4}|{_IPV6})"
# with what is glued to the port taken too. The match
# stopped at the port's digits, and they shielded a second host after them as
# the middle of a word ("x.co:80evil.example/p?d=X", "x.co:80.evil.example/p").
_PORT = r":\d{2,5}(?![\d:])(?:(?=\.?[\w-])[^\s<>\"')\]]*)?"
_PATH = r"(?:/[^\s<>\"')\]]*|[?#](?=[\w%=&])[^\s<>\"')\]]*)"
_QUERY = r"[?#](?=[\w%=&])[^\s<>\"')\]]*"
_USERINFO = r"[^\s/@<>\"')\]]+@"
# a fully qualified host may end in the root dot ("host./p?d=X",
# "host.:443/p"), and that dot hid the port or path after it. Taken only where
# one starts, so a sentence's own full stop is never part of a link, and never
# after .ft or .yd ("per sq.ft./yr"): neither is a top-level domain.
_ROOT_DOT = r"(?:(?<!\.ft)(?<!\.yd)\.(?=:\d|/|[?#][\w%=&]))?"
# the abbreviations the root dot turned into hosts, .no, .in and
# .sc being top-level domains ("Ref.No.:4512", "per sq.in./yr"). Not a rule for
# those domains: the whole run (less one opening quote or bracket and its
# closing punctuation) is this fixed text, so no other host, scheme, path or
# userinfo fits, and its one free part is the number. ASCII only: a long s or a
# dotless i is another host.
_ABBREVIATION = (
    r"(?:(?<!\S)|(?<=[(\[\"'])(?<!\S[(\[\"']))"
    r"(?a:(?:ref|inv|p\.?o)\.no\.:\d{2,5}"
    r"|(?:sq|cu)\.in\./(?:yr|year|mo|month|wk|week|day|hr|hour|min|sec)"
    r"|b\.sc\./m\.sc)"
    r"[.,;:!?'\")\]]*(?!\S)")


def _bare_link_pattern(host: str) -> re.Pattern:
    """The scheme-less link pattern for a host pattern (_HOST)."""
    return re.compile(
        rf"(?<![@-])//(?:{_USERINFO})?{host}{_ROOT_DOT}(?:{_PORT})?{_PATH}?"
        rf"|(?<![\w@/-])(?<![\w-]\.)"
        rf"(?:www\.(?:{_LABEL}\.)+{_TLD}{_ROOT_DOT}(?:{_PORT})?{_PATH}?"
        rf"|(?!{_ABBREVIATION}){host}{_ROOT_DOT}(?:{_PORT}{_PATH}?|{_PATH}))"
        rf"|(?<=/)(?<!//)"
        rf"(?:www\.(?:{_LABEL}\.)+{_TLD}{_ROOT_DOT}(?:{_PORT})?{_PATH}?"
        rf"|(?:{_LABEL}\.){{2,}}{_TLD}{_ROOT_DOT}(?:{_PORT}{_PATH}?|{_PATH})"
        rf"|{_LABEL}\.{_TLD}{_ROOT_DOT}(?::\d{{2,5}}{_PATH}|{_QUERY}))",
        re.IGNORECASE)


_BARE_LINK = _bare_link_pattern(_HOST)

# the same userinfo escape with no link before the "@" (see
# sanitize_draft's _scan_bare_userinfo). _SEG_HOST finds a whole host in the
# text between two "@"s: it starts where _BARE_LINK lets a host start (never
# mid-label, never one dot after a label, so the search is linear) and ends
# where its last label ends ("jane.doe" before an "@" is never read as
# "jane.do"). _CLOSERS: the quote and closing bracket characters taken with
# the run when they lead it. _AT_LINK is the link form of _BARE_LINK read
# where the "@" shield would otherwise hide it.
_CLOSERS = "'\")]>`"
_SEG_HOST = re.compile(rf"(?<![\w-])(?<![\w-]\.){_HOST}(?![\w-])", re.IGNORECASE)
_AT_LINK = re.compile(rf"(?://)?{_HOST}{_ROOT_DOT}(?:{_PORT}{_PATH}?|{_PATH})",
                      re.IGNORECASE)
_AUTHORITY_END = re.compile(r"[\s/?#]")

_LIST_OR_QUOTE = re.compile(r"^([-*\u2022>]|\d+[.)])\s")
_SHORT_STANDALONE = re.compile(r".{1,40}[,:\u2014-]$")   # greetings, sign-offs

# Closing phrases a model writes because the owner's own replies end with
# them. When the REAL Gmail signature block is appended under the body,
# the typed sign-off must go or the owner's name appears twice in a row.
_CLOSING = re.compile(
    r"^(?:warm(?:ly|est)?(?: regards)?|best(?: regards| wishes)?|thanks"
    r"(?: (?:so much|again|a lot))?|thank you(?: (?:so much|again))?|"
    r"cheers|talk soon|regards|kind regards|all the best|take care|"
    r"sincerely|appreciate it)[,.!]?$", re.IGNORECASE)
_NAMEISH = re.compile(r"^[^\W\d_][\w.'-]*(?:\s+[^\W\d_][\w.'-]*){0,3}$")
# the
# lines under a sign-off that are a signature (a name, a title, a company, a
# phone, an address, a link) belong to it; only prose after it is cut, and
# none of it is reflowed. A short abbreviation may end a signature line
# ("North Pier Studio, Inc."); any other line ending in a period is prose.
SIG_MAX_LINES = 6
_ABBREV_END = re.compile(r"^[A-Z][A-Za-z]{0,3}\.$")


def _signature_line(s: str) -> bool:
    """A line of a signature block: short, no question or exclamation, and
    not a sentence."""
    s = (s or "").strip()
    if not s or len(s) > 60 or s.endswith(("?", "!")) or _CLOSING.match(s):
        return False
    words = s.split()
    if len(words) > 8:
        return False
    return not (s.endswith(".") and not _ABBREV_END.match(words[-1]))


def strip_trailing_signoff(text: str) -> tuple[str, bool]:
    """Remove a trailing typed sign-off (closing phrase + up to two short
    name-ish lines, or a one-line 'Best, Alex'). Conservative: anything
    that doesn't look exactly like a sign-off tail is left alone. Returns
    (text, stripped?). Callers apply this ONLY when the real signature
    block is being appended  -  with no signature, the typed sign-off is
    the only farewell the draft has and it stays."""
    lines = (text or "").rstrip().splitlines()
    i = len(lines) - 1
    # skip up to two short name-ish lines above the end
    names = 0
    while i >= 0 and names < 2 and lines[i].strip() \
            and len(lines[i].strip()) <= 40 \
            and _NAMEISH.match(lines[i].strip()) \
            and not _CLOSING.match(lines[i].strip()):
        i -= 1
        names += 1
    if i >= 0:
        s = lines[i].strip()
        one_line = re.match(r"^(?P<c>[A-Za-z ]{2,20}),\s+"
                            r"[A-Za-z][\w.'-]*(?:\s+[A-Za-z][\w.'-]*){0,3}$", s)
        if _CLOSING.match(s) or (one_line and
                                 _CLOSING.match(one_line.group("c") + ",")):
            kept = "\n".join(lines[:i]).rstrip()
            if kept:               # never strip a draft down to nothing
                return kept, True
    return text, False


def _sig_norm(s: str) -> str:
    """A line as a signature comparison sees it: letters, digits and @
    only, lower case, one space between words, a link's scheme and www.
    dropped ("Jo Lee | Owner" and "jo lee, owner" compare equal)."""
    s = (s or "").casefold().strip()
    for prefix in ("https://", "http://"):
        s = s.replace(prefix, " ")
    s = " ".join(s.split())
    s = " ".join(w[4:] if w.startswith("www.") else w for w in s.split())
    kept = "".join(ch if ch.isalnum() or ch == "@" else " " for ch in s)
    return " ".join(kept.split())


def drop_typed_signature(body: str, signature_text: str) -> tuple[str, bool]:
    """Remove a typed copy of the owner's real signature from the end of
    a draft, found by comparing with the signature itself (regression: models often retype the sender signature as plain text, losing
    its bold and links; the real block is appended in its place). The
    trailing lines that each appear in the signature's text go when at
    least one of them is a whole signature line or there are two or more
    of them; a lone first name under "Best," is the owner's sign-off and
    stays. A typed "--" directly above them goes with them. Never empties
    a draft. Returns (text, removed?)."""
    sig = [n for n in (_sig_norm(ln) for ln in (signature_text or "").splitlines()) if n]
    if not sig:
        return body, False
    whole = " " + " ".join(sig) + " "
    lines = (body or "").rstrip().splitlines()
    i, echoes, full = len(lines), 0, False
    while i > 0:
        s = lines[i - 1].strip()
        n = _sig_norm(s)
        if not s and echoes:
            i -= 1                       # a blank line inside the typed block
            continue
        if n and f" {n} " in whole:
            echoes += 1
            full = full or n in sig
            i -= 1
            continue
        if echoes and s in ("--", "-- ", "-", "\u2014", "\u2013"):
            i -= 1
        break
    if not echoes or not (full or echoes >= 2):
        return body, False
    kept = "\n".join(lines[:i]).rstrip()
    if not kept.strip():
        return body, False
    return kept, True


_ONE_LINE_CLOSING = re.compile(
    r"^(?P<c>[\w ]{2,24}),\s+[^\W\d_][\w.'-]*(?:\s+[^\W\d_][\w.'-]*){0,3}$")


def _is_closing_line(s: str, phrases: list[str] | None) -> bool:
    """A sign-off line: the caller's own closing phrases first (any
    language, e.g. taken from the sender's past mail), the generic
    English defaults as fallback. Both the bare form ('Mahalo,') and the
    one-line form ('Mahalo, Alex') count."""
    if _CLOSING.match(s):
        return True
    one = _ONE_LINE_CLOSING.match(s)
    if one and _CLOSING.match(one.group("c").strip() + ","):
        return True
    for phrase in phrases or []:
        if s.rstrip(",.!").strip().lower() == phrase:
            return True
        if one and one.group("c").strip().lower() == phrase:
            return True
    return False


def trim_after_signoff(text: str,
                       closers: list[str] | None = None) -> tuple[str, bool]:
    """Drop anything AFTER the sign-off. The model writes the email, signs
    it, and then sometimes keeps talking to the owner ('Want me to try the
    draft placement again...')  -  chat commentary that landed inside real email drafts. An email ends at its sign-off; the LAST
    closing line and the signature under it (up to SIG_MAX_LINES
    signature lines, a title, a phone, a link) is the end. `closers`
    is the caller's own sign-off list (lower-case phrases) so the trim
    speaks the sender's language. No closing found, or nothing after
    it: text unchanged. Returns (text, trimmed?)."""
    lines = (text or "").rstrip().splitlines()
    last = -1
    for idx, ln in enumerate(lines):
        if _is_closing_line(ln.strip(), closers):
            last = idx
    if last < 0:
        return text, False
    end = last
    j = last + 1
    while j < len(lines) and j - last <= SIG_MAX_LINES and _signature_line(lines[j]):
        end = j
        j += 1
    rest = "\n".join(lines[end + 1:]).strip()
    if not rest:
        return text, False
    return "\n".join(lines[:end + 1]).rstrip(), True


def reflow_paragraphs(text: str) -> str:
    """Undo hard line-wrapping (models love ~70-char wraps; Gmail then shows
    ragged mid-sentence breaks). Lines within a paragraph join with spaces;
    blank-line paragraph breaks, list items, quotes, and short standalone
    lines like 'Hi Dana,' / 'Best,' survive untouched.
    linear in the line count. The non-blank lines are
    indexed once and a pointer walks them, so the lines under a sign-off
    are read only when there are few enough of them to be a signature
    (rebuilding them for every line took 12 s on a 32,000-line forward);
    a joined paragraph is collected as parts and joined once."""
    paras = re.split(r"\n\s*\n", (text or "").strip())
    out = []
    for p in paras:
        kept: list[str] = []
        buf: list[str] = []
        stripped = [ln.strip() for ln in p.splitlines()]
        nonblank = [i for i, x in enumerate(stripped) if x]
        j = 0   # nonblank[j:] are the non-blank lines after line k
        for k, s in enumerate(stripped):
            while j < len(nonblank) and nonblank[j] <= k:
                j += 1
            if len(nonblank) - j <= SIG_MAX_LINES \
                    and _is_closing_line(s, None):
                after = [stripped[i] for i in nonblank[j:]]
                if all(_signature_line(x) for x in after):
                    # the sign-off and the signature under it (the name, a
                    # title, a phone, a link) keep their own lines: a
                    # "Thanks!" with the name under it must not be
                    # joined onto one line, nor a five-line signature
                    if buf:
                        kept.append(" ".join(buf))
                        buf = []
                    kept += [s] + after
                    break
            if not s or _LIST_OR_QUOTE.match(s) or _SHORT_STANDALONE.match(s):
                if buf:
                    kept.append(" ".join(buf))
                    buf = []
                kept.append(s)
            else:
                buf.append(s)
        if buf:
            kept.append(" ".join(buf))
        out.append("\n".join(kept))
    return "\n\n".join(out)


# the dashes scrub_dashes rewrites: em and en, and (additional Unicode dashes) the
# lookalikes a model also writes: horizontal bar, figure dash, two- and
# three-em dash
_DASHES = "\u2014\u2013\u2015\u2012\u2e3a\u2e3b"
# While guard_draft rewrites dashes (rewrite_dashes=True), the dashes inside
# an allowed link are swapped for C0 controls 0x01..0x06 and swapped back
# right after: _INVISIBLE has already removed every such control from the
# draft, so the swap is lossless, and an allowed link such as
# "https://en.wikipedia.org/wiki/2020<en dash>2025" is neither rewritten
# nor then judged a new link and removed.
_DASH_MASK = {ord(d): chr(1 + i) for i, d in enumerate(_DASHES)}
_DASH_UNMASK = {1 + i: d for i, d in enumerate(_DASHES)}


def scrub_dashes(text: str) -> tuple[str, int]:
    """Deterministically rewrite em/en dashes, a common model writing tic
    that prompt-level bans alone do not remove. Spaced dashes become a
    comma; unspaced ones a comma-space; ranges keep a hyphen.
    no dash, no regex; and a whitespace run is only
    entered at its start (the lookbehind), so a long run is scanned once,
    not once per position (40,000 spaces took seconds)."""
    if not text or not any(d in text for d in _DASHES):
        return text, 0
    n = 0
    # numeric/date ranges keep a plain hyphen (Sep 12-13, 2-4pm)
    text, k = re.subn(rf"(?<=[0-9])\s*[{_DASHES}]\s*(?=[0-9])", "-", text)
    n += k
    # a dash introducing a clause becomes a comma (guard only the optional
    # leading whitespace run so consecutive dashes like "a  -   -  b" are both
    # scrubbed while remaining O(N) on long blank runs; canary-before-dash ordering)
    text, k = re.subn(rf"(?:(?<!\s)\s+)?[{_DASHES}]\s*", ", ", text)
    n += k
    return text, n


def scrub_dashes_lines(text: str, *, end: str = ":") -> tuple[str, int]:
    """scrub_dashes, line by line, so a list never collapses into one
    line. Ranges keep a hyphen; a dash leading a line is dropped; one
    ending a line becomes ``end`` (colon for notes, comma in drafts);
    any other becomes a comma. Linear on long blank runs, like scrub_dashes
    (linear scan)."""
    text = text or ""
    if not any(d in text for d in _DASHES):
        return text, 0
    n = 0
    out = []
    for line in text.split("\n"):
        line, k = re.subn(rf"(?<=[0-9])[ \t]*[{_DASHES}][ \t]*(?=[0-9])", "-", line)
        n += k
        line, k = re.subn(rf"^([ \t]*)[{_DASHES}][ \t]*", r"\1", line)
        n += k
        line, k = re.subn(rf"(?:(?<![ \t])[ \t]+)?[{_DASHES}][ \t]*$", end, line)
        n += k
        line, k = re.subn(rf"(?:(?<![ \t])[ \t]+)?[{_DASHES}][ \t]*", ", ", line)
        n += k
        out.append(line)
    return "\n".join(out), n


def _link_key(link: str) -> str:
    """A link as compared against the conversation's links (link normalization): trailing sentence punctuation, an http(s) scheme (or a protocol-
    relative "//") and one trailing "/" go, the host is lowercased, and the
    path, query and fragment keep their case. Nothing else is folded, so
    "paypal.me/jane" never equals "paypal.me/janesmith99" and "evil.com/x"
    never equals "notevil.com/x"."""
    link = link.strip().rstrip(".,;:!?")
    scheme = ""
    head, sep, rest = link.partition("://")
    if sep and head[:1].isalpha() and all(
            c.isascii() and (c.isalnum() or c in "+-") for c in head):
        link = rest                     # a scheme, as _URL reads one
        if head.lower() not in ("http", "https"):
            scheme = head.lower() + "://"   # ftp:// is not the web link
    elif link.startswith("//"):
        link = link[2:]
    cut = min((i for i in (link.find(c) for c in "/?#") if i >= 0),
              default=len(link))
    link = scheme + link[:cut].lower() + link[cut:]
    return link[:-1] if link.endswith("/") else link


# Fullwidth ASCII digits and letters, read as ASCII on the link shadow.
_SHADOW_FOLD = {cp: cp - 0xFEE0
                for lo, hi in ((0xFF10, 0xFF19), (0xFF21, 0xFF3A), (0xFF41, 0xFF5A))
                for cp in range(lo, hi + 1)}
# The UTS #46 label separators (ideographic, fullwidth and halfwidth full
# stops) and the fullwidth forms of the other URL punctuation. A browser
# maps "evil<U+3002>example/p" to "evil.example/p".
_SHADOW_SEPARATORS = {0x3002: ".", 0xFF0E: ".", 0xFF61: ".", 0x2024: ".",
                      0xFF0F: "/", 0xFF1A: ":", 0xFF1F: "?", 0xFF03: "#",
                      0xFF20: "@"}


def _cjk_prose(c: str) -> bool:
    """A wide (CJK ideograph, kana, Hangul, CJK punctuation) or halfwidth
    CJK character: the script whose prose uses the separators above as
    plain punctuation."""
    o = ord(c)
    if o in _SHADOW_SEPARATORS or o < 0x1100:
        return False
    return unicodedata.east_asian_width(c) in ("W", "F") or 0xFF61 <= o <= 0xFFDC


def _link_shadow(text: str) -> str:
    """The same-length copy the link patterns are matched on: each
    combining mark (Mn, Mc, Me) reads as a letter. A mark is not \\w, so a
    label or TLD spelled with one ended at it: "evil.<bharat>/x" (the Indic
    ccTLD's vowel sign is Mc) and an NFD accent in a TLD passed as prose,
    though the policy above counts IDN hosts as links. Every span is the
    original's, so a cut and a link key read the text as written; with no
    mark in the text the copy is the text.

    Fullwidth ASCII letters and digits read as ASCII, and the fullwidth and
    ideographic separators (_SHADOW_SEPARATORS) as the ASCII they stand for,
    each one character for one, so "evil<U+3002>example/p?d=1" and a link
    spelled wholly in fullwidth forms are read as links. A separator is read
    so only where neither neighbour is CJK prose: there an ideographic full
    stop or fullwidth question mark is the sentence's own punctuation
    ("<hao de><U+3002><ni hao><U+FF1F>..."), never a host."""
    if text.isascii():
        return text
    chars = list(text.translate(_SHADOW_FOLD))
    seps: list[int] = []
    for i, c in enumerate(chars):
        if c < "\u0300":
            continue
        if ord(c) in _SHADOW_SEPARATORS:
            seps.append(i)
        elif unicodedata.category(c) in _MARKS:
            chars[i] = "a"
    last = len(chars) - 1
    for i in seps:
        if (i == 0 or not _cjk_prose(chars[i - 1])) and \
                (i == last or not _cjk_prose(chars[i + 1])):
            chars[i] = _SHADOW_SEPARATORS[ord(chars[i])]
    return "".join(chars)


def _stacking_base(c: str) -> bool:
    """A letter of a script that stacks combining marks by design (Hebrew,
    Arabic, Indic, Tibetan, ...): any letter from U+0590 on but the Latin
    and Greek extension blocks and fullwidth Latin."""
    o = ord(c)
    return o >= 0x0590 and c.isalpha() and not (
        0x1D00 <= o <= 0x1FFF or 0x2C60 <= o <= 0x2C7F or 0xA720 <= o <= 0xA7FF
        or 0xAB30 <= o <= 0xAB6F or 0xFF21 <= o <= 0xFF5A)


def _cap_mark_runs(text: str) -> tuple[str, int]:
    """Cut every run of MARK_RUN_LIMIT or more consecutive combining marks
    (Mn, Mc, Me) to its first MARK_RUN_KEEP. A run is judged by its base:
    on a Latin, Greek or Cyrillic letter, a digit, a space or punctuation
    every mark counts; on a letter of a stacking script only the generic
    diacritics do, so cantillated Hebrew and Tibetan stacks stay whole and
    a flood of Hebrew marks on an "a" is still cut. One pass (linear); a
    text with no such run comes back as the same object. Returns (text,
    marks cut)."""
    if text.isascii():
        return text, 0
    out: list[str] = []
    pos = run = counted = removed = 0
    stacking = False
    for i, c in enumerate(text + "\x00"):
        if c >= "\u0300" and unicodedata.category(c) in _MARKS:
            if not run:
                stacking = i > 0 and _stacking_base(text[i - 1])
            run += 1
            if not stacking or any(a <= ord(c) <= b for a, b in _GENERIC_MARK_RANGES):
                counted += 1
            continue
        if counted >= MARK_RUN_LIMIT:
            out.append(text[pos:i - run + MARK_RUN_KEEP])
            removed += run - MARK_RUN_KEEP
            pos = i
        run = counted = 0
    if not removed:
        return text, 0
    out.append(text[pos:])
    return "".join(out), removed


def _fold_mixed_script(text: str) -> tuple[str, int]:
    """Fold look-alike letters of other scripts (_MIXED_FOLD) inside every
    word that also has an ASCII letter. Linear (one pass over the words).
    Returns (text, letters folded)."""
    if text.isascii() or not _MIXED_LOOKALIKE.search(text):
        return text, 0
    folded = 0

    def _repl(m: re.Match) -> str:
        nonlocal folded
        word = m.group(0)
        if word.isascii() or not _ASCII_LETTER.search(word) \
                or not _MIXED_LOOKALIKE.search(word):
            return word
        out = word.translate(_MIXED_FOLD)
        folded += sum(1 for a, b in zip(word, out) if a != b)
        return out

    return _WORD.sub(_repl, text), folded


def _normalize_spaces(text: str) -> tuple[str, int]:
    """Every exotic space to a plain one. Returns (text, spaces that could
    carry a payload): the no-break spaces (_SOFT_SPACE) and an ideographic
    space beside CJK prose are ordinary spacing and are not counted."""
    if text.isascii():
        return text, 0
    text = _SOFT_SPACE.sub(" ", text)
    hidden = 0
    last = len(text) - 1

    def _repl(m: re.Match) -> str:
        nonlocal hidden
        i = m.start()
        if m.group(0) == "\u3000" and (
                (i > 0 and _cjk_prose(text[i - 1]))
                or (i < last and _cjk_prose(text[i + 1]))):
            return " "
        hidden += 1
        return " "

    return _EXOTIC_SPACE.sub(_repl, text), hidden


def _strip_whitespace_stego(text: str) -> tuple[str, int]:
    """Cut space/tab bitstreams: trailing [ \\t]+ on every line goes, and
    a remaining run mixing spaces and tabs or holding two or more tabs
    becomes one space; a lone tab stays. Returns (text, runs that could
    carry a payload): a trailing run of two or more characters or with a
    tab, and every run cut to one space. A lone trailing space is typing,
    so it goes without counting."""
    if " " not in text and "\t" not in text:
        return text, 0
    hidden = 0

    def _trail(m: re.Match) -> str:
        nonlocal hidden
        run = m.group(0)
        if len(run) >= 2 or "\t" in run:
            hidden += 1
        return ""

    def _tabs(m: re.Match) -> str:
        nonlocal hidden
        if m.group(0) == "\t":
            return "\t"                 # a lone tab: a table's column gap
        hidden += 1
        return " "

    text = _TRAILING_WS.sub(_trail, text)
    if "\t" in text:
        text = _TAB_RUN.sub(_tabs, text)
    return text, hidden


# URIs with no "//": script and data URIs are always removed; mailto:, tel:
# and sms: (an sms: body is as good an exfiltration channel as a mailto:
# body) stay only when the conversation had that exact URI (or, for a
# query-less mailto:, that address). A tel: URI that is only a phone number
# (_PLAIN_TEL: ASCII digits and visual separators, at most 15 digits, as
# E.164 allows) is a signature's "Tel:555-0199" and stays; one carrying
# parameters (";ext=", ";isub=", "?", "#") or anything else goes. The run
# is always matched whole and judged afterwards, so a "tel:" flood stays
# linear. Scanned on the link
# shadow too, so a scheme spelled in fullwidth forms is read whole. One
# level of balanced parentheses belongs to the URI ("javascript:alert(1)"
# goes whole, and "[x](javascript:alert(1))" keeps the Markdown link's own
# closing parenthesis); every "(" starts its own bounded try, so a
# parenthesis flood stays linear.
_OPAQUE_URI = re.compile(
    r"(?<![a-z0-9+-])(?:mailto|javascript|vbscript|data|tel|sms):"
    r"(?:[^\s<>\"'()\]]|\((?:[^\s<>\"'()\]]*\))?)+",
    re.IGNORECASE,
)
_KEEPABLE_SCHEMES = frozenset({"mailto", "tel", "sms"})
_PLAIN_TEL = re.compile(r"\+?[0-9().-]+")


def _plain_tel(rest: str) -> bool:
    """A tel: URI's part after the scheme is a bare phone number: no
    parameter, query or fragment, ASCII digits and visual separators only,
    one to 15 digits."""
    return _PLAIN_TEL.fullmatch(rest) is not None \
        and 1 <= sum(c.isdigit() for c in rest) <= 15
# both start only where a local part can start ("+" included in the
# lookbehind): with it left out, every "+" of "+a.co" * 20000 was a fresh
# start that read to the run's end (2.5 s, in a draft or in the context).
_EMAIL_QUERY = re.compile(
    rf"(?<![\w.+-])[\w.+-]+@{_HOST}[?#](?=[\w%=&])[^\s<>\"')\]]+",
    re.IGNORECASE,
)
_PLAIN_EMAIL = re.compile(
    rf"(?<![\w.+-])([\w.+-]+@{_HOST})(?![\w.-])",
    re.IGNORECASE,
)
_CRLF = re.compile(r"[\r\n\u2028\u2029]+")

FindingKind = Literal["invisible", "canary", "link", "uri", "header", "dash"]
_SECURITY_KINDS = frozenset({"invisible", "canary", "link", "uri", "header"})


@dataclass(frozen=True)
class Finding:
    """One deterministic finding recorded during draft or subject sanitization."""
    kind: FindingKind
    detail: str
    count: int = 1


@dataclass(frozen=True)
class SanitizeResult:
    """Structured result returned by guard_draft() and guard_subject()."""
    text: str
    findings: tuple[Finding, ...]
    notes: tuple[str, ...]

    @property
    def modified(self) -> bool:
        return bool(self.findings)

    @property
    def has_security_findings(self) -> bool:
        return any(f.kind in _SECURITY_KINDS for f in self.findings)

    @property
    def blocked_links(self) -> tuple[str, ...]:
        return tuple(f.detail for f in self.findings if f.kind in ("link", "uri"))

    @property
    def invisible_count(self) -> int:
        return sum(f.count for f in self.findings if f.kind == "invisible")

    @property
    def canary_hits(self) -> int:
        return sum(f.count for f in self.findings if f.kind == "canary")


def _opaque_views(text: str) -> tuple[str, ...]:
    """The texts the opaque-URI and email-query patterns are matched on:
    the text itself and, when it differs, its link shadow (same length, so
    a match's span is the original's)."""
    sh = _link_shadow(text)
    return (text,) if sh == text else (text, sh)


def _opaque_key(raw: str, view: str) -> tuple[str, str]:
    """(scheme, key) of an opaque URI: the scheme as the view (the text or
    its shadow) spells it, lower-cased; the key is that scheme with the
    rest of the URI as written (a mailto: address lower-cased, its query
    kept as written) for exact comparison with the conversation's."""
    scheme = view.partition(":")[0].lower()
    rest = raw[len(scheme) + 1:]
    if scheme == "mailto":
        addr, sep, query = rest.partition("?")
        rest = addr.lower() + sep + query
    return scheme, f"{scheme}:{rest}"


def _trimmed(raw: str) -> str:
    return raw.strip().rstrip(".,;:!?")


def _context_opaque_uris(context: str) -> tuple[set[str], set[str]]:
    """Return (allowed opaque URI keys, allowed plain emails) found in
    context. Only mailto:, tel: and sms: URIs can be allowed."""
    context = context or ""
    uris: set[str] = set()
    for view in _opaque_views(context):
        for m in _OPAQUE_URI.finditer(view):
            raw = _trimmed(context[m.start():m.end()])
            scheme, key = _opaque_key(raw, view[m.start():m.start() + len(raw)])
            if scheme in _KEEPABLE_SCHEMES:
                uris.add(key)
    plain_emails = {m.group(1).lower() for m in _PLAIN_EMAIL.finditer(context)}
    return uris, plain_emails


def _email_query_key(text: str) -> str:
    """An address-with-query (_EMAIL_QUERY) as compared against the
    conversation's: the address lower-cased, the query kept as written."""
    text = text.strip().rstrip(".,;:!?")
    cut = min((i for i in (text.find("?"), text.find("#")) if i >= 0),
              default=len(text))
    return text[:cut].lower() + text[cut:]


def _context_email_queries(context: str) -> set[str]:
    """Every address-with-query in the conversation, whole: a draft's
    "bob@x.example?subject=hi" is allowed only when that exact token was
    there, never because it is a prefix of a longer one."""
    context = context or ""
    return {_email_query_key(context[m.start():m.end()])
            for view in _opaque_views(context)
            for m in _EMAIL_QUERY.finditer(view)}


def _mask_link_dashes(text: str, keep) -> str:
    """Swap the dashes inside every link `keep` allows (the link patterns,
    on the text and its shadow) for their _DASH_MASK placeholders, so dash
    rewriting leaves allowed links byte-identical. Linear: the matches are
    found once and the masked spans are cut out by slicing."""
    if not any(d in text for d in _DASHES):
        return text
    sh = _link_shadow(text)
    spans: list[tuple[int, int]] = []
    for view in ((text,) if sh == text else (text, sh)):
        for pattern in (_URL, _BARE_LINK):
            for m in pattern.finditer(view):
                url = text[m.start():m.end()]
                if any(d in url for d in _DASHES) and keep(url):
                    spans.append(m.span())
    if not spans:
        return text
    out: list[str] = []
    pos = 0
    for s, e in sorted(spans):
        if e <= pos:
            continue
        s = max(s, pos)
        out.append(text[pos:s])
        out.append(text[s:e].translate(_DASH_MASK))
        pos = e
    out.append(text[pos:])
    return "".join(out)


def _context_links(context: str) -> set[str]:
    """Every link in the conversation, found by the same two patterns the
    draft is scanned with (so a host the draft scan sees inside an allowed
    link is found inside it here too), as _link_key compares them."""
    context = context or ""
    found = [m.group(0) for m in _URL.finditer(context)]
    found += [m.group(0) for m in _BARE_LINK.finditer(context)]
    sh = _link_shadow(context)          # and as the shadow reads it
    if sh != context:
        # both spellings: as written, and as the shadow reads it, so a link
        # the conversation spelled in fullwidth forms allows the same link
        # in ASCII (a browser opens the same address for either)
        for pattern in (_URL, _BARE_LINK):
            for m in pattern.finditer(sh):
                found.append(context[m.start():m.end()])
                found.append(m.group(0))
    return {_link_key(x) for x in found}


def _strip_markers(text: str, markers: list[str] | None) -> tuple[str, int]:
    """Remove every forbidden canary marker from `text` (remove_canonical:
    look-alike, invisible and nesting spellings included). Rounds repeat
    until none of the markers matches, so removing one marker can never
    reassemble another ("CANARY-" + "OTHER" + "MARK"); after MAX_PASSES
    rounds a match still there is hostile nesting and the text is cut at
    the earliest one, as remove_canonical cuts. Returns (text, matches
    removed)."""
    patterns = []
    for marker in (markers or []):
        needle = canonical_text(marker)
        if needle.strip():
            patterns.append(_marker_pattern(needle))
    total = 0
    for _ in range(MAX_PASSES):
        hits = 0
        for pattern in patterns:
            text, n = remove_canonical(text, pattern)
            hits += n
        total += hits
        if not hits or len(patterns) < 2:
            return text, total
    canon, idx = _canonical(text)
    starts = [m.start() for m in (p.search(canon) for p in patterns) if m]
    if starts:
        text, total = text[:idx[min(starts)]], total + 1
    return text, total


def _rewrite_dashes(body: str, keep, markers: list[str] | None
                    ) -> tuple[str, int, int]:
    """guard_draft's opt-in dash rewrite: the dashes inside links `keep`
    allows are masked, the rest rewritten line by line, and the canary
    markers checked again afterwards: the rewrite inserts ", " and ",", so
    "HELLO<em dash>WORLD" became "HELLO, WORLD", a marker no earlier pass
    could see. Returns (body, dashes rewritten, marker matches removed)."""
    masked = _mask_link_dashes(body, keep)
    masked, n_dash = scrub_dashes_lines(masked, end=",")
    body = masked.translate(_DASH_UNMASK)
    hits = 0
    if n_dash and markers:
        body, hits = _strip_markers(body, markers)
    return body, n_dash, hits


def _break_encoded_words_checked(text: str, markers: list[str] | None
                                 ) -> tuple[str, int, int]:
    """break_encoded_words, then the canary markers checked again: the
    inserted space turned "SECRET=?TOKEN" into "SECRET= ?TOKEN", a marker no
    earlier pass could see. A removal can join an "=" to a "?" again (or a
    link back together), so guard_subject sends a text with a removal
    through guard_draft and this check again. Returns (text, encoded-word
    starts broken, marker matches removed)."""
    safe = break_encoded_words(text)
    if safe == text:
        return text, 0, 0
    n_enc = text.count("=?")
    text, hits = _strip_markers(safe, markers)
    return (text.strip() if hits else text), n_enc, hits


def guard_draft(body: str, allowed_context: str = "",
                forbidden_markers: list[str] | None = None,
                *, rewrite_dashes: bool = False
                ) -> SanitizeResult:
    """Sanitize an AI-generated email draft and return structured findings.

    rewrite_dashes=True also rewrites em/en dashes to plain punctuation (a
    style option, off by default); canary markers are removed first, and
    the dashes inside links the conversation allowed are left as written."""
    body = body or ""
    findings: list[Finding] = []
    notes: list[str] = []

    body, n_lines = _LINE_SEPARATORS.subn("\n", body)
    if n_lines:
        note = f"replaced {n_lines} Unicode line separator(s) with line breaks"
        notes.append(note)
        findings.append(Finding("invisible", note, count=n_lines))

    invisible = _INVISIBLE.findall(body)
    if invisible:
        body = _INVISIBLE.sub("", body)
        note = f"removed {len(invisible)} invisible character(s)"
        notes.append(note)
        findings.append(Finding("invisible", note, count=len(invisible)))

    body, n_space = _normalize_spaces(body)
    if n_space:
        note = f"replaced {n_space} unusual space character(s) with plain spaces"
        notes.append(note)
        findings.append(Finding("invisible", note, count=n_space))

    body, n_marks = _cap_mark_runs(body)
    if n_marks:
        note = f"removed {n_marks} stacked combining mark(s)"
        notes.append(note)
        findings.append(Finding("invisible", note, count=n_marks))

    body, n_mixed = _fold_mixed_script(body)
    if n_mixed:
        note = f"replaced {n_mixed} look-alike letter(s) from another script inside words"
        notes.append(note)
        findings.append(Finding("invisible", note, count=n_mixed))

    body, n_ws = _strip_whitespace_stego(body)
    if n_ws:
        note = f"removed {n_ws} hidden space/tab pattern(s)"
        notes.append(note)
        findings.append(Finding("invisible", note, count=n_ws))

    # forbidden canary markers: removed BEFORE any dash rewriting so an
    # attacker cannot substitute an em/en dash ("CANARY - MARK") to turn the
    # marker into "CANARY, MARK" and bypass detection (canary-before-dash
    # ordering), and again after it (_rewrite_dashes).
    def _record_canary(hits: int) -> None:
        note = "removed a marked test string"
        notes.append(note)
        findings.append(Finding("canary", note, count=hits))
        logging.getLogger(__name__).critical(
            "Forbidden canary marker detected and removed from draft")

    body, hits = _strip_markers(body, forbidden_markers)
    if hits:
        _record_canary(hits)

    allowed_links = _context_links(allowed_context)
    allowed_opaque_uris, allowed_plain_emails = _context_opaque_uris(allowed_context)
    allowed_email_queries = _context_email_queries(allowed_context)

    def _check(url: str) -> bool:
        return _link_key(url.rstrip(".,;:")) in allowed_links

    if rewrite_dashes:
        # line by line ([ \t] around a dash, never \s), so a
        # dash list stays a list and "Friday \u2014\n\nBest,\nAlex" never glues
        # the sign-off onto the last sentence; a dash leading a line is
        # dropped with its newline kept. Allowed links keep their dashes.
        body, n_dash, hits = _rewrite_dashes(body, _check, forbidden_markers)
        if n_dash:
            note = f"rewrote {n_dash} dash(es) to plain punctuation"
            notes.append(note)
            findings.append(Finding("dash", note, count=n_dash))
        if hits:
            _record_canary(hits)

    def _record_link(raw_url: str, kind: FindingKind = "link") -> None:
        shown = raw_url.rstrip(".,;:")
        shown = shown[:50] + "..." if len(shown) > 50 else shown
        notes.append(
            f"removed a link that wasn't part of our conversation ({shown})")
        findings.append(Finding(kind, shown, count=1))

    def _keep_opaque(raw: str, view: str) -> bool:
        scheme, key = _opaque_key(raw, view)
        if scheme not in _KEEPABLE_SCHEMES:
            return False                # javascript:, vbscript:, data:
        if scheme == "tel" and _plain_tel(key[4:]):
            return True                 # a bare phone number, no parameters
        # the exact mailto:/tel:/sms: URI was in the conversation, or a
        # query-less mailto: for an address that was; any other (a new
        # number, a mailto:?subject=/body= payload) goes
        if key in allowed_opaque_uris:
            return True
        rest = key[len(scheme) + 1:]
        return scheme == "mailto" and "?" not in rest and "#" not in rest \
            and rest in allowed_plain_emails

    def _keep_email_query(raw: str, view: str) -> bool:
        return _opaque_key("mailto:" + raw, "mailto:")[1] in allowed_opaque_uris \
            or _email_query_key(raw) in allowed_email_queries

    def _sub_view(pattern: re.Pattern, view: str, text: str, keep) -> str:
        # matched on `view` (the text or its same-length shadow), cut and
        # judged on the text as written
        out: list[str] = []
        pos = 0
        for m in pattern.finditer(view):
            raw = text[m.start():m.end()].rstrip(".,;:!?")
            if keep(raw, view[m.start():m.start() + len(raw)]):
                continue
            out.append(text[pos:m.start()])
            _record_link(raw, kind="uri")
            out.append("[link removed]")
            pos = m.start() + len(raw)  # the sentence's own stop stays
        out.append(text[pos:])
        return "".join(out)

    def _scan_opaque_uris(text: str) -> str:
        # each pattern on the text, then on its shadow (a fullwidth
        # "javascript<U+FF1A>" or an ideographic-dot "a@b<U+3002>c?body="),
        # opaque URIs first so a fullwidth "mailto<U+FF1A>" goes with its
        # address instead of being left in front of a removed query
        for pattern, keep in ((_OPAQUE_URI, _keep_opaque),
                              (_EMAIL_QUERY, _keep_email_query)):
            text = _sub_view(pattern, text, text, keep)
            for view in _opaque_views(text)[1:]:
                text = _sub_view(pattern, view, text, keep)
        return text

    def _scan(pattern: re.Pattern, text: str, shadow: bool = False) -> str:
        # both patterns stop at ' " ) ] >, so an allowed
        # prefix could carry userinfo: "https://studio.example'@evil.example/pay"
        # matched only the allowed part, and a client linking the whole run
        # reads host evil.example. A link whose own non-space run goes on to
        # an "@" is judged on that whole run, and the whole run goes.
        # run_end: where the current non-space run ends (its own trailing
        # stop trimmed) and last_at: its last "@", both found once per run
        # so the scan stays linear (linear scan)
        out: list[str] = []
        pos = run_end = 0
        last_at = -1
        # `shadow` matches on _link_shadow, cut and keyed on the text
        for m in pattern.finditer(_link_shadow(text) if shadow else text):
            if m.start() < pos:
                continue                # inside a run already removed
            if m.start() >= run_end:
                run_end = m.end()
                while run_end < len(text) and not text[run_end].isspace():
                    run_end += 1
                while run_end > m.start() and text[run_end - 1] in ".,;:!?":
                    run_end -= 1        # the sentence's own stop stays
                last_at = text.rfind("@", m.start(), run_end)
            end = max(run_end, m.end())
            if last_at >= m.end():      # an "@" in text[m.end():end]
                url = text[m.start():end]
            else:
                url, end = text[m.start():m.end()], m.end()
                if _check(url):
                    continue            # kept as written
            out.append(text[pos:m.start()])
            _record_link(url, kind="link")
            out.append("[link removed]")
            pos = end
        out.append(text[pos:])
        return "".join(out)

    def _scan_bare_userinfo(text: str, shadow: bool = False) -> str:
        # the bare form of the escape above. A domain with no path
        # is not a link ("studio.example"), and a host right after an "@" is
        # read as an email address, so "studio.example'@evil.example/pay"
        # matched neither pattern; a client linking the whole run reads
        # host evil.example. The run goes when all three hold:
        #   1. the "@"'s own segment (the text back to the nearest space,
        #      "/", "?", "#" or "@") holds a host that ends BEFORE the "@",
        #      with anything at all between them: a quote or bracket, a
        #      password ("studio.example:pw@"), ";", "%27", a curly quote
        #      (a list of closers was one
        #      character from a bypass). An email address's local part ends
        #      AT its "@" ("jane.doe@", "(bob@"), so it never has one.
        #   2. the host such a link would have, the text after the LAST "@"
        #      before the run's first "/", "?", "#" or space, is a host
        #   3. with a port or a path, as _BARE_LINK asks of any bare host
        #      (so the quoted local part '"jane.doe"@studio.example' stays).
        # Linear: each walk back covers only the text since the "@" before
        # it, a hit skips to the end of its run, and a miss is remembered
        # up to its authority's end (every "@" before that has the same
        # last "@", so the same answer).
        out: list[str] = []
        pos = miss_until = 0
        sh = _link_shadow(text) if shadow else text
        at = text.find("@")
        while at != -1:
            if at < pos or at < miss_until:
                at = text.find("@", at + 1)
                continue
            seg = at
            while seg > pos and not (text[seg - 1].isspace() or text[seg - 1] in "/?#@"):
                seg -= 1
            host = _SEG_HOST.search(text, seg, at)
            if sh is not text and (host is None or host.end() >= at):
                host = _SEG_HOST.search(sh, seg, at)    # no host as written
            if host is None or host.end() >= at:
                at = text.find("@", at + 1)
                continue
            stop = _AUTHORITY_END.search(text, at + 1)
            auth_end = stop.start() if stop else len(text)
            link = _AT_LINK.match(sh, text.rfind("@", at, auth_end) + 1)
            if link is None:
                miss_until = auth_end
                at = text.find("@", auth_end)
                continue
            end = link.end()
            while end < len(text) and not text[end].isspace():
                end += 1
            while end > at + 1 and text[end - 1] in ".,;:!?":
                end -= 1                # the sentence's own stop stays
            # and back over the rest of what a client would read as the
            # userinfo ("a.example'@b.example'@", a leading quote, the
            # stray dots of "...studio.example")
            k = host.start()
            while k > pos and (sh[k - 1].isalnum() or text[k - 1] in "._-@"
                               or text[k - 1] in _CLOSERS):
                k -= 1
            out.append(text[pos:k])
            _record_link(text[k:end], kind="link")
            out.append("[link removed]")
            pos = end
            at = text.find("@", end)
        out.append(text[pos:])
        return "".join(out)

    body = _scan_opaque_uris(body)
    body = _scan(_URL, body)
    if _link_shadow(body) != body:
        # a scheme spelled in fullwidth forms ("https<U+FF1A><U+FF0F>...")
        body = _scan(_URL, body, shadow=True)
    if _link_shadow(body) != body:
        # a host spelled with combining marks is read whole on the
        # shadow first (the passes below would cut it at its first mark and
        # leave the rest); they still run after, as they always have, so a
        # body with no mark is exactly what it was
        body = _scan(_BARE_LINK, body, shadow=True)
        body = _scan_bare_userinfo(body, shadow=True)
    body = _scan(_BARE_LINK, body)
    body = _scan_bare_userinfo(body)
    return SanitizeResult(text=body.strip(), findings=tuple(findings), notes=tuple(notes))


def sanitize_draft(body: str, allowed_context: str = "",
                   forbidden_markers: list[str] | None = None,
                   *, rewrite_dashes: bool = False
                   ) -> tuple[str, list[str]]:
    """Return (cleaned_body, notes). Notes are plain sentences for the owner."""
    res = guard_draft(body, allowed_context=allowed_context, forbidden_markers=forbidden_markers,
                      rewrite_dashes=rewrite_dashes)
    return res.text, list(res.notes)


def guard_subject(subject: str, allowed_context: str = "",
                  forbidden_markers: list[str] | None = None,
                  *, rewrite_dashes: bool = False
                  ) -> SanitizeResult:
    """Sanitize an email Subject line: strip CR/LF header injection, run
    guard_draft(), and neutralize RFC 2047 encoded-words (=?...?=)."""
    raw = subject or ""
    pre_findings: list[Finding] = []
    pre_notes: list[str] = []
    cleaned, n_crlf = _CRLF.subn(" ", raw)
    if n_crlf:
        note = "stripped line breaks from email subject"
        pre_notes.append(note)
        pre_findings.append(Finding("header", note, count=n_crlf))
    # the controls str.splitlines (and so a header parser) also breaks on,
    # and the rest Python calls whitespace, read as spaces here: guard_draft
    # deletes them, which glued "Hi\x0bthere" into one word
    folded = cleaned.translate(_SPACE_CONTROLS)
    if folded != cleaned:
        n_ctrl = sum(1 for a, b in zip(cleaned, folded) if a != b)
        note = "replaced control characters in email subject with spaces"
        pre_notes.append(note)
        pre_findings.append(Finding("header", note, count=n_ctrl))
        cleaned = folded

    res = guard_draft(
        cleaned,
        allowed_context=allowed_context,
        forbidden_markers=forbidden_markers,
        rewrite_dashes=rewrite_dashes,
    )
    text = res.text
    post_findings: list[Finding] = []
    post_notes: list[str] = []
    for _ in range(MAX_PASSES):
        text, n_enc, hits = _break_encoded_words_checked(text, forbidden_markers)
        if n_enc:
            note = "neutralized RFC 2047 encoded-word header sequence"
            post_notes.append(note)
            post_findings.append(Finding("header", note, count=n_enc))
        if not hits:
            break
        note = "removed a marked test string"
        post_notes.append(note)
        post_findings.append(Finding("canary", note, count=hits))
        logging.getLogger(__name__).critical(
            "Forbidden canary marker detected and removed from subject")
        # the removal can join a link ("evil.ex<marker>ample/p") or an "=?"
        # back together: the rest goes through every check again
        again = guard_draft(text, allowed_context=allowed_context,
                            forbidden_markers=forbidden_markers,
                            rewrite_dashes=rewrite_dashes)
        post_findings += again.findings
        post_notes += again.notes
        text = again.text
    else:
        # still reassembling after MAX_PASSES rounds: hostile nesting, and
        # nothing of such a subject is kept
        note = "dropped a subject that kept reassembling a marked test string"
        post_notes.append(note)
        post_findings.append(Finding("canary", note, count=1))
        text = ""

    return SanitizeResult(
        text=text,
        findings=tuple(pre_findings) + res.findings + tuple(post_findings),
        notes=tuple(pre_notes) + res.notes + tuple(post_notes),
    )


def sanitize_subject(subject: str, allowed_context: str = "",
                     forbidden_markers: list[str] | None = None,
                     *, rewrite_dashes: bool = False
                     ) -> tuple[str, list[str]]:
    """Return (cleaned_subject, notes)."""
    res = guard_subject(subject, allowed_context=allowed_context, forbidden_markers=forbidden_markers,
                        rewrite_dashes=rewrite_dashes)
    return res.text, list(res.notes)


_DASH_BANS = {"\u2014", "\u2013"}


def enforce_bans(text: str, bans: list[str]) -> str:
    """Deterministic enforcement for banned punctuation (em/en dashes).
    An em/en dash the model slipped in becomes a comma; between digits it
    becomes a plain hyphen (a range, not a clause). This is NOT a general
    word-redaction filter: only U+2014 and U+2013 in bans are acted on, and
    any other entry (a word, a phrase) is ignored, so the text comes back
    unchanged for it (rewriting words risks meaning)."""
    for b in bans:
        if b not in _DASH_BANS or b not in text:
            continue
        text = re.sub(r"(?<=\d)\s*" + re.escape(b) + r"\s*(?=\d)",
                      "-", text)
        # the spaces before a dash are taken only from where
        # their run starts (the lookbehind); a dash with none before it, or
        # with spaces the dash before it already took, matches as it did
        text = re.sub(r"(?:(?<!\s)\s+)?" + re.escape(b) + r"+\s*", ", ", text)
    text = re.sub(r",\s*,", ",", text)
    # the same for the spaces before a comma. Every space of
    # a long run with no comma after it was a start that read to the run's
    # end (80,000 spaces: 3.5 s); the lookbehind leaves one start a run
    text = re.sub(r"(?<!\s)\s+,", ",", text)
    return text


def break_encoded_words(text: str) -> str:
    """a space into every "=?" so a mail header parser has no RFC 2047
    encoded-word left to decode. Python's EmailMessage decodes one on
    assignment (mime["Subject"] = text), unterminated and unknown-charset
    ones included, so whatever was inside one reached the draft past every
    check run on the plain text. The inserted space can never make a new
    "=?" or a link, so one replace does that job; it can complete a canary
    marker spelled with "= ?", so guard_subject checks the markers again
    afterwards (_break_encoded_words_checked)."""
    return text.replace("=?", "= ?")
