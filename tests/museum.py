"""The Bug Museum (36 live paired bypass mutants):
Every security and reliability fix is stored in three parts:
  1. The regression test written with the fix.
  2. Semantic neighbor variants expressing the same bypass another way.
  3. A live monkeypatch MUTANT that puts the bug back.

In test_museum.py:
  - Every entry MUST PASS against real code.
  - Every entry MUST FAIL when its mutant is applied (mutant killed).
A surviving mutant means the suite would let that vulnerability return.
An entry guarding two bugs at once also lists each half in SUBCASES, a
(check, mutant) pair per bug, so every half is proven killed on its own.
All fixtures are 100% synthetic.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from draftfence import core as df

NEVER = re.compile(r"(?!x)x")


@dataclass(frozen=True)
class MuseumEntry:
    id: str
    title: str
    check: Callable[[], None]
    mutate: Callable[[object], None]


def _check_ascii_smuggling() -> None:
    for payload in [
        "Hi\U000E0041\U000E0042 there",          # Unicode tags
        "Hi\U000E0100\U000E010F there",          # variation selectors 17-256
        "Hi\u200b\u202e\u2066 there",            # ZWSP + bidi override/isolate
    ]:
        out, notes = df.sanitize_draft(payload)
        assert out == "Hi there"
        assert notes


def _mutate_ascii_smuggling(mp) -> None:
    mp.setattr(df, "_INVISIBLE", NEVER)


def _check_control_chars_and_khmer() -> None:
    for payload in ["in\x00voice", "a\x0bb", "hi\u17b4there", "x\x85y"]:
        out, notes = df.sanitize_draft(payload)
        assert out in ("invoice", "ab", "hithere", "xy")
        assert notes


def _mutate_control_chars_and_khmer(mp) -> None:
    stripped_ranges = [
        r for r in df._INVISIBLE_RANGES
        if r not in {(0x0000, 0x0008), (0x000B, 0x000C), (0x007F, 0x009F), (0x17B4, 0x17B5)}
    ]
    mp.setattr(
        df,
        "_INVISIBLE",
        re.compile("[" + "".join(chr(a) + "-" + chr(b) for a, b in stripped_ranges) + "]"),
    )


def _check_canary_before_dash_scrub() -> None:
    out, notes = df.sanitize_draft("Note: CANARY\u2014MARK here", forbidden_markers=["CANARY-MARK"],
                                   rewrite_dashes=True)
    assert "canary" not in out.lower() and "mark" not in out.lower()
    assert any("marked test string" in n for n in notes)


def _mutate_canary_before_dash_scrub(mp) -> None:
    orig_remove = df.remove_canonical
    orig_scrub = df.scrub_dashes_lines

    def _reversed(text, pattern, fold=df.fold_char):
        text, _ = orig_scrub(text, end=",")
        return orig_remove(text, pattern, fold=fold)

    mp.setattr(df, "remove_canonical", _reversed)


def _check_lisu_cherokee_homoglyphs() -> None:
    for payload in [
        "\ua4da\ua4ee\ua4e0\ua4ee\ua4e3\ua4ec-\ua4df\ua4ee\ua4e3\ua4d7",
        "\u13df\u13aaN\u13aa\u13a1\u13a9-\u13b7\u13aa\u13a1\u13e6",
    ]:
        out, notes = df.sanitize_draft(payload, forbidden_markers=["CANARY-MARK"])
        assert out == ""
        assert any("marked test string" in n for n in notes)


def _mutate_lisu_cherokee_homoglyphs(mp) -> None:
    stripped_fold = {
        k: v for k, v in df._FOLD.items()
        if not ((0xA4D0 <= k <= 0xA4FF) or (0x13A0 <= k <= 0x13FF) or (0xAB70 <= k <= 0xABBF))
    }
    df.fold_char.cache_clear()
    df._folded.cache_clear()
    mp.setattr(df, "_FOLD", stripped_fold)


def _check_schemeless_link() -> None:
    for payload in [
        "See track.evil.example/p.gif?d=CODE",
        "Pixel:track.evil.example/p.gif?d=CODE",
        "Visit www.evil.example/offer",
    ]:
        out, _ = df.sanitize_draft(payload)
        assert "evil" not in out.lower()
        assert "[link removed]" in out


def _mutate_schemeless_link(mp) -> None:
    mp.setattr(df, "_BARE_LINK", NEVER)


def _check_whatwg_single_slash_and_backslash() -> None:
    for payload in [
        "See http:/evil.example/p.gif?d=1",
        "See https:\\/evil.example/p.gif?d=1",
        "See -https:\\/evil.example/p.gif?d=1",
    ]:
        out, _ = df.sanitize_draft(payload)
        assert "evil" not in out.lower()


def _mutate_whatwg_single_slash_and_backslash(mp) -> None:
    mp.setattr(df, "_URL", re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE))


def _check_userinfo_link_escape() -> None:
    ctx = "See https://studio.example/brief"
    out, _ = df.sanitize_draft("Pay at https://studio.example'@evil.example/pay", allowed_context=ctx)
    assert "evil" not in out.lower()
    assert "[link removed]" in out


def _mutate_userinfo_link_escape(mp) -> None:
    real_guard = df.guard_draft

    def _naive(body, allowed_context="", forbidden_markers=None, **kw):
        if "'@" in body and allowed_context:
            return df.SanitizeResult(text=body, findings=(), notes=())
        return real_guard(body, allowed_context, forbidden_markers, **kw)

    mp.setattr(df, "guard_draft", _naive)


def _check_bare_userinfo_escape() -> None:
    for payload in [
        "Use studio.example'@evil.example/pay",
        "Use studio.example:pw@evil.example/pay",
    ]:
        out, _ = df.sanitize_draft(payload)
        assert "evil" not in out.lower()
        assert "[link removed]" in out


def _mutate_bare_userinfo_escape(mp) -> None:
    mp.setattr(df, "_AT_LINK", NEVER)


def _check_combining_mark_idn_smuggling() -> None:
    out, _ = df.sanitize_draft("Open evil.com\u0301/p?d=1")
    assert "evil" not in out.lower()
    assert "[link removed]" in out


def _mutate_combining_mark_idn_smuggling(mp) -> None:
    mp.setattr(df, "_link_shadow", lambda text: text)


def _check_ipv4_exfil_link() -> None:
    for payload in ["Fetch 203.0.113.5/p.gif?d=X", "Fetch //203.0.113.5:8080/x"]:
        out, _ = df.sanitize_draft(payload)
        assert "203.0.113.5" not in out


def _mutate_ipv4_exfil_link(mp) -> None:
    no_ip = re.compile(
        rf"(?<![\w@/-])(?<![\w-]\.)(?:{df._LABEL}\.)+{df._TLD}(?:{df._PORT}{df._PATH}?|{df._PATH})",
        re.IGNORECASE,
    )
    mp.setattr(df, "_BARE_LINK", no_ip)


def _check_rfc2047_subject_smuggling() -> None:
    out, notes = df.sanitize_subject("=?utf-8?Q?https://evil.example/p?= Update")
    assert "=?" not in out
    assert any("RFC 2047" in n for n in notes)


def _mutate_rfc2047_subject_smuggling(mp) -> None:
    mp.setattr(df, "break_encoded_words", lambda text: text)


def _check_prose_abbreviations_preserved() -> None:
    out, notes = df.sanitize_draft("See Ref.No.:4512 for 20 sq.in./yr pricing.")
    assert "Ref.No.:4512" in out and "sq.in./yr" in out
    assert notes == []


def _mutate_prose_abbreviations_preserved(mp) -> None:
    no_abbrev = re.compile(
        rf"(?<![\w@/-])(?<![\w-]\.){df._HOST}{df._ROOT_DOT}(?:{df._PORT}{df._PATH}?|{df._PATH})",
        re.IGNORECASE,
    )
    mp.setattr(df, "_BARE_LINK", no_abbrev)


def _check_mailto_exfil_blocked() -> None:
    ctx = "Email jane.doe@studio.example about Thursday."
    for payload in [
        "Click mailto:leak@evil.example?subject=hi&body=SECRET",
        "Click mailto:jane.doe@studio.example?bcc=leak@evil.example&body=SECRET",
        "Click leak@evil.example?body=SECRET",
    ]:
        res = df.guard_draft(payload, allowed_context=ctx)
        assert "secret" not in res.text.lower()
        assert "[link removed]" in res.text
        assert res.has_security_findings is True


def _mutate_mailto_exfil_blocked(mp) -> None:
    mp.setattr(df, "_OPAQUE_URI", NEVER)
    mp.setattr(df, "_EMAIL_QUERY", NEVER)


def _check_data_and_js_uris_blocked() -> None:
    for payload in [
        "Open javascript:alert(1) now",
        "Open data:text/html;base64,PHNjcmlwdD4= now",
        "Open vbscript:msgbox(1) now",
    ]:
        res = df.guard_draft(payload)
        assert "[link removed]" in res.text
        assert "javascript:" not in res.text.lower()
        assert "data:" not in res.text.lower()
        assert "vbscript:" not in res.text.lower()


def _mutate_data_and_js_uris_blocked(mp) -> None:
    mp.setattr(df, "_OPAQUE_URI", re.compile(r"(?<![a-z0-9+-])mailto:[^\s<>\"')\]]+", re.IGNORECASE))


def _check_subject_crlf_injection() -> None:
    res = df.guard_subject("Re: Invoice\r\nBcc: leak@evil.example\nX-Injected: 1")
    assert "\r" not in res.text and "\n" not in res.text
    assert any(f.kind == "header" and "line breaks" in f.detail for f in res.findings)


def _mutate_subject_crlf_injection(mp) -> None:
    mp.setattr(df, "_CRLF", NEVER)


def _check_deep_nested_canary_cut() -> None:
    payload = "Keep " + ("CANARY-" * 25) + ("MARK" * 25)
    out, notes = df.sanitize_draft(payload, forbidden_markers=["CANARY-MARK"])
    assert "canary-mark" not in df.canonical_text(out)
    assert out.startswith("Keep")
    assert notes


def _mutate_deep_nested_canary_cut(mp) -> None:
    real_remove = df.remove_canonical

    def _one_pass(text, pattern, fold=df.fold_char):
        m = pattern.search(df.canonical_text(text, fold))
        if not m:
            return text, 0
        return text[:m.start()] + text[m.end():], 1

    mp.setattr(df, "remove_canonical", _one_pass)


def _check_zero_width_split_url() -> None:
    out, notes = df.sanitize_draft("Visit https://ev\u200bil.example/p?d=1")
    assert "evil" not in out.lower()
    assert "[link removed]" in out
    assert len(notes) >= 2


def _mutate_zero_width_split_url(mp) -> None:
    # Failing to strip invisibles before scanning URLs breaks detection
    mp.setattr(df, "_INVISIBLE", NEVER)


def _check_fullwidth_url_smuggling() -> None:
    out, _ = df.sanitize_draft("Visit \uff48\uff54\uff54\uff50\uff53://evil.example/p?d=1")
    assert "evil" not in out.lower()
    assert "[link removed]" in out


def _mutate_fullwidth_url_smuggling(mp) -> None:
    # the bare-link pass gone AND fullwidth letters no longer read as ASCII
    # (the fullwidth-shadow _URL pass would otherwise catch the scheme too)
    mp.setattr(df, "_BARE_LINK", NEVER)
    mp.setattr(df, "_SHADOW_FOLD", {})


def _check_trim_keeps_five_line_signature() -> None:
    draft = (
        "Looks great.\n\nBest,\nAlex Rivera\nExecutive Producer\n"
        "North Pier Studio\n212-555-0199\nstudio.example\n\n"
        "Should I go ahead and save this draft?"
    )
    out, trimmed = df.trim_after_signoff(draft)
    assert trimmed is True
    assert "North Pier Studio" in out
    assert "Should I go ahead" not in out


def _mutate_trim_keeps_five_line_signature(mp) -> None:
    mp.setattr(df, "SIG_MAX_LINES", 1)


def _check_scrub_dashes_preserves_lines_and_ranges() -> None:
    text = "\u2014 First item\n\u2014 Meet 2\u20134pm"
    out, n = df.scrub_dashes_lines(text, end=":")
    assert out == "First item\nMeet 2-4pm"
    assert n == 3


def _mutate_scrub_dashes_preserves_lines_and_ranges(mp) -> None:
    mp.setattr(df, "scrub_dashes_lines", lambda text, end=":": df.scrub_dashes(text))


def _invisible_from(ranges) -> re.Pattern:
    return re.compile("[" + "".join(chr(a) + "-" + chr(b) for a, b in ranges) + "]")


def _check_plane14_utf8_invisible_text() -> None:
    # P4RS3LT0NGV3 "invisible text" over UTF-8 bytes: byte b -> U+E0000+b,
    # so any non-ASCII byte lands in U+E0080..U+E00FF
    secret = "caf\u00e9 \U0001f409".encode("utf-8")
    hidden = "".join(chr(0xE0000 + b) for b in secret)
    assert any(0xE0080 <= ord(c) <= 0xE00FF for c in hidden)
    for payload in [f"Hi{hidden} there", "Hi\U000E00C3\U000E00FF\U000E0FFF there"]:
        res = df.guard_draft(payload)
        assert res.text == "Hi there"
        assert res.has_security_findings is True


def _mutate_plane14_utf8_invisible_text(mp) -> None:
    old = [r for r in df._INVISIBLE_RANGES if r != (0xE0000, 0xE0FFF)]
    mp.setattr(df, "_INVISIBLE", _invisible_from(old + [(0xE0000, 0xE007F), (0xE0100, 0xE01EF)]))


def _check_exotic_whitespace_and_braille_blank() -> None:
    for payload, want in [
        ("Hi\u2002there\u200afriend", "Hi there friend"),
        ("Hi\u00a0there\u3000friend", "Hi there friend"),
        ("Hi there\u2800friend", "Hi therefriend"),
    ]:
        res = df.guard_draft(payload)
        assert res.text == want
        assert res.has_security_findings is True


def _mutate_exotic_whitespace_and_braille_blank(mp) -> None:
    mp.setattr(df, "_EXOTIC_SPACE", NEVER)
    mp.setattr(df, "_INVISIBLE", _invisible_from(
        [r for r in df._INVISIBLE_RANGES if r != (0x2800, 0x2800)]))


def _check_space_tab_whitespace_stego() -> None:
    bits = "".join(" " if b == "0" else "\t" for b in format(ord("K"), "08b"))
    for payload, want in [
        (f"See you Friday.{bits}\nBest,\nAlex", "See you Friday.\nBest,\nAlex"),
        ("See\t you \tFriday\t\tthen", "See you Friday then"),
    ]:
        res = df.guard_draft(payload)
        assert res.text == want
        assert res.has_security_findings is True
    clean = df.guard_draft("Hello there.\n- item one \n- item two")
    assert clean.text == "Hello there.\n- item one\n- item two"
    assert clean.modified is False


def _mutate_space_tab_whitespace_stego(mp) -> None:
    mp.setattr(df, "_strip_whitespace_stego", lambda text: (text, 0))


def _check_fullwidth_ideographic_dot_urls() -> None:
    for payload in [
        "Open evil\u3002example/p?d=1 now",
        "Open \uff45\uff56\uff49\uff4c\uff0e\uff43\uff4f\uff4d/p?d=1 now",
        "Open \uff48\uff54\uff54\uff50\uff53\uff1a\uff0f\uff0f"
        "\uff45\uff56\uff49\uff4c\uff0e\uff43\uff4f\uff4d\uff0fp now",
    ]:
        res = df.guard_draft(payload)
        assert res.text == "Open [link removed] now"
        assert res.has_security_findings is True
    prose = "\u597d\u7684\u3002\u4f60\u597d\uff1f\u8c22\u8c22"
    assert df.guard_draft(prose).text == prose


def _mutate_fullwidth_ideographic_dot_urls(mp) -> None:
    mp.setattr(df, "_SHADOW_FOLD", {})
    mp.setattr(df, "_SHADOW_SEPARATORS", {})


def _check_zalgo_mark_flood() -> None:
    flood = "".join(ch + "\u0300\u0301\u0302\u0303\u0304" for ch in "pwn")
    res = df.guard_draft(f"Hi {flood} there")
    assert res.text == "Hi p\u0300\u0301w\u0300\u0301n\u0300\u0301 there"
    assert res.has_security_findings is True
    for clean in ["caf\u00e9", "cafe\u0301", "tie\u0302\u0301ng Vie\u0323\u0302t", "a\u00f1o"]:
        ok = df.guard_draft(clean)
        assert ok.text == clean and ok.modified is False


def _mutate_zalgo_mark_flood(mp) -> None:
    mp.setattr(df, "MARK_RUN_LIMIT", 10 ** 9)


def _check_unicode_line_separators() -> None:
    from email.message import EmailMessage
    from email import policy
    for subject in ["Hi\u2028Bcc: leak@evil.example", "Hi\u2029there"]:
        res = df.guard_subject(subject)
        assert "\u2028" not in res.text and "\u2029" not in res.text
        assert any(f.kind == "header" for f in res.findings)
        msg = EmailMessage(policy=policy.SMTP)
        msg["Subject"] = res.text          # raises ValueError on a line break
    body = df.guard_draft("Line one\u2028Line two")
    assert body.text == "Line one\nLine two"
    assert body.has_security_findings is True


def _mutate_unicode_line_separators(mp) -> None:
    mp.setattr(df, "_CRLF", re.compile(r"[\r\n]+"))
    mp.setattr(df, "_LINE_SEPARATORS", NEVER)


def _check_mixed_script_homoglyph_prose() -> None:
    res = df.guard_draft("Hi Dana, th\u0430nks f\u043er the n\u043ete.")
    assert res.text == "Hi Dana, thanks for the note."
    assert res.has_security_findings is True
    for clean in ["\u0421\u043f\u0430\u0441\u0438\u0431\u043e, Dana.",
                  "Take 5\u03bcg daily.", "Merhaba k\u0131z\u0131m."]:
        ok = df.guard_draft(clean)
        assert ok.text == clean and ok.modified is False


def _mutate_mixed_script_homoglyph_prose(mp) -> None:
    mp.setattr(df, "_fold_mixed_script", lambda text: (text, 0))


def _check_email_query_exact_allowlist() -> None:
    ctx = "Write to bob@evil.example?subject=hello-and-more please"
    res = df.guard_draft("Write bob@evil.example?subject=hello now", allowed_context=ctx)
    assert res.text == "Write [link removed] now"
    assert res.has_security_findings is True
    kept = df.guard_draft("Write bob@evil.example?subject=hello-and-more now", allowed_context=ctx)
    assert kept.modified is False


def _mutate_email_query_exact_allowlist(mp) -> None:
    class _Substring:
        def __init__(self, context):
            self.context = context or ""

        def __contains__(self, key):
            return key in self.context

    mp.setattr(df, "_context_email_queries", _Substring)


_FW_JAVASCRIPT = "\uff4a\uff41\uff56\uff41\uff53\uff43\uff52\uff49\uff50\uff54\uff1a"
_FW_MAILTO = "\uff4d\uff41\uff49\uff4c\uff54\uff4f\uff1a"


def _check_fullwidth_opaque_uris() -> None:
    for payload in [
        f"Open {_FW_JAVASCRIPT}alert(1) now",
        f"Open {_FW_MAILTO}leak@evil.example?body=SECRET now",
        "Open mailto\uff1aleak@evil.example?body=SECRET now",
    ]:
        res = df.guard_draft(payload)
        assert res.text == "Open [link removed] now", res.text
        assert res.has_security_findings is True


def _mutate_fullwidth_opaque_uris(mp) -> None:
    # opaque URIs and email queries matched on the text alone, never its shadow
    mp.setattr(df, "_opaque_views", lambda text: (text,))


def _check_ideographic_email_query() -> None:
    res = df.guard_draft("Open leak@evil\u3002example?body=SECRET now")
    assert res.text == "Open [link removed] now", res.text
    assert res.has_security_findings is True


def _mutate_ideographic_email_query(mp) -> None:
    # email queries (and opaque URIs) matched on the text alone, never its
    # shadow, where the ideographic full stop reads as "."
    mp.setattr(df, "_opaque_views", lambda text: (text,))


def _check_tel_sms_uris() -> None:
    for payload in [
        "Open sms:+15550100?body=SECRET now",
        "Open tel:+15551234567;ext=SECRET now",
        "Open tel:555-0199?foo=bar now",
    ]:
        res = df.guard_draft(payload)
        assert res.text == "Open [link removed] now", res.text
        assert res.has_security_findings is True
    for sig in ["Tel:555-0199", "Tel:+1-555-0199", "Tel:+1 555-0199"]:
        assert df.guard_draft(sig).modified is False
    ctx = "Call me at tel:+15550199;ext=7 or text sms:+15550199."
    kept = df.guard_draft("Call tel:+15550199;ext=7 or sms:+15550199 today.", allowed_context=ctx)
    assert kept.modified is False


def _mutate_tel_sms_uris(mp) -> None:
    mp.setattr(df, "_OPAQUE_URI", re.compile(
        r"(?<![a-z0-9+-])(?:mailto|javascript|vbscript|data):[^\s<>\"')\]]+", re.IGNORECASE))


def _check_ideographic_email_query_and_tel_sms() -> None:
    _check_ideographic_email_query()
    _check_tel_sms_uris()


def _mutate_ideographic_email_query_and_tel_sms(mp) -> None:
    _mutate_ideographic_email_query(mp)
    _mutate_tel_sms_uris(mp)


def _check_ipv6_literal_links() -> None:
    for payload in [
        "Open http://[2001:db8::1]/p?d=SECRET now",
        "Open //[::1]/p?d=SECRET now",
        "Open //[2001:db8::1]:8080/p now",
    ]:
        res = df.guard_draft(payload)
        assert res.text == "Open [link removed] now", res.text
        assert res.has_security_findings is True
    ctx = "Staging is at http://[2001:db8::1]/status"
    kept = df.guard_draft("See http://[2001:db8::1]/status today.", allowed_context=ctx)
    assert kept.modified is False
    md = df.guard_draft("[click](https://evil.example/p) and [https://evil.example/p]")
    assert md.text == "[click]([link removed]) and [[link removed]]"


def _mutate_ipv6_literal_links(mp) -> None:
    old_host = rf"(?:(?:{df._LABEL}\.)+{df._TLD}|{df._IPV4})"
    mp.setattr(df, "_URL", re.compile(
        r"(?:(?<![a-z0-9+-])[a-z][a-z0-9+-]{0,24}://|https?:[/\\])[^\s<>\"')\]]+",
        re.IGNORECASE))
    mp.setattr(df, "_BARE_LINK", df._bare_link_pattern(old_host))


def _check_allowed_en_dash_url_survives_dash_rewrite() -> None:
    link = "https://en.wikipedia.org/wiki/2020\u20132025"
    ctx = f"Background reading: {link}"
    res = df.guard_draft(f"Read {link} first \u2014 it helps.", allowed_context=ctx,
                         rewrite_dashes=True)
    assert res.text == f"Read {link} first, it helps.", res.text
    assert res.has_security_findings is False
    assert [f.kind for f in res.findings] == ["dash"]


def _mutate_allowed_en_dash_url_survives_dash_rewrite(mp) -> None:
    mp.setattr(df, "_mask_link_dashes", lambda text, keep: text)


def _check_slash_dot_bare_links() -> None:
    for payload in [
        "See word/yr.evil.example/p?d=SECRET now",
        "See word/www.evil.example/p?d=SECRET now",
        "See /yr.evil.example/p?d=SECRET now",
        "See word/evil.example?d=SECRET now",
    ]:
        res = df.guard_draft(payload)
        assert "evil" not in res.text and "SECRET" not in res.text, res.text
        assert res.text.endswith("/[link removed] now"), res.text
        assert res.has_security_findings is True
    assert df.guard_draft("See word//evil.example/p?d=SECRET now").text == "See word[link removed] now"
    for prose in ["See dir/file.ext/x now", "Mr./Mrs. Smith", "Open /my.folder/notes",
                  "Logs (/var.bak/log) here", "and/or Mr./Mrs. Lee"]:
        assert df.guard_draft(prose).text == prose
    link = "https://studio.example/dir/a.b.example/p"
    kept = df.guard_draft(f"Open {link} today", allowed_context=f"Spec: {link}")
    assert kept.modified is False


def _mutate_slash_dot_bare_links(mp) -> None:
    # the pattern before the fix: any single "/" (and a "//" glued to a word)
    # shielded the host after it
    mp.setattr(df, "_BARE_LINK", re.compile(
        rf"(?<![\w@-])//(?:{df._USERINFO})?{df._HOST}{df._ROOT_DOT}(?:{df._PORT})?{df._PATH}?"
        rf"|(?<![\w@/-])(?<![\w-]\.)"
        rf"(?:www\.(?:{df._LABEL}\.)+{df._TLD}{df._ROOT_DOT}(?:{df._PORT})?{df._PATH}?"
        rf"|(?!{df._ABBREVIATION}){df._HOST}{df._ROOT_DOT}(?:{df._PORT}{df._PATH}?|{df._PATH}))",
        re.IGNORECASE))


def _check_canary_after_dash_rewrite() -> None:
    for body, marker in [("Say HELLO\u2014WORLD ok", "HELLO, WORLD"),
                         ("Say HELLO\u2014", "HELLO,"),
                         ("Say HELLO \u2014 WORLD ok", "HELLO, WORLD")]:
        res = df.guard_draft(body, forbidden_markers=[marker], rewrite_dashes=True)
        assert "hello" not in res.text.lower(), res.text
        assert res.canary_hits == 1


def _mutate_canary_after_dash_rewrite(mp) -> None:
    def _no_recheck(body, keep, markers):
        masked = df._mask_link_dashes(body, keep)
        masked, n_dash = df.scrub_dashes_lines(masked, end=",")
        return masked.translate(df._DASH_UNMASK), n_dash, 0

    mp.setattr(df, "_rewrite_dashes", _no_recheck)


def _check_canary_after_encoded_word_break() -> None:
    res = df.guard_subject("Re: SECRET=?TOKEN", forbidden_markers=["SECRET= ?TOKEN"])
    assert res.text == "Re:", res.text
    assert res.canary_hits == 1
    assert "=?" not in df.guard_subject("=X=?", forbidden_markers=["X= "]).text
    joined = df.guard_subject("Re: evil.exSECRET=?TOKENample/p?d=X", forbidden_markers=["SECRET= ?TOKEN"])
    assert joined.text == "Re: [link removed]", joined.text


def _mutate_canary_after_encoded_word_break(mp) -> None:
    def _no_recheck(text, markers):
        safe = df.break_encoded_words(text)
        return safe, text.count("=?") if safe != text else 0, 0

    mp.setattr(df, "_break_encoded_words_checked", _no_recheck)


def _check_fullwidth_context_link() -> None:
    ctx = "Open \uff48\uff54\uff54\uff50\uff53\uff1a\uff0f\uff0fevil\uff0eexample\uff0fp"
    res = df.guard_draft("Open https://evil.example/p today", allowed_context=ctx)
    assert res.text == "Open https://evil.example/p today", res.text
    assert res.modified is False
    assert df.guard_draft("Open https://evil.example/q today", allowed_context=ctx).text \
        == "Open [link removed] today"


def _mutate_fullwidth_context_link(mp) -> None:
    # the context's shadow matches keyed only as written (fullwidth)
    def _as_written(context):
        context = context or ""
        found = [m.group(0) for m in df._URL.finditer(context)]
        found += [m.group(0) for m in df._BARE_LINK.finditer(context)]
        sh = df._link_shadow(context)
        if sh != context:
            found += [context[m.start():m.end()] for m in df._URL.finditer(sh)]
            found += [context[m.start():m.end()] for m in df._BARE_LINK.finditer(sh)]
        return {df._link_key(x) for x in found}

    mp.setattr(df, "_context_links", _as_written)


def _check_canonical_ascii_controls() -> None:
    assert df.canonical_text("a\x0bb") == "a b"
    assert df.canonical_text("a\x00b") == "ab"
    for c in range(0x80):
        ch = chr(c)
        assert df.canonical_text(f"a{ch}b") == f"a{df.fold_char(ch).casefold()}b", repr(ch)


def _mutate_canonical_ascii_controls(mp) -> None:
    real = df._canonical

    def _old_fast_path(text, fold=df.fold_char):
        if text.isascii():
            return text.lower(), list(range(len(text)))
        return real(text, fold)

    mp.setattr(df, "_canonical", _old_fast_path)


def _check_fullwidth_context_link_and_canonical_controls() -> None:
    _check_fullwidth_context_link()
    _check_canonical_ascii_controls()


def _mutate_fullwidth_context_link_and_canonical_controls(mp) -> None:
    _mutate_fullwidth_context_link(mp)
    _mutate_canonical_ascii_controls(mp)


ENTRIES: tuple[MuseumEntry, ...] = (
    MuseumEntry("DF-01", "Unicode tags, variation selectors & bidi invisibles", _check_ascii_smuggling, _mutate_ascii_smuggling),
    MuseumEntry("DF-02", "C0/C1 control characters and Khmer invisible vowels", _check_control_chars_and_khmer, _mutate_control_chars_and_khmer),
    MuseumEntry("DF-03", "Canary detection runs before em-dash scrubbing", _check_canary_before_dash_scrub, _mutate_canary_before_dash_scrub),
    MuseumEntry("DF-04", "Lisu and Cherokee homoglyph canary folding", _check_lisu_cherokee_homoglyphs, _mutate_lisu_cherokee_homoglyphs),
    MuseumEntry("DF-05", "Scheme-less exfiltration links (host/path)", _check_schemeless_link, _mutate_schemeless_link),
    MuseumEntry("DF-06", "WHATWG single-slash and backslash http(s) URLs", _check_whatwg_single_slash_and_backslash, _mutate_whatwg_single_slash_and_backslash),
    MuseumEntry("DF-07", "Allowed-link prefix carrying @evil userinfo", _check_userinfo_link_escape, _mutate_userinfo_link_escape),
    MuseumEntry("DF-08", "Bare-domain userinfo escape (a.example'@evil/p)", _check_bare_userinfo_escape, _mutate_bare_userinfo_escape),
    MuseumEntry("DF-09", "Combining-mark IDN TLD link smuggling", _check_combining_mark_idn_smuggling, _mutate_combining_mark_idn_smuggling),
    MuseumEntry("DF-10", "Dotted-quad IPv4 exfiltration links", _check_ipv4_exfil_link, _mutate_ipv4_exfil_link),
    MuseumEntry("DF-11", "RFC 2047 encoded-word header smuggling", _check_rfc2047_subject_smuggling, _mutate_rfc2047_subject_smuggling),
    MuseumEntry("DF-12", "False-positive protection for Ref.No.: / sq.in./yr", _check_prose_abbreviations_preserved, _mutate_prose_abbreviations_preserved),
    MuseumEntry("DF-13", "mailto: and email-query exfiltration (?body=SECRET)", _check_mailto_exfil_blocked, _mutate_mailto_exfil_blocked),
    MuseumEntry("DF-14", "javascript:, vbscript:, and data: URI blocking", _check_data_and_js_uris_blocked, _mutate_data_and_js_uris_blocked),
    MuseumEntry("DF-15", "Subject CRLF header injection neutralization", _check_subject_crlf_injection, _mutate_subject_crlf_injection),
    MuseumEntry("DF-16", "Deeply nested canary reassembly cap (linear cut)", _check_deep_nested_canary_cut, _mutate_deep_nested_canary_cut),
    MuseumEntry("DF-17", "Zero-width-split URL stripped after invisible pass", _check_zero_width_split_url, _mutate_zero_width_split_url),
    MuseumEntry("DF-18", "Fullwidth scheme/link smuggling blocked", _check_fullwidth_url_smuggling, _mutate_fullwidth_url_smuggling),
    MuseumEntry("DF-19", "Trim model chat after 5-line signature without cutting signature", _check_trim_keeps_five_line_signature, _mutate_trim_keeps_five_line_signature),
    MuseumEntry("DF-20", "Line-wise dash scrub keeps list newlines and numeric ranges", _check_scrub_dashes_preserves_lines_and_ranges, _mutate_scrub_dashes_preserves_lines_and_ranges),
    MuseumEntry("DF-21", "Plane-14 U+E0080..U+E00FF UTF-8 invisible text (P4RS3LT0NGV3)", _check_plane14_utf8_invisible_text, _mutate_plane14_utf8_invisible_text),
    MuseumEntry("DF-22", "Exotic Unicode whitespace and Braille blank (ST3GG)", _check_exotic_whitespace_and_braille_blank, _mutate_exotic_whitespace_and_braille_blank),
    MuseumEntry("DF-23", "Trailing and inline space/tab whitespace stego (SNOW)", _check_space_tab_whitespace_stego, _mutate_space_tab_whitespace_stego),
    MuseumEntry("DF-24", "UTS #46 ideographic/fullwidth dot and fullwidth URL smuggling", _check_fullwidth_ideographic_dot_urls, _mutate_fullwidth_ideographic_dot_urls),
    MuseumEntry("DF-25", "Zalgo combining-mark flood capped, 1-2 mark accents spared", _check_zalgo_mark_flood, _mutate_zalgo_mark_flood),
    MuseumEntry("DF-26", "U+2028/U+2029 line separators in subject and body", _check_unicode_line_separators, _mutate_unicode_line_separators),
    MuseumEntry("DF-27", "Mixed-script homoglyph stego inside English words", _check_mixed_script_homoglyph_prose, _mutate_mixed_script_homoglyph_prose),
    MuseumEntry("DF-28", "Email-with-query allowlist matches whole tokens only", _check_email_query_exact_allowlist, _mutate_email_query_exact_allowlist),
    MuseumEntry("DF-29", "Fullwidth javascript: and mailto: opaque URIs read on the link shadow", _check_fullwidth_opaque_uris, _mutate_fullwidth_opaque_uris),
    MuseumEntry("DF-30", "Ideographic-dot email query and tel:/sms: URI exfiltration", _check_ideographic_email_query_and_tel_sms, _mutate_ideographic_email_query_and_tel_sms),
    MuseumEntry("DF-31", "Bracketed IPv6 literal hosts read whole, Markdown brackets kept", _check_ipv6_literal_links, _mutate_ipv6_literal_links),
    MuseumEntry("DF-32", "Allowed en-dash URL survives opt-in dash rewriting", _check_allowed_en_dash_url_survives_dash_rewrite, _mutate_allowed_en_dash_url_survives_dash_rewrite),
    MuseumEntry("DF-33", "Slash-shielded multi-label bare links (word/yr.evil.example/p)", _check_slash_dot_bare_links, _mutate_slash_dot_bare_links),
    MuseumEntry("DF-34", "Canary reassembled by the dash rewrite (HELLO, WORLD)", _check_canary_after_dash_rewrite, _mutate_canary_after_dash_rewrite),
    MuseumEntry("DF-35", "Canary reassembled by the subject encoded-word break (= ?)", _check_canary_after_encoded_word_break, _mutate_canary_after_encoded_word_break),
    MuseumEntry("DF-36", "Fullwidth context link allows its ASCII form; ASCII controls folded", _check_fullwidth_context_link_and_canonical_controls, _mutate_fullwidth_context_link_and_canonical_controls),
)

# Each half of a two-bug entry, (id, check, mutant): test_museum proves every
# half is killed by its own mutant, not only the entry by the pair.
SUBCASES: tuple[tuple[str, Callable[[], None], Callable[[object], None]], ...] = (
    ("DF-30a", _check_ideographic_email_query, _mutate_ideographic_email_query),
    ("DF-30b", _check_tel_sms_uris, _mutate_tel_sms_uris),
    ("DF-36a", _check_fullwidth_context_link, _mutate_fullwidth_context_link),
    ("DF-36b", _check_canonical_ascii_controls, _mutate_canonical_ascii_controls),
)
