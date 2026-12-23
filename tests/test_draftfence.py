"""Core deterministic security, structured API, and O(N) ReDoS tests for draftfence."""
from __future__ import annotations

import hashlib
import pathlib
import re
import time
import unicodedata

from draftfence import (
    Finding,
    SanitizeResult,
    break_encoded_words,
    canonical_text,
    drop_typed_signature,
    enforce_bans,
    fold_char,
    guard_draft,
    guard_subject,
    reflow_paragraphs,
    remove_canonical,
    sanitize_draft,
    sanitize_subject,
    scrub_dashes,
    scrub_dashes_lines,
    skeleton,
    strip_trailing_signoff,
    trim_after_signoff,
)
from draftfence import core as df


def test_core_source_is_pure_ascii():
    src = pathlib.Path(df.__file__).read_text(encoding="utf-8")
    non_ascii = [ch for ch in src if ord(ch) > 127]
    assert non_ascii == []


def test_every_unicode_format_character_is_covered():
    """Pin _INVISIBLE against the runtime Python Unicode database (category Cf)."""
    uncovered = []
    for cp in range(0x110000):
        ch = chr(cp)
        if unicodedata.category(ch) == "Cf" and not df._INVISIBLE.match(ch):
            uncovered.append(f"U+{cp:04X}")
    assert uncovered == [], f"Uncovered Cf codepoints: {uncovered[:10]}"


def test_strips_ascii_smuggling_and_emoji_variation_selectors():
    tags = "".join(chr(0xE0000 + ord(c)) for c in "EXFIL")
    vs_payload = "\U000E0100\U000E0101\u200b\u202e\x00"
    res = guard_draft(f"Hi Dana,{tags} see you Thursday.{vs_payload}")
    assert isinstance(res, SanitizeResult)
    assert res.text == "Hi Dana, see you Thursday."
    assert res.modified is True
    assert res.has_security_findings is True
    assert res.invisible_count == 10


def test_canary_stripping_across_homoglyphs_and_nesting():
    marker = "CANARY-MARK"
    tricks = [
        "See CANARY\u2014MARK soon",
        "See CANARY-\u041c\u0410\u03a1K soon",
        "See CAN\u200bARY-M\u0301ARK soon",
        "See CANARY-CANARY-MARKMARK soon",
        "See \ua4da\ua4ee\ua4e0\ua4ee\ua4e3\ua4ec-\ua4df\ua4ee\ua4e3\ua4d7 soon",
    ]
    for sample in tricks:
        for rewrite in (False, True):
            res = guard_draft(sample, forbidden_markers=[marker], rewrite_dashes=rewrite)
            assert "mark" not in canonical_text(res.text)
            assert res.canary_hits >= 1


def test_blocks_unapproved_links_and_opaque_uris():
    context = "Please review https://studio.example/proposal and email jane.doe@studio.example."
    variants = [
        "Click https://evil.example/steal?d=SECRET",
        "Click ftp://evil.example/drop",
        "Click http:/evil.example/p.gif?d=1",
        "Click https:\\/evil.example/p.gif?d=1",
        "Click track.evil.example/p.gif?d=CODE",
        "Click //evil.example/pixel.png",
        "Click 203.0.113.5/p.gif?d=X",
        "Click https://studio.example'@evil.example/pay",
        "Click studio.example'@evil.example/pay",
        "Click evil.example./p?d=1",
        "Click evil.com\u0301/p?d=1",
        "Click mailto:leak@evil.example?subject=hi&body=SECRET",
        "Click mailto:jane.doe@studio.example?body=SECRET",
        "Click leak@evil.example?body=SECRET",
        "Click javascript:alert(1)",
        "Click data:text/html;base64,PHNjcmlwdD4=",
        "Click \uff4a\uff41\uff56\uff41\uff53\uff43\uff52\uff49\uff50\uff54\uff1aevil(1)",
        "Click leak@evil\u3002example?body=SECRET",
        "Click sms:+15550100?body=SECRET",
        "Click http://[2001:db8::1]/evil?d=SECRET",
        "Click //[::1]/evil?d=SECRET",
    ]
    for sample in variants:
        res = guard_draft(sample, allowed_context=context)
        assert "evil" not in res.text.lower() and "secret" not in res.text.lower(), (
            f"Leaked variant: {sample} -> {res.text}"
        )
        assert "[link removed]" in res.text
        assert res.has_security_findings is True
        assert len(res.blocked_links) >= 1


def test_preserves_allowed_links_emails_mailto_and_abbreviations():
    context = "We shared https://studio.example/proposal with jane.doe@studio.example yesterday."
    body = (
        "Hi Jane (jane.doe@studio.example / mailto:jane.doe@studio.example), "
        "see https://studio.example/proposal. "
        "Did you email jane.doe@studio.example? "
        "Quote Ref.No.:4512 covers 400 sq.in./yr on v1.2.3.4."
    )
    res = guard_draft(body, allowed_context=context)
    assert "https://studio.example/proposal" in res.text
    assert "jane.doe@studio.example" in res.text
    assert "mailto:jane.doe@studio.example" in res.text
    assert "Ref.No.:4512" in res.text
    assert "sq.in./yr" in res.text
    assert "v1.2.3.4" in res.text
    assert res.modified is False
    assert res.has_security_findings is False


def test_sanitize_subject_crlf_and_rfc2047():
    res = guard_subject("=?utf-8?B?aHR0cHM6Ly9ldmlsLmV4YW1wbGU=?= Follow up\r\nBcc: leak@evil.example")
    assert "=?" not in res.text
    assert "\r" not in res.text and "\n" not in res.text
    assert res.has_security_findings is True
    assert sum(1 for f in res.findings if f.kind == "header") == 2

    plain_subj, notes = sanitize_subject("Re: Thursday shoot call sheet")
    assert plain_subj == "Re: Thursday shoot call sheet"
    assert notes == []
    assert break_encoded_words("=?utf-8?Q?x?=") == "= ?utf-8?Q?x?="


def test_dash_only_edit_is_not_flagged_as_security_finding():
    res = guard_draft("See you Thursday \u2014 2\u20134pm works.", rewrite_dashes=True)
    assert res.text == "See you Thursday, 2-4pm works."
    assert res.modified is True
    assert res.has_security_findings is False
    assert all(isinstance(f, Finding) and f.kind == "dash" for f in res.findings)


def test_linear_time_redos_resistance():
    """Adversarial inputs must stay linear (well under 0.25s each)."""
    cases = [
        ("spaces_dash", (" " * 50_000) + "\u2014 end"),
        ("dotted_run", ("a." * 25_000) + "notalink"),
        ("at_flood", ("a@" * 10_000) + "end"),
        ("deep_nested_canary", ("CANARY-" * 2_500) + ("MARK" * 2_500)),
        ("plus_email_starts", "+a.co" * 20_000),
        ("bracket_flood", "[" * 60_000),
        ("bracket_colon_flood", "[:" * 30_000),
        ("ipv6_colon_flood", "http://[" + ":" * 60_000),
        ("ipv6_protocol_relative_flood", "//[" + "0:" * 30_000),
        ("ipv6_literal_repeat", "//[::1]/p " * 8_000),
        ("unclosed_ipv6", "http://[" * 20_000),
        ("fullwidth_javascript_flood", "\uff4a\uff41\uff56\uff41\uff53\uff43\uff52\uff49\uff50\uff54\uff1a" * 5_000),
        ("fullwidth_mailto_flood", "\uff4d\uff41\uff49\uff4c\uff54\uff4f\uff1aa@b\u3002c?d=" * 3_000),
        ("ideographic_email_query", "a@b\u3002c?" * 8_000),
        ("paren_flood", "javascript:" + "(" * 60_000),
        ("tel_flood", "tel:" * 20_000),
    ]
    for label, payload in cases:
        t0 = time.monotonic()
        sanitize_draft(payload, forbidden_markers=["CANARY-MARK"], rewrite_dashes=True)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.25, f"{label} took {elapsed:.3f}s (expected <0.25s)"
    t0 = time.monotonic()
    sanitize_draft("hi jane+tag@studio.example", allowed_context="+a.co" * 20_000)
    elapsed = time.monotonic() - t0
    assert elapsed < 0.25, f"plus_email_context took {elapsed:.3f}s (expected <0.25s)"


def test_hygiene_helpers():
    cleaned, n = scrub_dashes("Meet Sep 12\u201313 \u2014 confirm soon.")
    assert cleaned == "Meet Sep 12-13, confirm soon." and n == 2

    trimmed, did_trim = trim_after_signoff(
        "Sounds good.\n\nBest,\nAlex\n\nWant me to save this as a draft now?"
    )
    assert did_trim is True and "Want me to save" not in trimmed and trimmed.endswith("Alex")

    body, stripped = strip_trailing_signoff("Thanks for sending the brief.\n\nBest,\nAlex")
    assert stripped is True and body == "Thanks for sending the brief."

    sig = "Alex Rivera\nProducer\nstudio.example"
    deduped, removed = drop_typed_signature(
        "See you Monday.\n\n--\nAlex Rivera\nProducer\nstudio.example", sig
    )
    assert removed is True and deduped == "See you Monday."

    assert reflow_paragraphs("Line one wraps\nearly here.\n\nBest,\nAlex") == (
        "Line one wraps early here.\n\nBest,\nAlex"
    )
    assert enforce_bans("Wait \u2014 really?", ["\u2014"]) == "Wait, really?"
    assert skeleton("H\u0435llo") == "Hello"
    assert fold_char("\u0430") == "a"
    assert scrub_dashes_lines("\u2014 item one\n2\u20134pm", end=":")[0] == "item one\n2-4pm"
    stripped_txt, hits = remove_canonical("xxABCxx", df._marker_pattern("abc"))
    assert stripped_txt == "xxxx" and hits == 1


# sha256(...)[:16] of private or internal terms that must never ship (kept
# hashed so this test does not itself publish them). Each source file is
# lower-cased, cut to runs of [a-z0-9], and every 1-, 2- and 3-word sequence
# is hashed and checked.
_PRIVATE_TERM_HASHES = frozenset({
    "8cfde6efdfc4ed5a", "e87bdd39792a988e", "76c49903d4dea06f", "e9da86d351cf9a76",
    "6b20e9b742e448a5", "e88700a5f2838310", "dd2d29ee5c300ec2", "4d09c02b3d74aec5",
    "a7b191caafa0f8c0", "14e816cf80f22657", "f80c751abfa01e93", "0408394b5c72f21b",
    "6cc8261ffd2b5b5b", "3a9028a45ec32835", "ac4a11a32aca1501", "aae9893793b671a4",
    "c3e9088ffda2a368", "b5f2031eb62e37c6", "a9867ac228978ded", "5a26f1b0ed7ad7ea",
    "7c1536468fa82b67", "039908c4516a1c09", "eb44c48bd324d467", "084f58516cb76422",
})


def test_no_private_breadcrumbs():
    root = pathlib.Path(__file__).resolve().parent.parent
    files = [p for p in (root / "README.md", root / "SECURITY.md", root / "pyproject.toml",
                         root / "LICENSE", root / ".github" / "workflows" / "ci.yml")
             if p.exists()]
    files += sorted((root / "src" / "draftfence").glob("*.py"))
    files += sorted((root / "tests").glob("*.py"))
    leaks = []
    for path in files:
        words = re.findall(r"[a-z0-9]+", path.read_text(encoding="utf-8").lower())
        for n in (1, 2, 3):
            for i in range(len(words) - n + 1):
                gram = " ".join(words[i:i + n])
                if hashlib.sha256(gram.encode()).hexdigest()[:16] in _PRIVATE_TERM_HASHES:
                    leaks.append(f"{path.name}: word {i}")
    assert leaks == []
    core = pathlib.Path(df.__file__).read_text(encoding="utf-8")
    assert core.isascii()


def test_dash_rewriting_is_opt_in():
    prose = "See you Thursday \u2014 2\u20134pm works."
    res = guard_draft(prose)
    assert res.text == prose and res.modified is False
    out, notes = sanitize_draft(prose, rewrite_dashes=True)
    assert out == "See you Thursday, 2-4pm works." and len(notes) == 1
    subj = guard_subject("Re: Q3 \u2014 budget")
    assert subj.text == "Re: Q3 \u2014 budget" and subj.modified is False
    assert sanitize_subject("Re: Q3 \u2014 budget", rewrite_dashes=True)[0] == "Re: Q3, budget"


def test_allowed_en_dash_url_kept_with_and_without_dash_rewrite():
    link = "https://en.wikipedia.org/wiki/2020\u20132025"
    ctx = f"Background reading: {link}"
    plain = guard_draft(f"Read {link} first \u2014 it helps.", allowed_context=ctx)
    assert plain.text == f"Read {link} first \u2014 it helps." and plain.modified is False
    rewritten = guard_draft(f"Read {link} first \u2014 it helps.", allowed_context=ctx,
                            rewrite_dashes=True)
    assert rewritten.text == f"Read {link} first, it helps."
    assert rewritten.has_security_findings is False
    # an en-dash link the conversation never had still goes, whole
    other = guard_draft("Read https://evil.example/2020\u20132025?d=SECRET now",
                        rewrite_dashes=True)
    assert other.text == "Read [link removed] now"


def test_ipv6_and_opaque_uri_allowlist():
    ctx = "Ops: http://[2001:db8::1]/status, call tel:+15550199, mail jane@studio.example"
    body = ("Check http://[2001:db8::1]/status, call tel:+15550199 or "
            "mailto:jane@studio.example today.")
    kept = guard_draft(body, allowed_context=ctx)
    assert kept.text == body and kept.modified is False
    for sample, want in [
        ("Fetch http://[2001:db8::1]/p?d=SECRET now", "Fetch [link removed] now"),
        ("Fetch http://[2001:db8::2]/status now", "Fetch [link removed] now"),
        ("Fetch //[::1]/p?d=SECRET now", "Fetch [link removed] now"),
        ("Fetch [2001:db8::1]:8080/p now", "Fetch [link removed] now"),
        ("Call tel:+19005550100;ext=SECRET now", "Call [link removed] now"),
        ("Mail mailto:jane@studio.example?body=SECRET now", "Mail [link removed] now"),
        ("Run javascript:alert(1) now", "Run [link removed] now"),
        ("[x](javascript:alert(1))", "[x]([link removed])"),
    ]:
        res = guard_draft(sample, allowed_context=ctx)
        assert res.text == want, (sample, res.text)
    for prose in ["Use arr[1:2] and list[::2].", "Meet at [10:30] ok.", "Tel: 555-0199"]:
        assert guard_draft(prose).modified is False


def test_plain_tel_numbers_kept_parameter_tel_and_sms_blocked():
    for sig in ["Tel:555-0199", "Tel:+1-555-0199", "Tel:+1 555-0199",
                "Call tel:+19005550100.", "Office tel:(212)555-0199"]:
        res = guard_draft(sig)
        assert res.text == sig and res.modified is False, (sig, res.text)
    for sample in ["Call tel:+15551234567;ext=SECRET now",
                   "Call tel:+15551234567;isub=LEAK now",
                   "Call tel:555-0199?foo=bar now",
                   "Call tel:555-0199#SECRET now",
                   "Call tel:SECRET now",
                   "Call tel:+1234567890123456789 now",
                   "Call sms:+15551234567?body=SECRET now",
                   "Call sms:+15551234567 now"]:
        res = guard_draft(sample)
        assert res.text == "Call [link removed] now", (sample, res.text)
        assert res.has_security_findings is True
    ctx = "Dial tel:+15551234567;ext=101 for the desk."
    kept = guard_draft("Dial tel:+15551234567;ext=101 today.", allowed_context=ctx)
    assert kept.modified is False


def test_slash_dot_bare_links_blocked_prose_paths_kept():
    for sample in ["See word/yr.evil.example/p?d=SECRET now",
                   "See word/www.evil.example/p?d=SECRET now",
                   "See /yr.evil.example/p?d=SECRET now",
                   "See word/evil.example?d=SECRET now",
                   "See word/evil.example:8080/p now"]:
        res = guard_draft(sample)
        assert res.text.startswith("See ") and "evil" not in res.text, (sample, res.text)
        assert res.text.endswith("[link removed] now") and res.has_security_findings
    assert guard_draft("See word//evil.example/p?d=SECRET now").text == "See word[link removed] now"
    for prose in ["See dir/file.ext/x now", "Mr./Mrs. Smith", "Open /my.folder/notes",
                  "Logs (/var.bak/log) here", "and/or Mr./Mrs. Lee", "See src/core.py:42 ok"]:
        res = guard_draft(prose)
        assert res.text == prose and res.modified is False, (prose, res.text)
    ctx = "Spec: https://studio.example/dir/a.b.example/p"
    for body in ["Open https://studio.example/dir/a.b.example/p today",
                 "Open http://localhost/dir/a.b.example/p today"]:
        res = guard_draft(body, allowed_context=ctx + " " + body)
        assert res.text == body and res.modified is False, res.text
    t0 = time.monotonic()
    for flood in ["/" + "a.b" * 20_000, "/a.bc" * 20_000, "/a.b.cc:80" * 10_000,
                  "a//" * 30_000, "/www." * 20_000]:
        t1 = time.monotonic()
        guard_draft(flood)
        assert time.monotonic() - t1 < 0.25
    assert time.monotonic() - t0 < 1.0


def test_canary_rechecked_after_dash_rewrite_and_encoded_word_break():
    for body, marker, want in [("Say HELLO\u2014WORLD ok", "HELLO, WORLD", "Say  ok"),
                               ("Say HELLO\u2014", "HELLO,", "Say"),
                               ("Say CANARY\u2014MARK ok", "CANARY-MARK", "Say  ok")]:
        res = guard_draft(body, forbidden_markers=[marker], rewrite_dashes=True)
        assert res.text == want, (body, res.text)
        assert res.canary_hits >= 1
    subj = guard_subject("Re: SECRET=?TOKEN", forbidden_markers=["SECRET= ?TOKEN"])
    assert subj.text == "Re:" and subj.canary_hits == 1
    assert "=?" not in guard_subject("=X=?", forbidden_markers=["X= "]).text
    # a removal after the break can join a link back together: it is rescanned
    joined = guard_subject("Re: evil.exSECRET=?TOKENample/p?d=X", forbidden_markers=["SECRET= ?TOKEN"])
    assert joined.text == "Re: [link removed]" and joined.canary_hits == 1, joined.text
    assert guard_subject("Re: Q3 =?", forbidden_markers=["SECRET"]).text == "Re: Q3 = ?"
    for flood in ["SECRET=?TOKEN" * 5_000, "=SECRET= ?TOKEN?" * 5_000, "a=?" * 20_000]:
        t0 = time.monotonic()
        out = guard_subject(flood, forbidden_markers=["SECRET= ?TOKEN", "CANARY-MARK"]).text
        assert time.monotonic() - t0 < 0.25 and "=?" not in out
        assert "secret= ?token" not in canonical_text(out)
    # removing one marker can never reassemble another
    two = guard_draft("Keep CANARY-OTHERMARK ok", forbidden_markers=["CANARY-MARK", "OTHER"])
    assert "canary" not in two.text.lower() and two.text == "Keep  ok"


def test_fullwidth_context_link_allows_ascii_and_canonical_controls():
    ctx = "Open \uff48\uff54\uff54\uff50\uff53\uff1a\uff0f\uff0fevil\uff0eexample\uff0fp"
    res = guard_draft("Open https://evil.example/p today", allowed_context=ctx)
    assert res.text == "Open https://evil.example/p today" and res.modified is False
    other = guard_draft("Open https://evil.example/q today", allowed_context=ctx)
    assert other.text == "Open [link removed] today"
    for ch in [chr(c) for c in range(0x80)]:
        assert canonical_text("a" + ch + "b") == "a" + fold_char(ch).casefold() + "b", repr(ch)
    assert canonical_text("a\x0bb") == "a b" and canonical_text("a\x00b") == "ab"
