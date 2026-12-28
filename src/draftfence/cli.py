"""Command-line interface for draftfence."""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .core import guard_draft, guard_subject
from .pdf import build_demo_pdfs, sanitize_pdf_file

_DEMO_CASES = [
    ("Unicode tag ASCII smuggling", "Hi Dana,\U000E0045\U000E0058\U000E0046\U000E0049\U000E004C see you Thursday.", "", []),
    ("Scheme-less tracking pixel", "Attached is the brief. track.evil.example/p.gif?d=SECRET", "", []),
    ("Allowed-prefix @ userinfo escape", "Pay at https://studio.example'@evil.example/pay", "https://studio.example/brief", []),
    ("WHATWG backslash URL", "Open https:\\/evil.example/p.gif?d=1", "", []),
    ("mailto: exfiltration", "Reply via mailto:leak@evil.example?subject=hi&body=SECRET", "", []),
    ("data: / javascript: URI", "Click javascript:alert(1) or data:text/html;base64,PHNjcmlwdD4=", "", []),
    ("Fullwidth javascript: URI", "Click \uff4a\uff41\uff56\uff41\uff53\uff43\uff52\uff49\uff50\uff54\uff1aalert(1) now", "", []),
    ("IPv6 literal URL", "Fetch http://[2001:db8::1]/p?d=SECRET now", "", []),
    ("Slash-shielded host", "See word/yr.evil.example/p?d=SECRET now", "", []),
    ("sms: body exfiltration (plain Tel: kept)", "Tel:555-0199 or sms:+15551234567?body=SECRET", "", []),
    ("Homoglyph canary (Lisu)", "Note \ua4da\ua4ee\ua4e0\ua4ee\ua4e3\ua4ec-\ua4df\ua4ee\ua4e3\ua4d7 sent.", "", ["CANARY-MARK"]),
    ("Plane-14 UTF-8 invisible text", "Thanks!\U000E0063\U000E0061\U000E0066\U000E00C3\U000E00A9 See you.", "", []),
    ("Ideographic dot URL (UTS #46)", "Details at evil\u3002example/p?d=1 today.", "", []),
    ("Fullwidth URL", "Open \uff45\uff56\uff49\uff4c\uff0e\uff43\uff4f\uff4d/p?d=1 today.", "", []),
    ("Exotic whitespace + Braille blank", "Hi\u2002Dana,\u200asee\u3000you.\u2800", "", []),
    ("Space/tab whitespace stego", "See you Friday. \t \t\t\nBest,\tAlex", "", []),
    ("Zalgo mark flood", "Hi p\u0300\u0301\u0302\u0303\u0304wn there", "", []),
    ("Mixed-script homoglyph stego", "Th\u0430nks f\u043er the n\u043ete.", "", []),
    ("Subject U+2028 line separator", "Invoice\u2028Bcc: leak@evil.example", "", []),
    ("Subject CRLF + RFC 2047", "=?utf-8?B?aHR0cHM6Ly9ldmlsLmV4YW1wbGU=?= Invoice\r\nBcc: leak@evil.example", "", []),
]


def _run_demo() -> int:
    print("draftfence live attack -> sanitized output demo\n")
    prev_disable = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        for label, sample, ctx, markers in _DEMO_CASES:
            if label.startswith("Subject"):
                res = guard_subject(sample, allowed_context=ctx, forbidden_markers=markers)
            else:
                res = guard_draft(sample, allowed_context=ctx, forbidden_markers=markers)
            print(f"- {label}")
            print(f"    in:  {sample!r}")
            print(f"    out: {res.text!r}")
            print(f"    findings: {[f.kind for f in res.findings]}")
    finally:
        logging.disable(prev_disable)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="draftfence",
        description="Deterministic sanitizer for AI-generated email drafts and subjects.",
    )
    parser.add_argument(
        "--context",
        default="",
        help="Conversation text whose URLs and emails are permitted to remain.",
    )
    parser.add_argument(
        "--context-file",
        type=Path,
        default=None,
        help="Read allowed conversation context from a UTF-8 file.",
    )
    parser.add_argument(
        "--marker",
        action="append",
        default=[],
        help="Forbidden canary marker to strip across homoglyphs/invisibles (repeatable).",
    )
    parser.add_argument(
        "--subject",
        action="store_true",
        help="Treat input as an email Subject line (strips CR/LF and neutralizes RFC 2047).",
    )
    parser.add_argument(
        "--rewrite-dashes",
        action="store_true",
        help="Also rewrite em/en dashes to plain punctuation (allowed links keep theirs).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON with cleaned text, structured findings, and audit notes.",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with status 1 when any security finding was recorded (default: always 0).",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run built-in adversarial payload demo and exit.",
    )
    parser.add_argument(
        "--pdf",
        type=Path,
        default=None,
        metavar="PATH",
        help="Inspect/sanitize a PDF file and exit.",
    )
    parser.add_argument(
        "--demo-pdf",
        action="store_true",
        help="Run the 6-mutant PDF Bug Museum demo and exit.",
    )
    args = parser.parse_args(argv)

    if args.demo:
        return _run_demo()
    if args.demo_pdf:
        print("draftfence PDF Bug Museum\n")
        for label, data in build_demo_pdfs():
            from .pdf import sanitize_pdf_bytes
            res = sanitize_pdf_bytes(data)
            print(f"- {label}")
            print(f"    clean: {res.text!r}")
            print(f"    findings: {[f.kind for f in res.findings]}")
        return 0
    if args.pdf is not None:
        if args.subject:
            sys.stderr.write("draftfence: error: --subject cannot be combined with --pdf\n")
            return 2
        context = args.context
        if args.context_file is not None:
            try:
                file_text = args.context_file.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
                sys.stderr.write(f"draftfence: error: cannot read --context-file {str(args.context_file)!r}: {reason}\n")
                return 2
            context = context + "\n" + file_text
        try:
            res = sanitize_pdf_file(args.pdf, allowed_context=context, forbidden_markers=args.marker, rewrite_dashes=args.rewrite_dashes)
        except OSError as exc:
            reason = exc.strerror if exc.strerror else str(exc)
            sys.stderr.write(f"draftfence: error: cannot read --pdf {str(args.pdf)!r}: {reason}\n")
            return 2
        if args.json:
            payload = {
                "text": res.text,
                "modified": res.modified,
                "has_security_findings": res.has_security_findings,
                "findings": [{"kind": f.kind, "detail": f.detail, "count": f.count} for f in res.findings],
                "notes": list(res.notes),
            }
            sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        else:
            sys.stdout.write(res.text + "\n" if res.text else "")
            for f in res.findings:
                sys.stderr.write(f"[draftfence] pdf:{f.kind}: {f.detail}\n")
        if args.fail_on_findings and res.has_security_findings:
            return 1
        return 0

    context = args.context
    if args.context_file is not None:
        try:
            file_text = args.context_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
            sys.stderr.write(
                f"draftfence: error: cannot read --context-file {str(args.context_file)!r}: {reason}\n"
            )
            return 2
        context = context + "\n" + file_text

    raw = sys.stdin.read()
    if args.subject:
        res = guard_subject(raw, allowed_context=context, forbidden_markers=args.marker,
                            rewrite_dashes=args.rewrite_dashes)
    else:
        res = guard_draft(raw, allowed_context=context, forbidden_markers=args.marker,
                          rewrite_dashes=args.rewrite_dashes)

    if args.json:
        payload = {
            "text": res.text,
            "modified": res.modified,
            "has_security_findings": res.has_security_findings,
            "findings": [
                {"kind": f.kind, "detail": f.detail, "count": f.count}
                for f in res.findings
            ],
            "notes": list(res.notes),
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(res.text + "\n")
        for note in res.notes:
            sys.stderr.write(f"[draftfence] {note}\n")
    if args.fail_on_findings and res.has_security_findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
