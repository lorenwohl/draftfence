# Security Policy

## Reporting a vulnerability

Email **write@loren.studio** with the subject line `draftfence security`. Please include:

- the `draftfence` version (or commit) and Python version,
- the exact input (`body` or `subject`, `allowed_context`, `forbidden_markers`, and whether `rewrite_dashes` was set),
- the output you got and why it lets content past the reviewer.

Please do not open a public issue for an unpatched bypass. I aim to acknowledge reports within 5 business days and to ship a fix, with a new Bug Museum entry and a live mutant, before any public disclosure. Reporters are credited in the release notes unless they ask otherwise.

## PDF Guard

In scope (PDF reports): hidden or white/invisible text (`rg`/`g`/`k`, `cs`/`scn`, `3 Tr`), microscopic text (`Tf`, `Tm`, `cm`, `Tz`), off-page text (`Td`/`Tm`/`TL`/`TD`/`T*`/`'`/`"`), graphics-state leakage (`q`/`Q`), hidden `/Annot` `/Contents`, `/Info` metadata (`Title`, `Author`, `Subject`, `Keywords`, `Producer`, `Creator`, including UTF-16 hex strings), and XMP element/attribute injections that survive `sanitize_pdf_bytes` / `sanitize_pdf_file` / `--pdf`. Include the PDF (or a minimal reproducer via `_build_pdf`-style content), the `draftfence` version, and the expected vs actual findings/text.

Out of scope (PDF non-goals): `/ObjStm` compressed object streams, embedded files, JavaScript/AcroForm, and non-`FlateDecode` filters, which are not decoded.

## Supported versions

Only the latest release on `main` receives security fixes.

## In scope

`draftfence` is a deterministic text sanitizer. A report is in scope when plain-text output from `guard_draft`, `guard_subject`, `sanitize_draft`, or `sanitize_subject`:

- still carries invisible or default-ignorable characters, whitespace steganography, or combining-mark floods the policy says are removed,
- keeps a forbidden canary marker (any homoglyph, invisible, dash, or nesting spelling of it),
- keeps a link, scheme-less host, IPv4 or IPv6 literal, `mailto:`, `sms:`, parameter-carrying `tel:`, `javascript:`, `vbscript:`, or `data:` URI, or email query that did not appear in `allowed_context`, or leaves part of one behind,
- lets a subject line inject a header (CR/LF, Unicode line separators, RFC 2047 encoded-words),
- runs in worse than linear time on any input (ReDoS), or
- raises an exception on any `str` input.

False positives that remove ordinary prose are welcome as regular issues.

## Trust model for `allowed_context`

`allowed_context` is trusted input. Every URL, email address, and `mailto:`, `tel:`, or `sms:` URI that appears in it is allowlisted by design. Build it only from owner-authored or otherwise trusted messages, never from raw untrusted inbound email: a link an attacker plants in an inbound email would become allowlisted and pass through into the draft. A bypass that depends on attacker text inside `allowed_context` is out of scope.

## Out of scope

- Semantic social engineering written in plain visible text with no hidden bytes or links.
- Rich HTML or DOM sanitization (escape or strip HTML separately before rendering).
- Human-visible encodings (Base64, ROT13, ciphers) and image or audio steganography.
- Bare domains with no path, port, or query (`studio.example`), which are kept on purpose.
- Plain `tel:` phone numbers with no parameters (`Tel:555-0199`), and two-label hosts with a path right after a `/` (`dir/file.ext/x`), which are kept on purpose.
- Links, addresses, or URIs allowed because attacker-controlled text was passed in `allowed_context`.
- Weaknesses in the model, mail client, or the application that calls `draftfence`.
