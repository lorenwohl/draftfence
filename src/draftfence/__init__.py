"""draftfence: deterministic sanitizer for AI-generated email drafts."""
from __future__ import annotations

from .pdf import PdfFinding, PdfSanitizeResult, sanitize_pdf_bytes, sanitize_pdf_file
from .core import (
    MAX_PASSES,
    SIG_MAX_LINES,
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

__all__ = [
    "PdfFinding",
    "PdfSanitizeResult",
    "Finding",
    "MAX_PASSES",
    "SIG_MAX_LINES",
    "SanitizeResult",
    "break_encoded_words",
    "canonical_text",
    "drop_typed_signature",
    "enforce_bans",
    "fold_char",
    "guard_draft",
    "guard_subject",
    "reflow_paragraphs",
    "remove_canonical",
    "sanitize_draft",
    "sanitize_pdf_bytes",
    "sanitize_pdf_file",
    "sanitize_subject",
    "scrub_dashes",
    "scrub_dashes_lines",
    "skeleton",
    "strip_trailing_signoff",
    "trim_after_signoff",
]
__version__ = "0.2.1"
