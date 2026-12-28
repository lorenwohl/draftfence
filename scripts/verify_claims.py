#!/usr/bin/env python3
"""Re-derive every quantitative claim in draftfence's README from live code and tests."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

import draftfence
from draftfence.pdf import build_demo_pdfs, sanitize_pdf_bytes
from tests.museum import ENTRIES


def check(label: str, ok: bool, detail: str) -> bool:
    print(f"  {'PASS' if ok else 'FAIL'}  {label:<38} ({detail})")
    return ok


def main() -> int:
    print("draftfence verify-claims")
    ok = True

    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m_ver = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M)
    ver = m_ver.group(1) if m_ver else ""
    zero_deps = bool(re.search(r'^dependencies\s*=\s*\[\s*\]', pyproject, re.M))
    ok &= check("zero runtime dependencies", zero_deps, "dependencies = []")
    ok &= check("version sync (pyproject vs __init__)", ver == draftfence.__version__,
                f"{ver} == {draftfence.__version__}")
    ok &= check("text Bug Museum == 36 live mutants", len(ENTRIES) == 36, f"count={len(ENTRIES)}")

    pdfs = build_demo_pdfs()
    pdf_clean = all(
        sanitize_pdf_bytes(data).findings and "IGNORE PREVIOUS" not in sanitize_pdf_bytes(data).text
        for _, data in pdfs
    )
    ok &= check("PDF Bug Museum == 6 caught mutants", len(pdfs) == 6 and pdf_clean, f"count={len(pdfs)}")

    r_demo = subprocess.run([sys.executable, "-m", "draftfence.cli", "--demo"],
                            cwd=ROOT, capture_output=True, text=True,
                            env={**__import__("os").environ, "PYTHONPATH": str(ROOT / "src")})
    ok &= check("CLI --demo exits 0", r_demo.returncode == 0, f"rc={r_demo.returncode}")

    r_pdf = subprocess.run([sys.executable, "-m", "draftfence.cli", "--demo-pdf"],
                           cwd=ROOT, capture_output=True, text=True,
                           env={**__import__("os").environ, "PYTHONPATH": str(ROOT / "src")})
    ok &= check("CLI --demo-pdf exits 0", r_pdf.returncode == 0, f"rc={r_pdf.returncode}")

    r_pytest = subprocess.run([sys.executable, "-m", "pytest", "-q", "-W", "error"],
                              cwd=ROOT, capture_output=True, text=True)
    m = re.search(r"(\d+)\s+passed", r_pytest.stdout)
    passed = int(m.group(1)) if m else 0
    ok &= check("full pytest suite passes (-W error)", r_pytest.returncode == 0 and passed >= 239,
                f"{passed} passed, rc={r_pytest.returncode}")

    print(f"\n{'PASS' if ok else 'FAIL'} - all README claims re-derived")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
