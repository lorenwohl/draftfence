"""CLI exit-code and error-handling tests for draftfence."""
from __future__ import annotations

import io
import json

import pytest

from draftfence import enforce_bans
from draftfence.cli import main


def _run(monkeypatch, argv, stdin_text):
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin_text))
    return main(argv)


def test_default_exit_zero_even_with_findings(monkeypatch, capsys):
    code = _run(monkeypatch, [], "Check track.evil.example/p?d=1\n")
    out = capsys.readouterr().out
    assert code == 0
    assert "[link removed]" in out


def test_fail_on_findings_exits_one_on_finding(monkeypatch, capsys):
    code = _run(monkeypatch, ["--fail-on-findings", "--json"],
                "Check track.evil.example/p?d=1\n")
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert payload["has_security_findings"] is True
    assert "[link removed]" in payload["text"]


def test_fail_on_findings_exits_one_on_subject_finding(monkeypatch, capsys):
    code = _run(monkeypatch, ["--fail-on-findings", "--subject"],
                "Invoice\r\nBcc: leak@evil.example\n")
    capsys.readouterr()
    assert code == 1


def test_fail_on_findings_exits_zero_on_clean_text(monkeypatch, capsys):
    code = _run(monkeypatch, ["--fail-on-findings"], "Hi Dana, see you Thursday.\n")
    out = capsys.readouterr().out
    assert code == 0
    assert out == "Hi Dana, see you Thursday.\n"


def test_fail_on_findings_allowed_link_is_clean(monkeypatch, tmp_path, capsys):
    ctx = tmp_path / "ctx.txt"
    ctx.write_text("Brief: https://studio.example/brief", encoding="utf-8")
    code = _run(monkeypatch, ["--fail-on-findings", "--context-file", str(ctx)],
                "See https://studio.example/brief\n")
    out = capsys.readouterr().out
    assert code == 0
    assert "https://studio.example/brief" in out


def test_missing_context_file_exits_two_cleanly(monkeypatch, tmp_path, capsys):
    missing = tmp_path / "nope.txt"
    code = _run(monkeypatch, ["--context-file", str(missing)], "Hi\n")
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "draftfence: error: cannot read --context-file" in captured.err
    assert "nope.txt" in captured.err
    assert "Traceback" not in captured.err


def test_directory_context_file_exits_two_cleanly(monkeypatch, tmp_path, capsys):
    code = _run(monkeypatch, ["--context-file", str(tmp_path)], "Hi\n")
    captured = capsys.readouterr()
    assert code == 2
    assert "cannot read --context-file" in captured.err
    assert "Traceback" not in captured.err


def test_non_utf8_context_file_exits_two_cleanly(monkeypatch, tmp_path, capsys):
    bad = tmp_path / "bad.txt"
    bad.write_bytes(b"\xff\xfe\xfa not utf-8")
    code = _run(monkeypatch, ["--context-file", str(bad)], "Hi\n")
    captured = capsys.readouterr()
    assert code == 2
    assert "cannot read --context-file" in captured.err
    assert "Traceback" not in captured.err


def test_demo_exits_zero(capsys):
    assert main(["--demo"]) == 0
    assert "Unicode tag ASCII smuggling" in capsys.readouterr().out


@pytest.mark.parametrize("bans", [["secret"], ["SECRET", "password"], ["really"]])
def test_enforce_bans_is_not_a_word_filter(bans):
    text = "The SECRET password is really secret."
    assert enforce_bans(text, bans) == text
