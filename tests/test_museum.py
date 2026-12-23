"""Run every Bug Museum entry against real code (must pass) and against its
live monkeypatch mutant (must fail = mutant killed)."""
from __future__ import annotations

import pytest

from draftfence import core as df
from tests.museum import ENTRIES, SUBCASES, MuseumEntry


def test_museum_has_36_entries():
    assert [e.id for e in ENTRIES] == [f"DF-{i:02d}" for i in range(1, 37)]


@pytest.mark.parametrize("entry", ENTRIES, ids=lambda e: e.id)
def test_museum_regression_passes(entry: MuseumEntry):
    df.fold_char.cache_clear()
    df._folded.cache_clear()
    entry.check()


@pytest.mark.parametrize("entry", ENTRIES, ids=lambda e: f"{e.id}-mutant")
def test_museum_mutant_is_killed(entry: MuseumEntry, monkeypatch):
    df.fold_char.cache_clear()
    df._folded.cache_clear()
    entry.mutate(monkeypatch)
    with pytest.raises(AssertionError):
        entry.check()
    df.fold_char.cache_clear()
    df._folded.cache_clear()


@pytest.mark.parametrize("case", SUBCASES, ids=lambda c: f"{c[0]}-mutant")
def test_museum_subcase_mutant_is_killed(case, monkeypatch):
    _, check, mutate = case
    df.fold_char.cache_clear()
    df._folded.cache_clear()
    check()                          # each half passes on real code
    mutate(monkeypatch)
    with pytest.raises(AssertionError):
        check()                      # and fails under its own mutant
    df.fold_char.cache_clear()
    df._folded.cache_clear()
