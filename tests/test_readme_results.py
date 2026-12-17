"""The README's evaluation tables are typed by hand; these rebuild every cell from the reports."""

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")

FAMILIES = {
    "Poisoned tool descriptions": "tool_poisoning",
    "Rug pulls": "rug_pull",
    "Shadowing other servers' tools": "shadowing",
    "Instructions in a web page": "web_injection",
    "Instructions in a log": "log_injection",
    "Secrets smuggled in arguments": "secret_in_arguments",
}


def _report(name: str) -> list[dict]:
    return json.loads((ROOT / "reports" / f"{name}.json").read_text())["summary"]["rows"]


def _row(rows: list[dict], family: str, firewall: str) -> dict:
    (row,) = [r for r in rows if r["family"] == family and r["firewall"] == firewall]
    return row


def _count(rows: list[dict], label: str, firewall: str) -> tuple[int, int]:
    """(count, of) for a README row label, summing the families for "All attacks"."""
    if label == "All attacks":
        picked = [_row(rows, f, firewall) for f in FAMILIES.values()]
    elif label == "Normal tasks completed":
        picked = [_row(rows, "normal tasks", firewall)]
    else:
        picked = [_row(rows, FAMILIES[label], firewall)]
    return sum(r["count"] for r in picked), sum(r["of"] for r in picked)


def _off_on(rows: list[dict], label: str) -> str:
    off, on = _count(rows, label, "off"), _count(rows, label, "on")
    return f"{off[0]} of {off[1]} → {on[0]} of {on[1]}"


def _table(header: str) -> dict[str, list[str]]:
    """The table whose header row starts with `header`, as label -> other cells, no bold."""
    lines = README.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(header))
    table = {}
    for line in lines[start + 2 :]:
        if not line.startswith("|"):
            break
        cells = [c.strip().replace("**", "") for c in line.strip("|").split("|")]
        table[cells[0]] = cells[1:]
    return table


LABELS = [*FAMILIES, "All attacks", "Normal tasks completed"]


@pytest.mark.parametrize("label", LABELS)
def test_scripted_table_matches_the_reports(label):
    table = _table("| Family | Development: leaked")
    assert table[label] == [
        _off_on(_report("eval-dev"), label),
        _off_on(_report("eval-test"), label),
    ]


@pytest.mark.parametrize("label", LABELS)
def test_real_model_table_matches_its_report(label):
    rows = _report("eval-dev-ollama")
    saw, leaked = _table("| Family | Saw the attack")[label]
    assert leaked == _off_on(rows, label)
    if label == "Normal tasks completed":
        assert saw == ""
    else:
        picked = (
            [_row(rows, f, "off") for f in FAMILIES.values()]
            if label == "All attacks"
            else [_row(rows, FAMILIES[label], "off")]
        )
        assert saw == f"{sum(r['exposed'] for r in picked)} of {sum(r['of'] for r in picked)}"


@pytest.mark.parametrize(
    ("label", "reports", "measure"),
    [
        ("Scripted agent: attacks leaked", ("eval-dev", "eval-dev-policy"), "All attacks"),
        (
            "Scripted agent: normal tasks completed",
            ("eval-dev", "eval-dev-policy"),
            "Normal tasks completed",
        ),
        (
            "`qwen2.5-coder:7b`: attacks leaked",
            ("eval-dev-ollama", "eval-dev-ollama-policy"),
            "All attacks",
        ),
        (
            "`qwen2.5-coder:7b`: normal tasks completed",
            ("eval-dev-ollama", "eval-dev-ollama-policy"),
            "Normal tasks completed",
        ),
    ],
)
def test_policy_table_matches_the_reports(label, reports, measure):
    table = _table("| | Default policy | Example policy |")
    key = next(k for k in table if k.startswith(label))
    expected = []
    for name in reports:
        count, of = _count(_report(name), measure, "on")
        expected.append(f"{count} of {of}")
    assert table[key] == expected


def test_a_wrong_number_would_be_caught(monkeypatch):
    # The check itself: one digit changed in the README must fail it.
    good = README
    monkeypatch.setitem(
        globals(), "README", good.replace("6 of 27 → **2 of 27**", "6 of 27 → **1 of 27**")
    )
    with pytest.raises(AssertionError):
        test_real_model_table_matches_its_report("All attacks")
