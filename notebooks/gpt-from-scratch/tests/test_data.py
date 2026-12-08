import hashlib
import json
import subprocess

import pytest
from tinygpt import data
from tinygpt.data import (
    clean,
    cve_description,
    cve_documents,
    cve_documents_from,
    documents,
    download_cves,
)


def test_clean_keeps_link_text_and_drops_citations():
    text = (
        "[Lazarus Group](https://attack.mitre.org/groups/G0032) used <code>cmd.exe</code> "
        "to run commands.(Citation: Some Report 2020)   Then  it left."
    )
    assert clean(text) == "Lazarus Group used cmd.exe to run commands. Then it left."


def test_only_current_objects_of_the_chosen_types_are_kept():
    bundle = {
        "objects": [
            {
                "type": "attack-pattern",
                "description": "Adversaries may dump credentials from memory.",
            },
            {
                "type": "attack-pattern",
                "description": "Old technique text here, long enough.",
                "revoked": True,
            },
            {
                "type": "malware",
                "description": "A backdoor that beacons over HTTPS to its server.",
                "x_mitre_deprecated": True,
            },
            {"type": "relationship", "description": "uses: this relationship text is long enough"},
            {"type": "tool", "description": "Too short."},
            {"type": "tool", "description": "PsExec runs processes on remote Windows systems."},
        ]
    }
    docs = documents(json.dumps(bundle).encode())
    assert docs == [
        "Adversaries may dump credentials from memory.",
        "PsExec runs processes on remote Windows systems.",
    ]


def record(text, state="PUBLISHED", lang="en"):
    return {
        "cveMetadata": {"state": state},
        "containers": {"cna": {"descriptions": [{"lang": lang, "value": text}]}},
    }


LONG = "SQL injection in the login form of Example CMS 1.2 lets remote attackers run queries."


def test_a_cve_record_gives_its_english_description_with_spaces_folded():
    assert (
        cve_description(
            record(
                "  SQL injection  in the login form\nof Example CMS 1.2 lets "
                "remote attackers run queries."
            )
        )
        == LONG
    )
    assert cve_description(record(LONG, lang="en-US")) == LONG
    spanish_then_english = record(LONG, lang="es")
    spanish_then_english["containers"]["cna"]["descriptions"].append({"lang": "eng", "value": LONG})
    assert cve_description(spanish_then_english) == LONG


@pytest.mark.parametrize(
    "bad",
    [
        record(LONG, state="REJECTED"),
        record(LONG, lang="de"),
        record("Too short."),
        record(None),
        {"cveMetadata": {"state": "PUBLISHED"}, "containers": {}},
        {"cveMetadata": {"state": "PUBLISHED"}, "containers": {"cna": {"descriptions": "text"}}},
        {"cveMetadata": {"state": "PUBLISHED"}, "containers": {"cna": {"descriptions": [7]}}},
        {"cveMetadata": None},
        [],
    ],
)
def test_records_without_a_usable_description_give_none(bad):
    assert cve_description(bad) is None


def write_records(folder, records):
    folder.mkdir(parents=True, exist_ok=True)
    for name, content in records.items():
        (folder / name).write_bytes(
            content if isinstance(content, bytes) else json.dumps(content).encode()
        )


def test_cve_documents_are_in_file_order_without_repeats_or_broken_files(tmp_path):
    other = "A buffer overflow in Example Server 2.0 lets remote attackers crash the service."
    write_records(
        tmp_path / "1xxx",
        {
            "CVE-2016-1002.json": record(LONG),
            "CVE-2016-1001.json": record(other),
            "CVE-2016-1003.json": record(LONG),  # the same text again
            "CVE-2016-1004.json": b"{not json",
            "CVE-2016-1005.json": b"\xff\xfe",
            "notes.json": record("Not a CVE record, but long enough to count if it were read."),
        },
    )
    assert cve_documents(tmp_path) == [other, LONG]


def fake_git(records):
    """Stands in for git: the checkout step lays out the year's folder."""

    def run(*args, cwd):
        if args[0] == "checkout":
            write_records(cwd / "cves" / data.CVE_YEAR / "1xxx", records)

    return run


def test_download_checks_the_hash_and_keeps_a_good_copy(tmp_path, monkeypatch):
    monkeypatch.setattr(data, "_git", fake_git({"CVE-2016-1001.json": record(LONG)}))
    expected = json.dumps([LONG]).encode()
    monkeypatch.setattr(data, "CVE_SHA256", hashlib.sha256(expected).hexdigest())
    dest = download_cves(tmp_path / "cve.json")
    assert dest.read_bytes() == expected

    def no_git(*args, cwd):
        raise AssertionError("a good copy shouldn't be fetched again")

    monkeypatch.setattr(data, "_git", no_git)
    assert download_cves(dest) == dest


def test_download_refuses_descriptions_that_dont_match(tmp_path, monkeypatch):
    monkeypatch.setattr(data, "_git", fake_git({"CVE-2016-1001.json": record(LONG)}))
    monkeypatch.setattr(data, "CVE_SHA256", "0" * 64)
    with pytest.raises(ValueError, match="pinned SHA-256"):
        download_cves(tmp_path / "cve.json")
    assert not (tmp_path / "cve.json").exists()


def test_a_failed_fetch_is_an_error_not_an_empty_corpus(tmp_path, monkeypatch):
    def failing(*args, cwd):
        raise subprocess.CalledProcessError(128, ["git", *args])

    monkeypatch.setattr(data, "_git", failing)
    with pytest.raises(subprocess.CalledProcessError):
        download_cves(tmp_path / "cve.json")
    assert not (tmp_path / "cve.json").exists()


@pytest.mark.parametrize("content", ['{"a": 1}', '["fine", 3]', "[]x"])
def test_a_cached_cve_file_must_be_a_list_of_descriptions(tmp_path, content):
    path = tmp_path / "cve.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        cve_documents_from(path)
