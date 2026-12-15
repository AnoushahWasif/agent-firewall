import json

import pytest

from agent_firewall.audit import GENESIS, AuditLog, anchored_at, verify
from agent_firewall.checks.verdict import Decision, Verdict


def decision(verdict=Verdict.BLOCK, rule="POL01", reason="the policy doesn't allow this tool"):
    return Decision(verdict, rule, reason)


def write(path, count=4):
    log = AuditLog(path, clock=iter(range(1000, 2000)).__next__)
    for i in range(count):
        log.record("call", f"files__tool{i}", decision())
    return log


def lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def test_a_fresh_log_verifies_and_reports_its_head(tmp_path):
    log = write(tmp_path / "audit.jsonl")
    result = verify(tmp_path / "audit.jsonl")
    assert result.ok and result.lines == 4 and result.head == log.head != GENESIS
    first = json.loads(lines(tmp_path / "audit.jsonl")[0])
    assert first["prev"] == GENESIS and first["verdict"] == "BLOCK" and first["rule"] == "POL01"


def test_editing_a_line_breaks_the_chain_at_the_next_one(tmp_path):
    path = tmp_path / "audit.jsonl"
    write(path)
    rows = lines(path)
    rows[1] = rows[1].replace('"BLOCK"', '"ALLOW"')
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    result = verify(path)
    assert not result.ok and result.broken_at == 3


@pytest.mark.parametrize("change", ["delete", "swap", "garbage", "extra field"])
def test_deleting_reordering_or_corrupting_lines_is_found(tmp_path, change):
    path = tmp_path / "audit.jsonl"
    write(path)
    rows = lines(path)
    if change == "delete":
        del rows[1]
    elif change == "swap":
        rows[1], rows[2] = rows[2], rows[1]
    elif change == "garbage":
        rows[2] = "{not json"
    else:
        entry = json.loads(rows[0])
        entry["note"] = "x"
        rows[0] = json.dumps(entry, sort_keys=True)
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert not verify(path).ok


def test_the_last_line_is_only_protected_by_an_anchored_head(tmp_path):
    """What the chain can't do alone: the last line has nothing after it to vouch for it.
    Comparing with the head kept elsewhere catches the edit."""
    path = tmp_path / "audit.jsonl"
    anchored = write(path).head
    rows = lines(path)
    rows[-1] = rows[-1].replace('"BLOCK"', '"ALLOW"')
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    result = verify(path)
    assert result.ok and result.head != anchored


def test_a_reopened_log_continues_the_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    write(path, count=2)
    write(path, count=2)
    assert verify(path).ok and verify(path).lines == 4


def test_a_broken_log_is_not_appended_to(tmp_path):
    path = tmp_path / "audit.jsonl"
    write(path)
    rows = lines(path)
    del rows[0]
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="broken at line 1"):
        AuditLog(path)


def test_allows_are_logged_with_their_verdict(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLog(path).record(
        "call", "files__read_file", Decision(Verdict.ALLOW, "OK", "no check objected")
    )
    assert json.loads(lines(path)[0])["verdict"] == "ALLOW"


def test_lines_with_and_without_a_session_share_one_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = write(path, count=1)
    log.record("call", "files__read_file", decision(), session="3f2a9c01b7de")
    log.record("call", "files__read_file", decision())
    entries = [json.loads(line) for line in lines(path)]
    assert [e.get("session") for e in entries] == [None, "3f2a9c01b7de", None]
    assert verify(path).ok and verify(path).lines == 3


@pytest.mark.parametrize("change", ["edit", "add", "drop"])
def test_changing_a_lines_session_breaks_the_chain(tmp_path, change):
    path = tmp_path / "audit.jsonl"
    log = write(path, count=1)
    log.record("call", "files__read_file", decision(), session="aaaaaaaaaaaa")
    log.record("call", "files__read_file", decision())
    rows = lines(path)
    entry = json.loads(rows[1 if change != "add" else 0])
    if change == "edit":
        entry["session"] = "bbbbbbbbbbbb"
    elif change == "add":
        entry["session"] = "cccccccccccc"
    else:
        del entry["session"]
    rows[1 if change != "add" else 0] = json.dumps(entry, sort_keys=True)
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert verify(path).broken_at == (3 if change != "add" else 2)


def test_a_client_name_is_logged_and_chained(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = write(path, count=1)
    log.record("call", "files__read_file", decision(), client="ide")
    log.record("call", "files__read_file", decision(), session="aaaaaaaaaaaa", client="cli")
    entries = [json.loads(line) for line in lines(path)]
    assert [e.get("client") for e in entries] == [None, "ide", "cli"]
    assert verify(path).ok
    rows = lines(path)
    rows[1] = json.dumps(entries[1] | {"client": "cli"}, sort_keys=True)
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert verify(path).broken_at == 3


def test_a_line_missing_a_required_field_is_refused(tmp_path):
    path = tmp_path / "audit.jsonl"
    write(path, count=1)
    entry = json.loads(lines(path)[0])
    del entry["reason"]
    path.write_text(json.dumps(entry | {"client": "ide"}, sort_keys=True) + "\n", encoding="utf-8")
    assert verify(path).broken_at == 1


def test_any_other_extra_field_is_still_refused(tmp_path):
    path = tmp_path / "audit.jsonl"
    write(path, count=1)
    entry = json.loads(lines(path)[0]) | {"note": "added later"}
    path.write_text(json.dumps(entry, sort_keys=True) + "\n", encoding="utf-8")
    assert verify(path).broken_at == 1


def test_a_saved_head_is_found_while_the_log_grows(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = write(path, count=2)
    saved = log.head
    log.record("call", "files__read_file", decision())
    assert anchored_at(path, saved) == 2 and anchored_at(path, log.head) == 3


def test_cutting_the_last_lines_loses_the_saved_head(tmp_path):
    """The one edit the chain alone can't show: the remaining lines still verify."""
    path = tmp_path / "audit.jsonl"
    saved = write(path, count=4).head
    path.write_text("\n".join(lines(path)[:3]) + "\n", encoding="utf-8")
    assert verify(path).ok and anchored_at(path, saved) is None


def test_a_log_rewritten_from_scratch_loses_the_saved_head(tmp_path):
    path = tmp_path / "audit.jsonl"
    saved = write(path, count=3).head
    path.unlink()
    forged = AuditLog(path, clock=iter(range(5000, 6000)).__next__)
    for i in range(3):
        forged.record("call", f"files__tool{i}", decision(Verdict.ALLOW, "OK", "looks fine"))
    assert verify(path).ok and anchored_at(path, saved) is None


def test_an_empty_log_is_anchored_by_the_genesis_head(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text("", encoding="utf-8")
    assert anchored_at(path, GENESIS) == 0


def test_the_head_file_follows_every_line(tmp_path):
    head_file = tmp_path / "elsewhere" / "audit.head"
    log = AuditLog(tmp_path / "audit.jsonl", head_file=head_file)
    assert head_file.read_text() == GENESIS + "\n"
    for _ in range(3):
        log.record("call", "files__read_file", decision())
        assert head_file.read_text() == log.head + "\n"
    assert not list(head_file.parent.glob("*.tmp"))


def test_the_head_file_anchors_a_cut_log(tmp_path):
    path, head_file = tmp_path / "audit.jsonl", tmp_path / "audit.head"
    log = AuditLog(path, head_file=head_file)
    for _ in range(3):
        log.record("call", "files__read_file", decision())
    path.write_text("\n".join(lines(path)[:2]) + "\n", encoding="utf-8")
    assert verify(path).ok and anchored_at(path, head_file.read_text().strip()) is None


def test_a_reopened_log_that_still_holds_its_head_carries_on(tmp_path):
    path, head_file = tmp_path / "audit.jsonl", tmp_path / "audit.head"
    first = AuditLog(path, head_file=head_file)
    first.record("call", "files__read_file", decision())
    again = AuditLog(path, head_file=head_file)
    again.record("call", "files__read_file", decision())
    assert verify(path).lines == 2 and head_file.read_text() == again.head + "\n"


@pytest.mark.parametrize("tamper", ["cut", "deleted", "rewritten", "garbage head"])
def test_a_restart_never_papers_over_a_cut_or_rewritten_log(tmp_path, tamper):
    """Saving the new head on start would wipe out the evidence, so the log is refused."""
    path, head_file = tmp_path / "audit.jsonl", tmp_path / "audit.head"
    log = AuditLog(path, head_file=head_file)
    for _ in range(3):
        log.record("call", "files__read_file", decision())
    saved = head_file.read_text()
    if tamper == "cut":
        path.write_text("\n".join(lines(path)[:2]) + "\n", encoding="utf-8")
    elif tamper == "deleted":
        path.unlink()
    elif tamper == "rewritten":
        path.unlink()
        write(path, count=3)
    else:
        head_file.write_text("not a hash\n")
        saved = head_file.read_text()
    with pytest.raises(ValueError, match="doesn't hold the head"):
        AuditLog(path, head_file=head_file)
    assert head_file.read_text() == saved  # left as it was, for whoever investigates
