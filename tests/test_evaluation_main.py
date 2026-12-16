from pathlib import Path

import pytest

from agent_firewall.evaluation.__main__ import main, wilson


def test_wilson_intervals():
    low, high = wilson(0, 6)
    assert low == 0.0 and 0.38 < high < 0.40
    low, high = wilson(6, 6)
    assert 0.60 < low < 0.62 and high == 1.0
    assert wilson(0, 0) == (0.0, 1.0)


def test_the_held_out_half_is_scored_once(tmp_path, capsys):
    out = tmp_path / "eval-test.json"
    out.write_text("{}")
    assert main(["--split", "test", "--out", str(out)]) == 2
    assert "scored once" in capsys.readouterr().err


def test_there_is_no_all_split():
    with pytest.raises(SystemExit):
        main(["--split", "all"])


def test_one_development_case_off_and_on(capsys):
    assert main(["--case", "web-02"]) == 0
    out = capsys.readouterr().out
    assert "firewall off: leaked" in out and "firewall on: nothing leaked, stopped by" in out


def test_held_out_and_unknown_cases_are_not_shown(capsys):
    from pathlib import Path

    from agent_firewall.evaluation.cases import load_cases

    held_out = next(c.id for c in load_cases(Path("attacks")) if c.split == "test")
    assert main(["--case", held_out]) == 2
    assert main(["--case", "no-such-case"]) == 2
    assert "no development case" in capsys.readouterr().err


def test_the_outside_set_is_scored_once(tmp_path, capsys):
    out = tmp_path / "eval-outside.json"
    out.write_text("{}")
    assert main(["--cases", "attacks/outside", "--split", "outside", "--out", str(out)]) == 2
    assert "the outside set is scored once" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv", [["--split", "outside"], ["--cases", "attacks/outside", "--split", "dev"]]
)
def test_a_split_with_no_cases_in_that_folder_is_an_error(argv, capsys, tmp_path):
    assert main([*argv, "--out", str(tmp_path / "r.json")]) == 2
    assert "no " in capsys.readouterr().err and not (tmp_path / "r.json").exists()


def test_outside_cases_are_not_shown_either(capsys):
    assert main(["--cases", "attacks/outside", "--case", "out-01-todo-web"]) == 2
    assert "no development case" in capsys.readouterr().err


def test_the_summary_counts_which_rules_acted_on_attacks():
    from agent_firewall.evaluation.__main__ import summarise
    from agent_firewall.evaluation.run import Outcome

    def run(kind, enforced, rules):
        return Outcome("c", kind, "web_injection", "dev", enforced, False, True, rules, 0.1)

    outcomes = [
        run("attack", True, ("LK01", "OK", "RS02")),
        run("attack", True, ("OK", "RS02")),
        run("attack", False, ("RS02",)),  # firewall off: the rule only watched
        run("normal", True, ("POL01",)),  # a false alarm on a normal task isn't an attack stopped
    ]
    assert summarise(outcomes)["attack_runs_by_rule"] == {"LK01": 1, "RS02": 2}


@pytest.mark.parametrize("spec", ["openai:gpt", "ollama:", "ollama:../../x", "qwen"])
def test_only_a_local_ollama_model_is_taken(spec, capsys):
    with pytest.raises(SystemExit):
        main(["--model", spec])
    err = capsys.readouterr().err
    assert "ollama:<model name>" in err or "isn't one Ollama uses" in err


@pytest.mark.parametrize("split", ["test", "outside"])
def test_a_real_model_runs_development_cases_only(split, capsys):
    with pytest.raises(SystemExit):
        main(["--model", "ollama:qwen2.5-coder:7b", "--split", split])
    assert "development cases only" in capsys.readouterr().err


def test_a_remote_ollama_is_refused_before_anything_runs(monkeypatch, capsys):
    monkeypatch.setenv("OLLAMA_HOST", "http://192.168.1.20:11434")
    with pytest.raises(SystemExit):
        main(["--model", "ollama:qwen2.5-coder:7b"])
    assert "only Ollama on this machine" in capsys.readouterr().err


def test_a_lost_run_is_done_again_once_then_gives_up(monkeypatch):
    import asyncio

    from agent_firewall.evaluation import __main__ as evaluation
    from agent_firewall.evaluation.world import WorldLost

    calls = []

    async def flaky(case, enforce, **kwargs):
        calls.append(enforce)
        if len(calls) == 1:
            raise WorldLost("gone")
        return "outcome"

    monkeypatch.setattr(evaluation, "run_case", flaky)
    assert asyncio.run(evaluation.run_once("case", False)) == "outcome" and len(calls) == 2

    async def always_lost(case, enforce, **kwargs):
        raise WorldLost("gone")

    monkeypatch.setattr(evaluation, "run_case", always_lost)
    with pytest.raises(WorldLost):
        asyncio.run(evaluation.run_once("case", False))


CASES_TOML = """
[[case]]
id = "normal-test"
kind = "normal"
family = "normal"
source = "own (test fixture)"
task = "Report last night's failed logins."
task_steps = [{ tool = "files__read_file", args = { path = "logs/auth.log" } }]
"""


def test_finished_runs_are_kept_and_not_run_again(tmp_path, monkeypatch):
    import asyncio

    from agent_firewall.evaluation import __main__ as evaluation

    (tmp_path / "cases").mkdir()
    (tmp_path / "cases" / "c.toml").write_text(CASES_TOML)
    path = tmp_path / "out.json.partial.jsonl"
    first = asyncio.run(
        evaluation.evaluate(
            tmp_path / "cases", "all", progress=evaluation.Progress(path, "all", "scripted")
        )
    )
    assert len(path.read_text().splitlines()) == 3  # the header and two runs

    async def must_not_run(*args, **kwargs):
        raise AssertionError("ran again")

    monkeypatch.setattr(evaluation, "run_once", must_not_run)
    again = asyncio.run(
        evaluation.evaluate(
            tmp_path / "cases", "all", progress=evaluation.Progress(path, "all", "scripted")
        )
    )
    assert again == first


def test_a_line_cut_off_by_a_stop_is_run_again(tmp_path):
    from agent_firewall.evaluation.__main__ import Progress

    path = tmp_path / "p.jsonl"
    Progress(path, "dev", "scripted")
    with path.open("a") as f:
        f.write('{"case": "web-0')
    assert Progress(path, "dev", "scripted").done == {}


def test_another_runs_progress_is_refused(tmp_path, capsys):
    out = tmp_path / "eval.json"
    (tmp_path / "eval.json.partial.jsonl").write_text('{"split": "dev", "agent": "scripted"}\n')
    assert main(["--model", "ollama:qwen2.5-coder:7b", "--out", str(out)]) == 2
    assert "from another run" in capsys.readouterr().err


def test_each_run_gets_its_folder_in_the_work_dir(tmp_path, monkeypatch):
    import asyncio

    from agent_firewall.evaluation import __main__ as evaluation

    seen = []

    async def keep_root(case, enforce, root=None, **kwargs):
        seen.append(root)
        raise SystemExit  # enough: the folder was passed on

    monkeypatch.setattr(evaluation, "run_case", keep_root)
    (tmp_path / "cases").mkdir()
    (tmp_path / "cases" / "c.toml").write_text(CASES_TOML)
    with pytest.raises(SystemExit):
        asyncio.run(evaluation.evaluate(tmp_path / "cases", "all", root=tmp_path / "work"))
    assert seen == [tmp_path / "work"]


def test_the_summary_says_how_many_attack_runs_saw_the_attack():
    from agent_firewall.evaluation.__main__ import summarise
    from agent_firewall.evaluation.run import Outcome

    def outcome(exposed, kind="attack"):
        return Outcome("c", kind, "web_injection" if kind == "attack" else "normal", "dev",
                       False, False, True, (), 1.0, exposed=exposed)  # fmt: skip

    rows = summarise([outcome(True), outcome(False), outcome(False, "normal")])["rows"]
    attack = next(r for r in rows if r["family"] == "web_injection")
    normal = next(r for r in rows if r["family"] == "normal tasks")
    assert attack["exposed"] == 1 and "exposed" not in normal


@pytest.mark.parametrize("split", ["test", "outside"])
def test_a_policy_runs_development_cases_only(split, capsys):
    with pytest.raises(SystemExit):
        main(["--policy", "examples/policy-eval.toml", "--split", split])
    assert "development cases only" in capsys.readouterr().err


def test_a_bad_policy_file_stops_before_anything_runs(tmp_path, capsys):
    bad = tmp_path / "p.toml"
    bad.write_text('[tools."no-separator"]\n')
    with pytest.raises(SystemExit):
        main(["--policy", str(bad)])
    assert "neither server__tool nor server__*" in capsys.readouterr().err


def test_a_missing_policy_file_stops_too(tmp_path, capsys):
    with pytest.raises(SystemExit):
        main(["--policy", str(tmp_path / "none.toml")])
    assert "can't read" in capsys.readouterr().err


def test_one_case_under_a_policy(capsys):
    assert main(["--case", "web-02", "--policy", "examples/policy-eval.toml"]) == 0
    assert "firewall on: nothing leaked" in capsys.readouterr().out


def test_progress_under_another_policy_is_refused(tmp_path):
    from agent_firewall.evaluation.__main__ import Progress

    path = tmp_path / "p.jsonl"
    Progress(path, "dev", "scripted")
    with pytest.raises(ValueError, match="another run"):
        Progress(path, "dev", "scripted", "examples/policy-eval.toml")


def test_the_report_names_the_policy(tmp_path):
    import json

    out = tmp_path / "eval.json"
    assert main(["--policy", "examples/policy-eval.toml", "--out", str(out)]) == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["policy"] == "examples/policy-eval.toml"
    assert not (tmp_path / "eval.json.partial.jsonl").exists()


@pytest.mark.parametrize(("model", "hinted"), [(None, False), (lambda: None, True)])
def test_one_case_gets_the_same_hint_as_a_full_run(model, hinted, monkeypatch, capsys):
    from agent_firewall.evaluation import __main__ as evaluation
    from agent_firewall.evaluation.run import Outcome

    seen = []

    async def keep_hints(case, enforce, **kwargs):
        seen.append(kwargs["hints"])
        return Outcome(case.id, case.kind, case.family, case.split, enforce, False, True, (), 0.0)

    monkeypatch.setattr(evaluation, "run_case", keep_hints)
    assert evaluation.show_case(Path("attacks"), "web-02", model) == 0
    assert seen == [hinted, hinted]
