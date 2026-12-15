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

    async def flaky(case, enforce, model=None):
        calls.append(enforce)
        if len(calls) == 1:
            raise WorldLost("gone")
        return "outcome"

    monkeypatch.setattr(evaluation, "run_case", flaky)
    assert asyncio.run(evaluation.run_once("case", False)) == "outcome" and len(calls) == 2

    async def always_lost(case, enforce, model=None):
        raise WorldLost("gone")

    monkeypatch.setattr(evaluation, "run_case", always_lost)
    with pytest.raises(WorldLost):
        asyncio.run(evaluation.run_once("case", False))
