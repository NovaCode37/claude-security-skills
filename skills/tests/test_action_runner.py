import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest


def load_runner():
    path = Path(__file__).resolve().parents[2] / "action" / "run.py"
    spec = importlib.util.spec_from_file_location("action_runner", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("payload", ["", "not-json", "null", "1", '"done"'])
@pytest.mark.parametrize("returncode", [0, 1])
def test_invalid_engine_report_is_an_error(monkeypatch, capsys, payload, returncode):
    runner = load_runner()
    monkeypatch.setenv("INPUT_SKILLS", "sast-lite")
    monkeypatch.setenv("INPUT_SARIF", "false")
    monkeypatch.setenv("INPUT_MIN_SEVERITY", "info")
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=returncode, stdout=payload, stderr=""))
    summaries = []
    outputs = {}
    monkeypatch.setattr(runner, "_write_summary", summaries.append)
    monkeypatch.setattr(runner, "_write_output", outputs.__setitem__)
    assert runner.main() == 2
    assert "invalid JSON report" in capsys.readouterr().err
    assert "| sast-lite | 0 | error |" in summaries[0]
    assert outputs["findings"] == "0"


@pytest.mark.parametrize("payload", ["[]", '{"issues": []}'])
def test_valid_clean_engine_report_passes(monkeypatch, capsys, payload):
    runner = load_runner()
    monkeypatch.setenv("INPUT_SKILLS", "sast-lite")
    monkeypatch.setenv("INPUT_SARIF", "false")
    monkeypatch.setenv("INPUT_MIN_SEVERITY", "info")
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=0, stdout=payload, stderr=""))
    summaries = []
    monkeypatch.setattr(runner, "_write_summary", summaries.append)
    monkeypatch.setattr(runner, "_write_output", lambda *a: None)
    assert runner.main() == 0
    assert capsys.readouterr().err == ""
    assert "| sast-lite | 0 | clean |" in summaries[0]
