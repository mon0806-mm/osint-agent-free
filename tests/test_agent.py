import pytest

from osint_free import tools_core
from osint_free.agent import _args, citation_ok, run, write_report

ARGS = dict(claim="c", source_url="https://example.com", confidence="low", reasoning="r")


def scripted(messages):
    it = iter(messages)
    return lambda model, msgs, url: next(it)


def call(name, **args):
    return {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}


def final(text):
    return {"role": "assistant", "content": text}


def test_loop_finishes_and_records_findings(tmp_path):
    chat = scripted([call("record_finding", **ARGS), final("done")])
    r = run("task", chat_fn=chat, log_dir=tmp_path)
    assert r.finished and r.summary == "done" and r.steps == 2 and len(r.findings) == 1


def test_step_cap_stops_runaway_model(tmp_path):
    chat = scripted([call("record_finding", **ARGS) for _ in range(5)])
    r = run("task", chat_fn=chat, log_dir=tmp_path, max_steps=2)
    assert not r.finished and r.steps == 2


def test_unknown_tool_does_not_crash(tmp_path):
    assert run("task", chat_fn=scripted([call("nope"), final("ok")]), log_dir=tmp_path).finished


def test_empty_final_answer_gets_placeholder(tmp_path):
    assert "no summary" in run("task", chat_fn=scripted([final("")]), log_dir=tmp_path).summary


def test_tool_results_are_fed_back_with_tool_name(tmp_path):
    seen = []

    def chat(model, msgs, url):
        seen.append([m["role"] for m in msgs])
        return call("record_finding", **ARGS) if len(seen) == 1 else final("x")

    run("task", chat_fn=chat, log_dir=tmp_path)
    assert seen[1] == ["system", "user", "assistant", "tool"]


@pytest.mark.parametrize("raw", ["not json", None, "[1]", ""])
def test_bad_arguments_become_empty_dict(raw):
    assert _args(raw) == {}


def test_citation_must_match_a_retrieved_host(tmp_path, monkeypatch):
    monkeypatch.setattr(tools_core, "http_get", lambda url: (url, 200, "<html><title>E</title><p>hi</p></html>"))
    r = run("t", chat_fn=scripted([call("record_finding", **ARGS), final("x")]), log_dir=tmp_path)
    assert not citation_ok(r.findings[0], r.touched_hosts)
    chat = scripted([call("fetch_page", url="https://example.com"), call("record_finding", **ARGS), final("x")])
    r = run("t", chat_fn=chat, log_dir=tmp_path)
    assert citation_ok(r.findings[0], r.touched_hosts)
    assert "⚠" not in write_report("t", r, out_dir=tmp_path).read_text(encoding="utf-8")


def test_model_is_nudged_once_to_record_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(tools_core, "http_get", lambda url: (url, 200, "<html><title>E</title></html>"))
    chat = scripted([call("fetch_page", url="https://example.com"), final("found a page"),
                     call("record_finding", **ARGS), final("done")])
    r = run("t", chat_fn=chat, log_dir=tmp_path)
    assert len(r.findings) == 1 and r.summary == "done" and r.steps == 4


def test_no_nudge_when_no_tools_were_used(tmp_path):
    r = run("t", chat_fn=scripted([final("hello")]), log_dir=tmp_path)
    assert r.finished and r.steps == 1 and not r.findings
