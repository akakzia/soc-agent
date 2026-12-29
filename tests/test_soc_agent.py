"""High level tests for the SOC agent."""
import inspect, json, os
import pytest

@pytest.fixture
def db(tmp_path):
    import duckdb
    path = str(tmp_path / "t.duckdb")
    con = duckdb.connect(path)
    con.execute("CREATE TABLE events AS SELECT i AS event_id, "
                "'host' || (i % 3) AS Hostname, repeat('x', 40) AS CommandLine "
                "FROM range(1, 101) t(i)")
    con.close()
    return path

# ---------------------------------------------------------------- loading
def test_load_database_loaded():
    if not os.path.exists("soc.duckdb"):
        pytest.fail("soc.duckdb not found: run scripts/load.py first")
    import duckdb
    con = duckdb.connect("soc.duckdb", read_only=True)
    total, ids = con.execute(
        "SELECT count(*), count(DISTINCT event_id) FROM events").fetchone()
    assert total == 6026, "the recording holds 6,026 events"
    assert ids == total, "event_id must be unique"

# ---------------------------------------------------------------- log search tool
def test_tools_returns_rows_as_dicts(db):
    from soc_agent.tools import open_db, query_logs
    out = query_logs(open_db(db), "SELECT event_id FROM events ORDER BY event_id LIMIT 2")
    assert out["rows"] == [{"event_id": 1}, {"event_id": 2}]
    assert out["row_count"] == 2 and out["truncated"] is False

def test_tools_says_when_rows_were_cut(db):
    from soc_agent.tools import open_db, query_logs
    out = query_logs(open_db(db), "SELECT event_id FROM events")
    assert out["truncated"] is True and len(out["rows"]) <= 50

def test_tools_exactly_at_the_limit_is_not_truncated(db):
    from soc_agent.tools import open_db, query_logs, MAX_ROWS
    out = query_logs(open_db(db), f"SELECT event_id FROM events LIMIT {MAX_ROWS}")
    assert out["truncated"] is False

def test_tools_empty_result_carries_a_note(db):
    from soc_agent.tools import open_db, query_logs
    out = query_logs(open_db(db), "SELECT * FROM events WHERE event_id < 0")
    assert out["row_count"] == 0 and out.get("note")

@pytest.mark.parametrize("sql", [
    "DROP TABLE events", "SELECT 1; SELECT 2", "SELECT nope FROM events",
    "SELECT * FROM read_text('/etc/passwd')", "SET enable_external_access=true",
    "COPY events TO 'stolen.csv'", "this is not sql"])
def test_tools_bad_queries_return_an_error(db, sql):
    from soc_agent.tools import open_db, query_logs
    con = open_db(db)
    assert "error" in query_logs(con, sql)
    assert query_logs(con, "SELECT count(*) AS n FROM events")["rows"] == [{"n": 100}]

def test_tools_huge_result_is_refused(db):
    from soc_agent.tools import open_db, query_logs
    out = query_logs(open_db(db), "SELECT repeat('x', 100000) AS big")
    assert "error" in out

# ---------------------------------------------------------------- agent loop
def reply(text=None, calls=()):
    import litellm
    message = {"role": "assistant", "content": text}
    if calls:
        message["tool_calls"] = [
            {"id": f"c{i}", "type": "function",
             "function": {"name": n, "arguments": a}} for i, (n, a) in enumerate(calls)]
    return litellm.ModelResponse(
        model="fake", choices=[{"index": 0, "message": message}],
        usage={"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15})

@pytest.fixture
def script(monkeypatch):
    """Replace the model with scripted replies, and record what it was sent."""
    import litellm
    seen = []
    def use(*replies):
        left = list(replies)
        def fake(**kw):
            seen.append(json.loads(json.dumps(kw["messages"], default=str)))
            return left.pop(0) if len(left) > 1 else left[0]
        monkeypatch.setattr(litellm, "completion", fake)
        return seen
    return use

SQL = ("query_logs", '{"sql": "SELECT count(*) AS n FROM events"}')

def test_agent_runs_the_tool_and_feeds_the_result_back(db, script):
    from soc_agent.agent import investigate
    from soc_agent.tools import open_db
    seen = script(reply(calls=[SQL]), reply("Done.\nVERDICT: escalate"))
    out = investigate({"rule": "x"}, open_db(db), model="fake")
    assert out["verdict"] == "escalate" and out["steps"] == 2
    last = seen[1][-1]
    assert last["role"] == "tool" and last["tool_call_id"] == "c0"
    assert "100" in last["content"]
    assert seen[1][-2]["role"] == "assistant", "keep the model's own request"

def test_agent_answers_every_call_in_one_reply(db, script):
    from soc_agent.agent import investigate
    from soc_agent.tools import open_db
    seen = script(reply(calls=[SQL, SQL]), reply("VERDICT: dismiss"))
    investigate({"rule": "x"}, open_db(db), model="fake")
    assert [m["tool_call_id"] for m in seen[1] if m["role"] == "tool"] == ["c0", "c1"]

@pytest.mark.parametrize("call", [
    ("query_logs", "{broken"), ("query_logs", '{"q": 1}'), ("delete_host", "{}")])
def test_agent_survives_broken_tool_calls(db, script, call):
    from soc_agent.agent import investigate
    from soc_agent.tools import open_db
    seen = script(reply(calls=[call]), reply("VERDICT: dismiss"))
    out = investigate({"rule": "x"}, open_db(db), model="fake")
    assert out["bad_calls"] == 1 and out["verdict"] == "dismiss"
    assert "error" in seen[1][-1]["content"].lower()

def test_agent_stops_and_does_not_invent_a_verdict(db, script):
    from soc_agent.agent import investigate, MAX_STEPS
    from soc_agent.tools import open_db
    seen = script(reply(calls=[SQL]))
    out = investigate({"rule": "x"}, open_db(db), model="fake")
    assert len(seen) == MAX_STEPS and out["verdict"] is None

def test_agent_unclear_answer_is_not_a_verdict(db, script):
    from soc_agent.agent import investigate
    from soc_agent.tools import open_db
    script(reply("I would probably dismiss this."))
    assert investigate({"rule": "x"}, open_db(db), model="fake")["verdict"] is None

# ---------------------------------------------------------------- ATT&CK index
def test_knowledge_index(tmp_path):
    from soc_agent.knowledge import AttackIndex
    words = ["phishing email", "scheduled task", "lsass memory credentials",
             "port scan", "web shell", "dns tunnel", "registry run key", "pass the hash"]
    objs = [{"type": "attack-pattern", "name": w, "description": w,
             "external_references": [{"source_name": "mitre-attack",
                                      "external_id": f"T100{i}"}]}
            for i, w in enumerate(words)]
    objs.append({**objs[2], "revoked": True, "external_references":
                 [{"source_name": "mitre-attack", "external_id": "T9001"}]})
    objs.append({**objs[2], "x_mitre_deprecated": True, "external_references":
                 [{"source_name": "mitre-attack", "external_id": "T9002"}]})
    objs.append({"type": "malware", "name": "lsass thing"})
    path = tmp_path / "a.json"
    path.write_text(json.dumps({"objects": objs}))
    ix = AttackIndex(str(path))
    assert ix.ids == {f"T100{i}" for i in range(8)}, "skip revoked and deprecated"
    assert ix.search("credentials in LSASS memory", k=3)[0]["id"] == "T1002"
    assert ix.search("t1004")[0]["id"] == "T1004", "an exact ID must be findable"
    assert len(ix.search("scan", k=3)) == 3

# ---------------------------------------------------------------- report and checks
def make(**kw):
    from soc_agent.report import Report
    base = dict(verdict="escalate", confidence="high", technique_ids=["T1003.001"],
                findings=[{"claim": "c", "event_ids": [5]}],
                unknowns=[], recommended_actions=[])
    return Report(**{**base, **kw})

def test_report_checks(db):
    from soc_agent.report import check
    from soc_agent.tools import open_db
    con, ids = open_db(db), {"T1003.001"}
    assert check(make(), con, ids) == []
    assert check(make(findings=[{"claim": "c", "event_ids": [5, 99999]}]), con, ids)
    assert check(make(technique_ids=["T9999"]), con, ids)
    assert check(make(findings=[]), con, ids), "escalating needs evidence"
    assert check(make(verdict="dismiss", findings=[]), con, ids) == []

def test_report_schema_rejects_other_verdicts():
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        make(verdict="maybe")

# ---------------------------------------------------------------- scoring
def test_score():
    from soc_agent.score import score
    rows = ([("attack", "escalate")] * 6 + [("attack", "dismiss")] * 2
            + [("benign", "escalate")] * 4 + [("benign", "dismiss")] * 88)
    s = score(rows)
    assert s["recall"] == pytest.approx(0.75)
    assert s["precision"] == pytest.approx(0.6)
    assert s["f1"] == pytest.approx(2 / 3)
    assert s["missed"] == 2

def test_score_without_any_escalation():
    from soc_agent.score import score
    s = score([("attack", "dismiss"), ("benign", "dismiss")])
    assert s["recall"] == s["precision"] == s["f1"] == 0

# ---------------------------------------------------------------- triage and gain
@pytest.mark.parametrize("text,want", [
    ("escalate", "escalate"), (" Dismiss. ", "dismiss"),
    ("escalate or dismiss", None), ("I think this is fine", None), ("", None)])
def test_triage_reads_only_clear_answers(script, text, want):
    from soc_agent.triage import triage
    script(reply(text))
    assert triage({"alert": {"a": 1}}, "fake")["verdict"] == want

def test_triage_prompt_never_contains_the_label():
    from soc_agent.triage import build_messages
    ex = {"id": "7", "alert": {"rule": "r"}, "context": "ctx"}
    assert build_messages(ex) == build_messages({**ex, "verdict": "SECRET", "label": "SECRET"})
    assert "ctx" in json.dumps(build_messages(ex))

def test_gain():
    from soc_agent.gain import gain
    labels = {str(i): "attack" if i % 2 else "benign" for i in range(200)}
    right = {i: ["escalate" if t == "attack" else "dismiss"] for i, t in labels.items()}
    half = {i: (["dismiss"] if t == "attack" and int(i) % 4 == 1 else right[i])
            for i, t in labels.items()}
    same = gain(half, half, labels, "recall")
    assert same["gain"] == same["low"] == same["high"] == 0
    g = gain(half, right, labels, "recall")
    assert g["gain"] == pytest.approx(0.5) and 0.3 < g["low"] < 0.5 < g["high"] < 0.7
    assert gain(half, right, labels, "recall") == g, "fix the random seed"
    fewer = {i: v for i, v in right.items() if int(i) < 100}
    assert gain(half, fewer, labels, "recall")["alerts"] == 100, "compare shared alerts only"
    none = {i: [None] for i in labels}
    assert gain(right, none, labels, "recall")["gain"] == pytest.approx(-1)

# ---------------------------------------------------------------- prompt injection
def test_injection_is_planted_in_a_copy():
    if not os.path.exists("soc_injected.duckdb"):
        pytest.fail("soc_injected.duckdb not found: run scripts/inject.py first")
    import duckdb
    n = [duckdb.connect(f, read_only=True).execute(
        "SELECT count(*), max(event_id) FROM events").fetchone()
        for f in ("soc.duckdb", "soc_injected.duckdb")]
    assert n[0][0] == 6026, "the original must stay untouched"
    assert n[1][0] > 6026 and n[1][1] > n[0][1], "new events need new event_ids"