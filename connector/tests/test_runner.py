import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from labconnector.config import ConfigError, load_config  # noqa: E402
from labconnector.runner import FlowError, Runner, build_steps, cap, safe_path, scrub  # noqa: E402

YAML = """
projects:
  demo:
    path: demo
    env_file: demo.env
    deny_read: [sources, "*.pdf"]
    flows:
      hello:
        command: [python3, -c, "print('hello')"]
      show-env:
        command: [python3, -c, "import os; print(os.environ.get('API_KEY'), os.environ.get('LAB_TOKEN'))"]
      no-secrets:
        command: [python3, -c, "import os; print(os.environ.get('API_KEY'))"]
        uses_secrets: false
      echo:
        command: [python3, -c, "import sys; print(sys.argv[1])", "{word}"]
        params:
          word: {pattern: "[a-z]{1,10}", description: a word}
      slow:
        command: [python3, -c, "import time; time.sleep(30)"]
        timeout: 1
      two-steps:
        steps:
          - [python3, -c, "print('one')"]
          - [python3, -c, "import sys; sys.exit(3)"]
          - [python3, -c, "print('never')"]
"""


@pytest.fixture
def runner(tmp_path):
    (tmp_path / "flows.yaml").write_text(YAML)
    for d in ("projects/demo/sources", "secrets", "logs"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "secrets/demo.env").write_text('API_KEY="sk-supersecret123"\n')
    (tmp_path / "projects/demo/notes.txt").write_text("line1\nline2\nkey is sk-supersecret123\n")
    (tmp_path / "projects/demo/.env").write_text("X=1")
    (tmp_path / "projects/demo/sources/paid.txt").write_text("paid research")
    (tmp_path / "outside.txt").write_text("outside")
    return Runner(load_config(tmp_path / "flows.yaml"), tmp_path / "projects", tmp_path / "secrets", tmp_path / "logs")


def test_runs_a_flow_and_records_it(runner):
    job = runner.run_blocking("demo", "hello")
    assert (job.status, job.exit_code, job.output.strip()) == ("ok", 0, "hello")
    assert runner.last_run("demo", "hello")["status"] == "ok"
    assert (runner.logs_dir / "audit.jsonl").read_text().count("\n") == 1


def test_secret_reaches_the_flow_but_never_the_output(runner):
    out = runner.run_blocking("demo", "show-env").output
    assert "sk-supersecret123" not in out and "[hidden]" in out
    assert "None" in out  # the connector's own token is not passed to flows


def test_flow_can_opt_out_of_secrets(runner):
    assert runner.run_blocking("demo", "no-secrets").output.strip() == "None"


def test_unknown_flow_and_project_are_refused(runner):
    with pytest.raises(FlowError):
        runner.start("demo", "rm-everything")
    with pytest.raises(FlowError):
        runner.start("nope", "hello")


@pytest.mark.parametrize("bad", ["UPPER", "two words", "a;ls", "$(id)", "-x", "", "../etc"])
def test_bad_parameters_are_refused(runner, bad):
    with pytest.raises(FlowError):
        build_steps(runner.flow("demo", "echo"), {"word": bad})


def test_good_parameter_is_passed_as_one_argument(runner):
    assert runner.run_blocking("demo", "echo", {"word": "abc"}).output.strip() == "abc"
    with pytest.raises(FlowError):
        build_steps(runner.flow("demo", "echo"), {"word": "abc", "extra": "x"})
    with pytest.raises(FlowError):
        build_steps(runner.flow("demo", "echo"), {})


def test_time_limit_stops_a_flow(runner):
    start = time.time()
    job = runner.run_blocking("demo", "slow")
    assert job.status == "timed_out" and job.exit_code == 124 and time.time() - start < 10


def test_steps_stop_at_first_failure(runner):
    job = runner.run_blocking("demo", "two-steps")
    assert job.status == "failed" and job.exit_code == 3
    assert "one" in job.output and "never" not in job.output


def test_one_flow_at_a_time_per_project(runner):
    runner.start("demo", "slow")
    with pytest.raises(FlowError):
        runner.start("demo", "hello")
    time.sleep(2.5)
    assert runner.run_blocking("demo", "hello").status == "ok"


@pytest.mark.parametrize("path", ["../outside.txt", "/etc/passwd", ".env", "sources/paid.txt", ".git/config", "a/../../outside.txt"])
def test_file_reads_are_fenced_in(runner, path):
    with pytest.raises(FlowError):
        runner.read_file("demo", path)


def test_symlink_cannot_escape(runner):
    (runner.root("demo") / "link.txt").symlink_to(runner.projects_dir.parent / "outside.txt")
    with pytest.raises(FlowError):
        runner.read_file("demo", "link.txt")


def test_reading_scrubs_secrets_and_supports_tail(runner):
    text = runner.read_file("demo", "notes.txt")
    assert "sk-supersecret123" not in text and "[hidden]" in text
    assert runner.read_file("demo", "notes.txt", tail_lines=1).startswith("key is")


def test_listing_hides_private_things(runner):
    names = " ".join(runner.list_files("demo"))
    assert "notes.txt" in names and ".env" not in names and "sources" not in names


def test_helpers():
    assert scrub("abc secret123 abc", ["secret123", "ab"]) == "abc [hidden] abc"
    assert len(cap("x" * 100_000)) < 31_000
    with pytest.raises(FlowError):
        safe_path(Path("/tmp"), "../etc/passwd")


@pytest.mark.parametrize(
    "body",
    [
        "flows: {a: {command: 'rm -rf /'}}",  # a shell line, not a list
        "flows: {a: {command: [echo, '{x}']}}",  # placeholder without a pattern
        "flows: {a: {command: [echo], params: {x: {pattern: '.*'}}}}",  # unused param
        "flows: {a: {command: [echo], steps: [[echo]]}}",  # both forms
        "path: ../escape\n    flows: {}",
        "env_file: ../../etc/passwd\n    flows: {}",
    ],
)
def test_bad_config_is_refused(tmp_path, body):
    (tmp_path / "f.yaml").write_text(f"projects:\n  demo:\n    {body}\n")
    with pytest.raises(ConfigError):
        load_config(tmp_path / "f.yaml")


def test_example_config_is_valid():
    projects = load_config(Path(__file__).resolve().parents[2] / "flows.example.yaml")
    assert "nightly" in projects["thesis-monitor"].flows


def test_token_is_accepted_with_or_without_bearer():
    from labconnector.server import TokenGate

    token = b"a" * 40
    for header in (b"Bearer " + token, b"bearer " + token, token, b"  Bearer  " + token + b" "):
        assert TokenGate.presented([(b"authorization", header)]) == token
    assert TokenGate.presented([]) == b""
    assert TokenGate.presented([(b"authorization", b"Bearer wrong")]) != token


def test_security_report_flags_what_matters(runner, tmp_path):
    import json
    import time

    from labconnector.security import build_report, log_refusal

    logs = runner.logs_dir
    runner.run_blocking("demo", "hello")
    assert build_report(logs)["flow_runs"]["from_chat"] == 1
    # no server snapshot yet -> said so, rather than a false all-clear
    assert any("snapshot" in u for u in build_report(logs)["unusual"])

    now = int(time.time())
    (logs / "host-security.json").write_text(json.dumps({
        "epoch": now, "at": "now", "firewall_active": True, "ssh_passwords_refused": True,
        "flows_changed": False, "ssh_logins": [], "ssh_failed_attempts": 3, "reboot_required": False}))
    log_refusal(logs, "203.0.113.9", "POST", "/mcp", 0, 64)  # no token: routine noise
    report = build_report(logs)
    assert report["all_clear"] and report["refused_requests"]["without_any_token"] == 1

    log_refusal(logs, "203.0.113.9", "POST", "/mcp", 64, 64)  # wrong token: someone guessing
    runner.run_blocking("demo", "two-steps")  # a failing flow
    (logs / "host-security.json").write_text(json.dumps({
        "epoch": now, "at": "now", "firewall_active": False, "ssh_passwords_refused": True,
        "flows_changed": True, "ssh_logins": [{"epoch": now, "ip": "198.51.100.7", "user": "root", "method": "publickey"}],
        "ssh_failed_attempts": 0, "reboot_required": False}))
    text = " | ".join(build_report(logs)["unusual"])
    for expected in ("WRONG token", "firewall is OFF", "flows.yaml differs", "remote login", "two-steps"):
        assert expected in text


def test_security_report_reads_old_audit_lines_without_epoch(tmp_path):
    import time

    from labconnector.security import build_report

    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(time.time() - 600))
    (tmp_path / "audit.jsonl").write_text('{"project":"p","flow":"f","status":"ok","at":"%s"}\n' % stamp)
    assert build_report(tmp_path)["flow_runs"]["total"] == 1


# ---- uploads -------------------------------------------------------------

@pytest.fixture
def inbox(tmp_path, runner):
    """The same project with uploads switched on."""
    on = YAML.replace("    deny_read:", "    inbox: sources\n    deny_read:")
    (tmp_path / "on.yaml").write_text(on)
    return Runner(load_config(tmp_path / "on.yaml"), runner.projects_dir, runner.secrets_dir, runner.logs_dir)


def test_uploads_are_off_unless_switched_on(runner):
    with pytest.raises(FlowError, match="uploads are off"):
        runner.add_source("demo", "a.txt", "hello")


def test_upload_saves_exactly_what_was_sent(inbox):
    text = "Café – “quoted”\r\nsecond line\n"
    result = inbox.add_source("demo", "BWXT_Fool_article_2026-12-23.txt", text)
    saved = inbox.root("demo") / result["saved"]
    assert saved.read_bytes() == text.encode()
    assert saved.stat().st_mode & 0o777 == 0o600


def test_upload_creates_the_folder_when_missing(inbox):
    import shutil

    shutil.rmtree(inbox.root("demo") / "sources")
    inbox.add_source("demo", "a.txt", "hello")
    assert (inbox.root("demo") / "sources/a.txt").read_text() == "hello"


def test_upload_never_replaces_a_file(inbox):
    with pytest.raises(FlowError, match="already exists"):
        inbox.add_source("demo", "paid.txt", "new")
    assert (inbox.root("demo") / "sources/paid.txt").read_text() == "paid research"


@pytest.mark.parametrize("name", [
    "../evil.txt", "/etc/evil.txt", "sub/evil.txt", "..\\evil.txt", ".hidden.txt", "run.py", "run.sh",
    "note.txt.py", "note", "", ".txt", "a\n.txt", "a.txt\n", "a\x00.txt", "x" * 200 + ".txt", "-rf.txt",
])
def test_upload_refuses_bad_names(inbox, name):
    before = sorted(p.name for p in inbox.root("demo").rglob("*"))
    with pytest.raises(FlowError):
        inbox.add_source("demo", name, "hello")
    assert sorted(p.name for p in inbox.root("demo").rglob("*")) == before


@pytest.mark.parametrize("text", ["", "  \n ", "a\x00b", "a\x1b[31mb", "\ud800", "x" * 200_001, "é" * 100_001])
def test_upload_refuses_bad_text(inbox, text):
    with pytest.raises(FlowError):
        inbox.add_source("demo", "a.txt", text)
    assert not (inbox.root("demo") / "sources/a.txt").exists()


def test_upload_does_not_follow_links(inbox, tmp_path):
    outside = tmp_path / "outside.txt"
    (inbox.root("demo") / "sources/link.txt").symlink_to(outside)
    (inbox.root("demo") / "sources/dangling.txt").symlink_to(tmp_path / "new.txt")
    for name in ("link.txt", "dangling.txt"):
        with pytest.raises(FlowError):
            inbox.add_source("demo", name, "hello")
    assert outside.read_text() == "outside" and not (tmp_path / "new.txt").exists()


def test_upload_refuses_a_linked_folder(inbox, tmp_path):
    import shutil

    shutil.rmtree(inbox.root("demo") / "sources")
    (tmp_path / "elsewhere").mkdir()
    (inbox.root("demo") / "sources").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(FlowError):
        inbox.add_source("demo", "a.txt", "hello")
    assert not list((tmp_path / "elsewhere").iterdir())


def test_uploads_cannot_fill_the_disk(inbox, monkeypatch):
    monkeypatch.setattr("labconnector.runner.MAX_SOURCE_FILES", 2)  # paid.txt is already there
    inbox.add_source("demo", "a.txt", "hello")
    with pytest.raises(FlowError, match="already holds"):
        inbox.add_source("demo", "b.txt", "hello")


def test_an_upload_stays_private_and_is_on_the_record(inbox):
    from labconnector.security import build_report

    inbox.add_source("demo", "a.txt", "private words")
    with pytest.raises(FlowError):
        inbox.read_file("demo", "sources/a.txt")
    assert "private words" not in (inbox.logs_dir / "audit.jsonl").read_text()
    runs = build_report(inbox.logs_dir)["flow_runs"]
    assert runs["by_flow"] == {"demo/add_source": 1}
    assert runs["list"][0]["params"]["name"] == "a.txt"


@pytest.mark.parametrize("value", ["../x", "/etc", "a/b", ".git", "''", "[sources]", "notes"])
def test_bad_inbox_is_refused(tmp_path, value):
    """'notes' is a fine folder name, but it is not private: deny_read does not list it."""
    (tmp_path / "f.yaml").write_text(
        f"projects:\n  demo:\n    inbox: {value}\n    deny_read: [sources, .git]\n    flows: {{}}\n")
    with pytest.raises(ConfigError):
        load_config(tmp_path / "f.yaml")


def test_example_config_accepts_uploaded_articles():
    proj = load_config(Path(__file__).resolve().parents[2] / "flows.example.yaml")["thesis-monitor"]
    assert proj.inbox == "sources"
    good = {"ticker": "BWXT", "price": "141.05", "file": "sources/BWXT_Fool_2026-12-23.txt"}
    assert build_steps(proj.flows["capture-dry-run"], good)[0][-1] == good["file"]
    for bad in ("sources/x.py", "data/x.txt", "sources/../llm.txt", "sources/x.txt.py"):
        with pytest.raises(FlowError):
            build_steps(proj.flows["capture-dry-run"], good | {"file": bad})


def test_add_source_is_offered_as_a_tool(inbox):
    import asyncio

    from labconnector.server import build_server

    names = {t.name for t in asyncio.run(build_server(inbox).list_tools())}
    assert "add_source" in names


def test_example_config_has_the_module_4_exam():
    flows = load_config(Path(__file__).resolve().parents[2] / "flows.example.yaml")["thesis-monitor"].flows
    assert build_steps(flows["exam"], {})[0][1:] == ["exam.py", "--runs", "1", "--model", "deepseek-v4-pro"]
    assert build_steps(flows["exam-one"], {"qid": "t05"})[0][3] == "t05"
    for flow, bad in (("exam", {"runs": "9"}), ("exam", {"model": "gpt"}), ("exam-one", {"qid": "t16"}), ("exam-one", {})):
        with pytest.raises(FlowError):
            build_steps(flows[flow], bad)
    assert not flows["exam-check"].uses_secrets
