"""The command that gives an agent host its token for an enrolment code (#1246)."""

from __future__ import annotations

import io
import stat
from pathlib import Path

import httpx
import pytest

from memory_router.cli import enrol as cli

ROUTER = "https://router.example"
ANSWER = {"principal_id": "agent-one", "key_id": "k" * 32, "token": "mr_" + "k" * 32 + "_secret"}


def _client(handler: object) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))  # type: ignore[arg-type]


def test_enrol_sends_the_code_and_reads_the_token() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=ANSWER)

    assert cli.enrol(ROUTER + "/", "mre_code", _client(handler)) == ANSWER
    assert str(seen[0].url) == ROUTER + "/auth/enrol"
    assert seen[0].content == b'{"code":"mre_code"}'


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (httpx.Response(401, json={"error": "enrolment_refused"}), "HTTP 401"),
        (httpx.Response(200, text="no"), "not an enrolment"),
        (httpx.Response(200, json={"principal_id": "a"}), "not an enrolment"),
        (httpx.ConnectError("down"), "ConnectError"),
    ],
)
def test_enrol_reports_a_refusal_without_the_code(answer: object, message: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if isinstance(answer, Exception):
            raise answer
        assert isinstance(answer, httpx.Response)
        return answer

    client_value = _client(handler)
    with pytest.raises(RuntimeError, match=message) as raised:
        cli.enrol(ROUTER, "mre_code", client_value)
    assert "mre_code" not in str(raised.value)


def test_enrol_refuses_plain_http_to_a_remote_host() -> None:
    with pytest.raises(ValueError):
        cli.enrol("http://router.example", "mre_code")


def test_main_writes_the_token_to_a_private_new_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "enrol", lambda router, code: {**ANSWER, "seen": f"{router} {code}"})
    monkeypatch.setattr("sys.stdin", io.StringIO("mre_code\n"))
    target = tmp_path / "token"
    assert cli.main(["--router", ROUTER, "--token-file", str(target)]) == 0
    assert target.read_text() == ANSWER["token"] + "\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "enrolled agent-one" in captured.err
    assert ANSWER["token"] not in captured.err

    # An existing file stays as it is, and the command does not use the code.
    used: list[str] = []
    monkeypatch.setattr(cli, "enrol", lambda router, code: used.append(code) or ANSWER)
    for path in (target, tmp_path / "no-directory" / "token"):
        monkeypatch.setattr("sys.stdin", io.StringIO("mre_code\n"))
        assert cli.main(["--router", ROUTER, "--token-file", str(path)]) == 1
        assert "memory-router-enrol:" in capsys.readouterr().err
    assert used == []
    assert target.read_text() == ANSWER["token"] + "\n"

    # A refused code leaves no file, so the next try can use the same path.
    def refuse(router: str, code: str) -> dict[str, str]:
        raise RuntimeError("the router refused the enrolment (HTTP 401)")

    monkeypatch.setattr(cli, "enrol", refuse)
    monkeypatch.setattr("sys.stdin", io.StringIO("mre_code\n"))
    again = tmp_path / "again"
    assert cli.main(["--router", ROUTER, "--token-file", str(again)]) == 1
    assert not again.exists()


def test_main_prints_the_token_or_the_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "enrol", lambda router, code: ANSWER)
    monkeypatch.setattr("sys.stdin", io.StringIO("mre_code\n"))
    assert cli.main(["--router", ROUTER]) == 0
    assert capsys.readouterr().out == ANSWER["token"] + "\n"

    monkeypatch.setattr("sys.stdin", io.StringIO("\n"))
    assert cli.main(["--router", ROUTER]) == 1
    assert "standard input" in capsys.readouterr().err

    def refuse(router: str, code: str) -> dict[str, str]:
        raise RuntimeError("the router refused the enrolment (HTTP 401)")

    monkeypatch.setattr(cli, "enrol", refuse)
    monkeypatch.setattr("sys.stdin", io.StringIO("mre_code\n"))
    assert cli.main(["--router", ROUTER]) == 1
    assert "HTTP 401" in capsys.readouterr().err
