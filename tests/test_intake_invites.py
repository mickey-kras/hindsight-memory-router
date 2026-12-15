"""Invites and the contributor tool (#1176): invite, join, send."""

from __future__ import annotations

import asyncio
import io
import ipaddress
import json
import re
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any, cast

import pytest

from memory_router import app as app_module
from memory_router import intake_invite_code
from memory_router.admin import AdminActor
from memory_router.cli import intake as intake_cli
from memory_router.cli import intake_client
from memory_router.db import SqliteDatabase
from memory_router.errors import HttpError
from memory_router.hindsight import HindsightGateway
from memory_router.intake import Intake
from memory_router.intake_admin import intake_admin_response
from memory_router.intake_contributors import ContributorDirectory
from memory_router.intake_invite_code import decode_invite, encode_invite, intake_url
from memory_router.intake_invites import IntakeInvites
from memory_router.intake_pipeline import IntakePipeline
from memory_router.intake_uploads import IntakeUploads
from memory_router.limits import HindsightLimitConfig
from memory_router.rate_limit import InMemoryRateLimiter
from tests.request_helpers import request
from tests.test_intake_uploads import (
    INTAKE_KEY,
    NOW,
    _config,
    _status,
    database,  # noqa: F401 - the fixture of the upload tests
)

URL = "https://intake.example"
ACTOR = AdminActor(token_scope="review")  # noqa: S106 - a scope name, not a secret
INVITE = {"display_name": "Carol Reader", "sources": ["books"]}


def _invites(db: SqliteDatabase, url: str | None = URL) -> IntakeInvites:
    directory = ContributorDirectory(_config(), db, 90)
    return IntakeInvites(directory, INTAKE_KEY.public_key(), InMemoryRateLimiter(), url)


class Router:
    """The two contributor routes, called in-process by the contributor tool."""

    def __init__(self, invites: IntakeInvites) -> None:
        self.invites = invites
        directory = invites.directory
        self.uploads = IntakeUploads(
            directory.config, directory.db, InMemoryRateLimiter(), INTAKE_KEY, directory
        )
        self.calls: list[str] = []

    def post(self, url: str, body: bytes, _content_type: str) -> intake_client.Reply:
        self.calls.append(url)
        return asyncio.run_coroutine_threadsafe(self._post(url, body), self.loop).result(10)

    async def _post(self, url: str, body: bytes) -> intake_client.Reply:
        try:
            if url == f"{URL}/v1/intake/enrolments":
                return intake_client.Reply(201, await self.invites.redeem(json.loads(body)))
            source = url.removeprefix(f"{URL}/v1/intake/sources/").removesuffix("/uploads")
            return intake_client.Reply(202, await self.uploads.receive(source, body))
        except HttpError as error:
            return intake_client.Reply(error.status, {"error": error.code})

    async def run(self, call: Any, *args: Any, **kwargs: Any) -> Any:
        self.loop = asyncio.get_running_loop()
        return await asyncio.to_thread(call, *args, poster=self.post, **kwargs)


def _epub(title: str = "A Field Guide", author: str = "Ann Writer") -> bytes:
    opf = (
        '<package xmlns="http://www.idpf.org/2007/opf" xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<metadata><dc:title>{title}</dc:title><dc:creator>{author}</dc:creator>"
        "<dc:identifier>urn:isbn:978-0-00-000000-2</dc:identifier></metadata>"
        '<manifest><item id="c" href="c.xhtml" media-type="application/xhtml+xml"/></manifest>'
        '<spine><itemref idref="c"/></spine></package>'
    )
    container = (
        '<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles>'
        '<rootfile full-path="book.opf"/></rootfiles></container>'
    )
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("mimetype", "application/epub+zip", compress_type=zipfile.ZIP_STORED)
        archive.writestr("META-INF/container.xml", container)
        archive.writestr("book.opf", opf)
        archive.writestr("c.xhtml", "<html><body><p>Chapter one.</p></body></html>")
    return data.getvalue()


async def test_from_invite_to_first_upload_with_join_then_send(
    database: SqliteDatabase,  # noqa: F811
    tmp_path: Path,
) -> None:
    invites = _invites(database)
    created = await invites.create(INVITE, "review")
    assert created["invite"].startswith("mri1.")
    assert created["invite_id"]
    router = Router(invites)
    home = tmp_path / "home"

    profile = await router.run(intake_client.join, created["invite"], home)
    assert profile["key_id"].startswith("carol-reader-")
    assert profile["sources"] == ["books"]
    assert (home / "key.pem").stat().st_mode & 0o777 == 0o600
    assert (home / "profile.json").stat().st_mode & 0o777 == 0o600
    # The private key stays on the machine: the router has the public key only.
    private = (home / "key.pem").read_text()
    async with database.transaction() as tx:
        row = await tx.fetchone("SELECT * FROM intake_contributors")
        token = await tx.fetchone("SELECT token_hash, used_at FROM intake_invites")
    assert row is not None
    assert token is not None
    assert token["used_at"]
    assert row["display_name"] == "Carol Reader"
    assert row["created_by"].startswith("invite:")
    assert decode_invite(created["invite"])["token"] not in json.dumps(dict(token))
    assert "PRIVATE" in private
    assert "PRIVATE" not in "\n".join(intake_client.status(home))

    book = tmp_path / "guide.epub"
    book.write_bytes(_epub())
    lines, accepted = await router.run(intake_client.send, [book], home)
    assert (lines, accepted) == (["guide.epub: accepted"], True)
    async with database.transaction() as tx:
        document = await tx.fetchone("SELECT title, contributor FROM intake_documents")
    assert document == {"title": "A Field Guide", "contributor": profile["key_id"]}
    again, accepted = await router.run(intake_client.send, [book], home)
    assert accepted is False
    assert "duplicate" in again[0]


@pytest.mark.parametrize("problem", ["unknown", "used", "expired", "malformed"])
async def test_an_invite_that_is_not_valid_gets_one_answer(
    database: SqliteDatabase,  # noqa: F811
    tmp_path: Path,
    problem: str,
) -> None:
    invites = _invites(database)
    created = await invites.create({**INVITE, "expires_in_hours": 1}, "review", NOW)
    fields = decode_invite(created["invite"])
    key = intake_client._public(intake_client.Ed25519PrivateKey.generate())
    body: Any = {"token": fields["token"], "public_key": key}
    at = NOW
    if problem == "unknown":
        body["token"] = "x" * 43
    elif problem == "used":
        await invites.redeem(dict(body), NOW)
        body["public_key"] = intake_client._public(intake_client.Ed25519PrivateKey.generate())
    elif problem == "expired":
        at = NOW + timedelta(hours=1)
    else:
        body = {"token": 7}
    assert await _status(invites.redeem(body, at)) == (403, "intake_invite_rejected")
    router = Router(invites)
    if problem == "used":
        with pytest.raises(intake_client.ClientError, match="used or expired"):
            await router.run(intake_client.join, created["invite"], tmp_path / "late")
        assert not (tmp_path / "late" / "key.pem").exists()


async def test_failed_enrolments_have_a_rate_limit_that_a_valid_invite_passes(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    invites = _invites(database)
    created = await invites.create(INVITE, "review", NOW)
    for _ in range(60):
        assert (await _status(invites.redeem({"token": "y" * 43, "public_key": "z" * 44}, NOW)))[
            0
        ] == 403
    limited = invites.redeem({"token": "y" * 43, "public_key": "z" * 44}, NOW)
    assert await _status(limited) == (429, "intake_rate_limited")
    key = intake_client._public(intake_client.Ed25519PrivateKey.generate())
    token = decode_invite(created["invite"])["token"]
    enrolled = await invites.redeem({"token": token, "public_key": key}, NOW)
    assert enrolled["sources"] == ["books"]


async def test_a_key_that_is_not_valid_does_not_use_the_invite(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    invites = _invites(database)
    created = await invites.create({**INVITE, "key_days": 7}, "review", NOW)
    token = decode_invite(created["invite"])["token"]
    bad = invites.redeem({"token": token, "public_key": "A" * 44}, NOW)
    assert await _status(bad) == (400, "invalid_request")
    key = intake_client._public(intake_client.Ed25519PrivateKey.generate())
    enrolled = await invites.redeem({"token": token, "public_key": key}, NOW)
    # The lifetime of the invite replaces the default of the install.
    assert enrolled["expires_at"] == "2026-12-08T00:00:00.000Z"


@pytest.mark.parametrize(
    "body",
    [
        {"sources": ["books"]},
        {**INVITE, "sources": ["films"]},
        {**INVITE, "display_name": "   "},
        {**INVITE, "expires_in_hours": 500},
        {**INVITE, "key_days": 0},
    ],
)
async def test_an_invite_request_that_is_not_valid_is_refused(
    database: SqliteDatabase,  # noqa: F811
    body: dict[str, Any],
) -> None:
    assert await _status(_invites(database).create(body, "review")) == (400, "invalid_request")


async def test_an_invite_needs_the_intake_url(
    database: SqliteDatabase,  # noqa: F811
) -> None:
    assert await _status(_invites(database, None).create(INVITE, "review")) == (
        409,
        "intake_url_not_configured",
    )
    with pytest.raises(ValueError, match="must use https"):
        _invites(database, "ftp://intake.example")


async def test_send_asks_for_a_title_and_sends_nothing(
    database: SqliteDatabase,  # noqa: F811
    tmp_path: Path,
) -> None:
    invites = _invites(database)
    router = Router(invites)
    home = tmp_path / "home"
    await router.run(intake_client.join, (await invites.create(INVITE, "review"))["invite"], home)
    book, notes = tmp_path / "guide.epub", tmp_path / "notes.txt"
    book.write_bytes(_epub())
    notes.write_text("Plain notes.")
    router.calls.clear()
    with pytest.raises(intake_client.ClientError, match="notes.txt: the file has no title"):
        await router.run(intake_client.send, [book, notes], home)
    assert router.calls == []
    lines, accepted = await router.run(
        intake_client.send, [notes], home, title="Notes", metadata={"author": "Carol"}
    )
    assert accepted
    assert lines == ["notes.txt: accepted"]
    with pytest.raises(intake_client.ClientError, match="format must be one of"):
        await router.run(intake_client.send, [tmp_path / "x.docx"], home)


async def test_the_tool_names_each_refusal_and_warns_before_the_key_expires(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / "key.pem").write_bytes(
        intake_client.Ed25519PrivateKey.generate().private_bytes(
            intake_client.serialization.Encoding.PEM,
            intake_client.serialization.PrivateFormat.PKCS8,
            intake_client.serialization.NoEncryption(),
        )
    )
    profile = {
        "url": URL,
        "intake_public_key": decode_invite(_invite_string())["intake_public_key"],
        "sources": ["books", "docs"],
        "key_id": "carol-1",
        "expires_at": "2026-12-05T00:00:00.000Z",
    }
    (home / "profile.json").write_text(json.dumps(profile))
    note = tmp_path / "n.txt"
    note.write_text("Text.")
    with pytest.raises(intake_client.ClientError, match="give --source"):
        intake_client.send([note], home, title="N")
    with pytest.raises(intake_client.ClientError, match="no source films"):
        intake_client.send([note], home, title="N", source="films")
    replies = {
        (409, "intake_duplicate"): "duplicate",
        (413, "intake_upload_too_large"): "too large",
        (415, "intake_format_rejected"): "wrong format",
        (429, "intake_rate_limited"): "rate limit",
        (403, "contributor_key_expired"): "key expired",
        (500, ""): "refused (500 no code)",
    }
    for (status, code), text in replies.items():
        reply = intake_client.Reply(status, {"error": code} if code else {})
        lines, accepted = intake_client.send(
            [note], home, title="N", source="docs", poster=lambda *_, r=reply: r
        )
        assert accepted is False
        assert text in lines[0]
        assert lines[-1].startswith("warning: your key is expired")
    # A network failure on a later file keeps the results of the earlier files.
    books = [tmp_path / name for name in ("first.epub", "other.epub", "last.epub")]
    for book in books:
        book.write_bytes(_epub(book.stem))
    sent: list[int] = []

    def flaky(*_: object) -> intake_client.Reply:
        sent.append(1)
        if len(sent) == 2:
            raise intake_client.ClientError("cannot reach the intake at https://intake.example")
        return intake_client.Reply(202, {})

    lines, accepted = intake_client.send(books, home, source="docs", poster=flaky)
    assert accepted is False
    assert len(sent) == 2
    assert lines[:3] == [
        "first.epub: accepted",
        "other.epub: not sent: cannot reach the intake at https://intake.example",
        "last.epub: not tried",
    ]
    assert "expires in 4 days" in str(
        intake_client.expiry_warning(profile, NOW.replace(day=1) + timedelta(hours=1))
    )
    assert intake_client.expiry_warning({**profile, "expires_at": "2027-06-01T00:00:00Z"}) is None
    monkeypatch.setenv(intake_client.HOME_ENV, str(home))
    assert intake_client.home() == home
    assert intake_cli.main(["status"]) == 0
    assert intake_cli.main(["send", str(tmp_path / "missing.txt"), "--source", "docs"]) == 1


def _invite_string() -> str:
    raw = INTAKE_KEY.public_key().public_bytes_raw()
    return encode_invite(
        {
            "url": URL,
            "intake_public_key": __import__("base64").b64encode(raw).decode(),
            "sources": ["books"],
            "token": "t" * 43,
            "expires": "2026-12-02T00:00:00.000Z",
        }
    )


@pytest.mark.parametrize(
    "invite",
    ["nonsense", "mri1.!!!", "mri1.e30", encode_invite({"url": "ftp://x", "sources": []})],
)
def test_a_damaged_invite_is_refused_before_a_key_is_made(invite: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="invite"):
        intake_client.join(invite, tmp_path / "home")
    assert not (tmp_path / "home").exists()
    assert intake_cli.main(["join", invite, "--home", str(tmp_path / "home")]) == 1


def test_join_does_not_replace_a_profile_and_reports_an_unreachable_intake(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / "profile.json").write_text("{}")
    invite_string_value = _invite_string()
    with pytest.raises(intake_client.ClientError, match="already has a profile"):
        intake_client.join(invite_string_value, home)

    def down(*_: Any) -> intake_client.Reply:
        raise intake_client.ClientError("cannot reach the intake")

    invite_string_value_2 = _invite_string()
    with pytest.raises(intake_client.ClientError, match="cannot reach.*run the same join"):
        intake_client.join(invite_string_value_2, tmp_path / "other", poster=down)
    # The router can have the key already, so the key stays for the next try.
    assert (tmp_path / "other" / "key.pem").exists()
    with pytest.raises(intake_client.ClientError, match="no profile"):
        intake_client.status(tmp_path / "empty")


async def test_the_routes_make_and_redeem_an_invite(
    database: SqliteDatabase,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    invites = _invites(database)
    directory = invites.directory
    pipeline = IntakePipeline(
        directory.config,
        database,
        INTAKE_KEY,
        cast(HindsightGateway, None),
        HindsightLimitConfig(),
        directory,
    )

    async def json_body(_request: Any) -> Any:
        return INVITE

    created = await intake_admin_response(
        request("POST", "/admin/intake/invites", body=INVITE),
        "/admin/intake/invites",
        ACTOR,
        pipeline,
        None,
        json_body,
        invites,
    )
    assert created is not None
    assert created.status_code == 201
    token = decode_invite(json.loads(bytes(created.body))["invite"])["token"]
    uploads = Router(invites).uploads
    monkeypatch.setattr(
        app_module.runtime,
        "intake",
        Intake(directory.config, uploads, pipeline, None, directory, invites),
    )
    key = intake_client._public(intake_client.Ed25519PrivateKey.generate())
    path = "/v1/intake/enrolments"
    enrolled = await app_module.dispatch(
        "x", request("POST", path, body={"token": token, "public_key": key})
    )
    assert enrolled.status_code == 201
    assert enrolled.headers["cache-control"] == "no-store"
    # The same token with the same key gets the same answer again, and not a second key.
    again = await app_module.dispatch(
        "x", request("POST", path, body={"token": token, "public_key": key})
    )
    assert bytes(again.body) == bytes(enrolled.body)
    other = intake_client._public(intake_client.Ed25519PrivateKey.generate())
    for method, body, status in (
        ("POST", {"token": token, "public_key": other}, 403),
        ("POST", b"not json", 403),
        ("POST", b"x" * 2000, 413),
        ("GET", None, 405),
    ):
        request_value = request(method, path, body=body)
        with pytest.raises(HttpError) as error:
            await app_module.dispatch("x", request_value)
        assert error.value.status == status


class _Response(io.BytesIO):
    status = 201

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def test_post_turns_each_network_outcome_into_a_reply_or_a_clear_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import urllib.error
    import urllib.request

    outcomes: list[Any] = [
        _Response(b'{"key_id": "carol-1"}'),
        _Response(b"[1]"),
        urllib.error.HTTPError(URL, 403, "no", {}, io.BytesIO(b'{"error": "x"}')),  # type: ignore[arg-type]
        urllib.error.HTTPError(URL, 502, "no", {}, io.BytesIO(b"<html>")),  # type: ignore[arg-type]
        urllib.error.URLError("down"),
    ]

    def urlopen(*_: Any, **__: Any) -> Any:
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    target = f"{URL}/v1/intake/enrolments"
    assert intake_client.post(target, b"{}", "application/json").body == {"key_id": "carol-1"}
    assert intake_client.post(target, b"{}", "application/json").body == {}
    refused = intake_client.post(target, b"{}", "application/json")
    assert (refused.status, refused.code) == (403, "x")
    assert intake_client.post(target, b"{}", "application/json").code == ""
    with pytest.raises(intake_client.ClientError, match=f"cannot reach the intake at {URL}$"):
        intake_client.post(target, b"{}", "application/json")
    with pytest.raises(intake_client.ClientError, match="must use https"):
        intake_client.post("file:///etc/hosts", b"", "text/plain")
    # Plain HTTP shows the invite token to the network: no request goes out.
    with pytest.raises(intake_client.ClientError, match="must use https"):
        intake_client.post("http://intake.example/v1/intake/enrolments", b"{}", "application/json")


def test_the_shared_address_space_is_the_tailnet_range_and_nothing_else() -> None:
    tailnet = ipaddress.ip_network("100.64.0.0/10")
    for high in range(256):
        for low in range(256):
            for tail in ("0.0", "1.2", "255.255"):
                address = ipaddress.ip_address(f"{high}.{low}.{tail}")
                assert intake_invite_code._shared(address) == (address in tailnet), address
    for text in ("::1", "fd00::1", "fe80::1", "2001:db8::1", "2606:4700::1", "::"):
        assert intake_invite_code._shared(ipaddress.ip_address(text)) is False


@pytest.mark.parametrize(
    ("url", "valid"),
    [
        ("https://intake.example", True),
        ("http://localhost:8080", True),
        ("http://127.0.0.1:8080", True),
        ("http://[::1]:8080", True),
        ("http://192.168.1.20:8080", True),
        ("http://10.0.0.5", True),
        ("http://100.101.102.103:8080", True),
        ("http://100.64.0.0", True),
        ("http://100.127.255.255", True),
        ("http://100.63.255.255", False),
        ("http://224.0.0.1", False),
        ("http://intake.example", False),
        ("http://8.8.8.8", False),
        ("http://100.128.0.1", False),
        ("http://localhost.example", False),
        ("ftp://localhost", False),
        ("https://user@intake.example", False),
        ("https://intake.example/?a=1", False),
    ],
)
def test_plain_http_is_only_for_a_local_or_private_address(url: str, valid: bool) -> None:
    if valid:
        assert intake_url(url) == url
    else:
        with pytest.raises(ValueError, match="intake URL"):
            intake_url(url)


def test_the_profile_folder_follows_the_platform(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv(intake_client.HOME_ENV, raising=False)
    assert intake_client.home(tmp_path) == tmp_path
    assert intake_client.home() == Path.home() / ".config" / "memory-router-intake"
    monkeypatch.setattr(intake_client.sys, "platform", "win32")
    monkeypatch.setenv("APPDATA", str(tmp_path))
    assert intake_client.home() == tmp_path / "memory-router-intake"


def test_send_reads_pdf_metadata_and_ignores_files_without_any(tmp_path: Path) -> None:
    from pypdf import PdfWriter

    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.add_metadata({"/Title": "A  PDF Guide", "/Author": "Ann Writer"})
    data = io.BytesIO()
    writer.write(data)
    assert intake_client.file_metadata("pdf", data.getvalue()) == {
        "title": "A PDF Guide",
        "author": "Ann Writer",
    }
    bare = PdfWriter()
    bare.add_blank_page(width=72, height=72)
    plain = io.BytesIO()
    bare.write(plain)
    assert "title" not in intake_client.file_metadata("pdf", plain.getvalue())
    for format_, file in (("pdf", b"not a pdf"), ("epub", b"not a zip"), ("txt", b"text")):
        assert intake_client.file_metadata(format_, file) == {}
    empty = tmp_path / "empty.txt"
    empty.write_bytes(b"")
    with pytest.raises(intake_client.ClientError, match="the file is empty"):
        intake_client.prepare(empty, "T", {})
    with pytest.raises(intake_client.ClientError, match="cannot read the file"):
        intake_client.prepare(tmp_path / "missing.txt", "T", {})
    note = tmp_path / "n.txt"
    note.write_text("Text.")
    value = {str(n): "v" for n in range(21)}
    with pytest.raises(intake_client.ClientError, match="title or the metadata is not valid"):
        intake_client.prepare(note, "T", value)


def test_a_damaged_profile_or_key_stops_send_with_a_clear_error(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    note = tmp_path / "n.txt"
    note.write_text("Text.")
    (home / "profile.json").write_text('{"url": "https://intake.example"}')
    with pytest.raises(intake_client.ClientError, match="profile in .* is damaged"):
        intake_client.send([note], home, title="N")
    profile = {
        "url": URL,
        "intake_public_key": decode_invite(_invite_string())["intake_public_key"],
        "sources": ["books"],
        "key_id": "carol-1",
    }
    (home / "profile.json").write_text(json.dumps(profile))
    with pytest.raises(intake_client.ClientError, match="key or the profile in .* is damaged"):
        intake_client.send([note], home, title="N")
    (home / "key.pem").write_bytes(intake_cli._private_pem(intake_cli.X25519PrivateKey.generate()))
    with pytest.raises(intake_client.ClientError, match="the key in .* is damaged"):
        intake_client.send([note], home, title="N")
    with pytest.raises(intake_client.ClientError, match="--title applies to one file"):
        intake_client.send([note, note], home, title="N")
    assert intake_client.expiry_warning(profile) is None
    assert intake_client.expiry_warning({**profile, "expires_at": "soon"}) is None
    assert "unknown" in "\n".join(intake_client.status(home))


def test_join_reports_each_refusal_of_the_router(tmp_path: Path) -> None:
    # A final refusal removes the key. Another answer keeps it for the next try.
    replies = [
        (intake_client.Reply(429, {"error": "intake_rate_limited"}), "too many attempts", True),
        (
            intake_client.Reply(400, {"error": "invalid_request"}),
            "refused the enrolment (400",
            False,
        ),
        (intake_client.Reply(409, {"error": "intake_contributor_exists"}), "refused", False),
        (intake_client.Reply(502, {}), "did not complete the enrolment (502)", True),
        (intake_client.Reply(201, {}), "did not complete the enrolment (201)", True),
    ]
    for number, (reply, text, kept) in enumerate(replies):
        home = tmp_path / str(number)
        invite_string_value_5 = _invite_string()
        with pytest.raises(intake_client.ClientError, match=re.escape(text)):
            intake_client.join(invite_string_value_5, home, poster=lambda *_, r=reply: r)
        assert (home / "key.pem").exists() is kept
    (tmp_path / "0" / "key.pem").write_text("not a key")
    invite_string_value_3 = _invite_string()
    with pytest.raises(intake_client.ClientError, match="the key in .* is damaged"):
        intake_client.join(invite_string_value_3, tmp_path / "0")
    (tmp_path / "3" / "key.pem").write_bytes(
        intake_cli._private_pem(intake_cli.X25519PrivateKey.generate())
    )
    invite_string_value_4 = _invite_string()
    with pytest.raises(intake_client.ClientError, match="the key in .* is damaged"):
        intake_client.join(invite_string_value_4, tmp_path / "3")
    damaged = decode_invite(_invite_string())
    damaged["intake_public_key"] = "AAAA"
    encode_invite_value = encode_invite(damaged)
    with pytest.raises(intake_client.ClientError, match="invite is damaged"):
        intake_client.join(encode_invite_value, tmp_path / "bad")
    encode_invite_value_2 = encode_invite({**damaged, "url": "https://x.example/?a=1"})
    with pytest.raises(ValueError, match="no query"):
        decode_invite(encode_invite_value_2)


async def test_a_join_that_lost_its_answer_continues_with_the_same_key(
    database: SqliteDatabase,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    invites = _invites(database)
    router = Router(invites)
    invite = (await invites.create(INVITE, "review"))["invite"]
    home = tmp_path / "home"
    answers = 0

    def lossy(url: str, body: bytes, content_type: str) -> intake_client.Reply:
        nonlocal answers
        reply = router.post(url, body, content_type)
        answers += 1
        if answers == 1:
            # The router enrolled the key, but the answer did not arrive.
            raise intake_client.ClientError("cannot reach the intake")
        return reply

    router.loop = asyncio.get_running_loop()
    with pytest.raises(intake_client.ClientError, match="run the same join command again"):
        await asyncio.to_thread(intake_client.join, invite, home, lossy)
    first_key = (home / "key.pem").read_bytes()
    # The next try cannot write the profile: the key stays again.
    real_replace = intake_client.os.replace

    def full_disk(*_: Any) -> None:
        raise OSError("no space")

    monkeypatch.setattr(intake_client.os, "replace", full_disk)
    with pytest.raises(intake_client.ClientError, match="cannot write the profile"):
        await asyncio.to_thread(intake_client.join, invite, home, lossy)
    monkeypatch.setattr(intake_client.os, "replace", real_replace)
    profile = await asyncio.to_thread(intake_client.join, invite, home, lossy)
    assert (home / "key.pem").read_bytes() == first_key
    async with database.transaction() as tx:
        rows = await tx.fetchall("SELECT key_id FROM intake_contributors")
    assert [row["key_id"] for row in rows] == [profile["key_id"]]
    # After a revocation the invite does not give the answer again.
    await invites.directory.revoke(profile["key_id"], "review")
    token = decode_invite(invite)["token"]
    public = intake_client._public(intake_client._signing_key(home))
    for key in (public, "not base64!" * 4):
        assert await _status(invites.redeem({"token": token, "public_key": key})) == (
            403,
            "intake_invite_rejected",
        )


async def test_send_shows_a_renewal_of_the_key(
    database: SqliteDatabase,  # noqa: F811
    tmp_path: Path,
) -> None:
    invites = _invites(database)
    router = Router(invites)
    home = tmp_path / "home"
    profile = await router.run(
        intake_client.join,
        (await invites.create({**INVITE, "key_days": 5}, "review"))["invite"],
        home,
    )
    assert "expires in" in str(intake_client.expiry_warning(profile))
    await invites.directory.renew(profile["key_id"], "review")
    note = tmp_path / "n.txt"
    note.write_text("Text.")
    lines, accepted = await router.run(intake_client.send, [note], home, title="N")
    # The router gave the new expiry with the accepted upload, so the warning is gone.
    assert (lines, accepted) == (["n.txt: accepted"], True)
    renewed = intake_client.load_profile(home)
    assert renewed["expires_at"] != profile["expires_at"]
    assert (home / "profile.json").stat().st_mode & 0o777 == 0o600
    assert "(at the last join or upload)" in intake_client.status(home)[3]
