"""The contributor side of knowledge intake (#1176): join with an invite, then send files.

This module runs on the contributor machine, also on Windows, so it imports
nothing of the router service. The private key never leaves the machine.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from typing import Any
from urllib.parse import quote
from xml.etree import ElementTree  # nosec B405 - expat 2.4+ limits entity expansion

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from memory_router.intake_envelope import UploadHeader, seal
from memory_router.intake_invite_code import decode_invite

HOME_ENV = "MEMORY_ROUTER_INTAKE_HOME"
WARNING_DAYS = 14
_TIMEOUT_SECONDS = 120
# The files of a contributor folder: the signing key and the answer of the join.
_PEM_FILE = "key.pem"
_PROFILE_FILE = "profile.json"
_FORMATS = ("txt", "md", "epub", "pdf")
_DC = "{http://purl.org/dc/elements/1.1/}"
_CONTAINER = "{urn:oasis:names:tc:opendocument:xmlns:container}"
_ISBN = re.compile(r"(?:97[89][- ]?)?(?:\d[- ]?){9}[\dXx]")
# What the contributor reads for each answer of the router.
_RESULTS = {
    "intake_duplicate": "duplicate: the source already has this file",
    "intake_upload_too_large": "too large for this source",
    "intake_format_rejected": "wrong format: the source does not accept this file type",
    "intake_rate_limited": "rate limit: try again later",
    "contributor_key_expired": "key expired: ask the operator to renew your key",
    "contributor_key_rejected": "key rejected: ask the operator for a new invite",
    "intake_source_not_found": "the source does not exist: ask the operator for a new invite",
    "invalid_envelope": "the router could not read the upload",
}


class ClientError(ValueError):
    """A problem that the contributor can read and act on."""


@dataclass(frozen=True, slots=True)
class Reply:
    status: int
    body: dict[str, Any]

    @property
    def code(self) -> str:
        return str(self.body.get("error", ""))


def home(explicit: Path | None = None) -> Path:
    """The folder of the profile and the key: an option, the environment, or the user folder."""
    if explicit is not None:
        return explicit
    if os.environ.get(HOME_ENV):
        return Path(os.environ[HOME_ENV])
    if sys.platform == "win32" and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / "memory-router-intake"
    return Path.home() / ".config" / "memory-router-intake"


def post(url: str, body: bytes, content_type: str) -> Reply:
    """One POST. An HTTP error status is a reply, and a network failure is a ClientError."""
    if not url.startswith(("https://", "http://")):
        raise ClientError("the intake URL must be an http or https URL")
    request = urllib.request.Request(  # noqa: S310 - the scheme is checked above
        url, data=body, method="POST", headers={"Content-Type": content_type}
    )
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS) as response:  # noqa: S310  # nosec B310
            return Reply(response.status, _json(response.read()))
    except urllib.error.HTTPError as error:
        return Reply(error.code, _json(error.read()))
    # URLError and TimeoutError are kinds of OSError.
    except OSError as exc:
        raise ClientError(f"cannot reach the intake at {url.split('/v1/')[0]}") from exc


def _json(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _write_private(path: Path, data: bytes) -> None:
    """Create the file with mode 0600. An existing file is an error."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)


def _public(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


# The router gave a final answer: this invite does not enroll this key.
_REFUSED = frozenset({400, 403, 409})


def _signing_key(folder: Path) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key((folder / _PEM_FILE).read_bytes(), password=None)
    except (OSError, ValueError) as exc:
        raise ClientError(f"the key in {folder} is damaged") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ClientError(f"the key in {folder} is damaged")
    return key


def _new_key(folder: Path) -> Ed25519PrivateKey:
    folder.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        folder.chmod(0o700)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    # The key is on disk before the router knows it, so an enrolled key is never lost.
    _write_private(folder / _PEM_FILE, pem)
    return key


def _save_profile(folder: Path, profile: dict[str, Any]) -> None:
    """Write the profile with mode 0600, in one step, so a failure keeps the old file."""
    temporary = folder / "profile.json.tmp"
    temporary.unlink(missing_ok=True)
    _write_private(temporary, json.dumps(profile, indent=2).encode())
    os.replace(temporary, folder / _PROFILE_FILE)


def join(invite: str, folder: Path, poster: Any = post) -> dict[str, Any]:
    """Make the signing key here, enroll its public key with the invite, and write the profile.

    A join that stopped after the key was made continues with that key. The router gives
    the same answer again for the same invite and the same key, so a lost answer or a
    profile that was not written does not use up the invite.
    """
    fields = decode_invite(invite)
    profile_path, key_path = folder / _PROFILE_FILE, folder / _PEM_FILE
    if profile_path.exists():
        raise ClientError(f"{folder} already has a profile; use another --home to join again")
    try:
        X25519PublicKey.from_public_bytes(
            base64.b64decode(fields["intake_public_key"], validate=True)
        )
    except ValueError as exc:
        raise ClientError("the invite is damaged") from exc
    key = _signing_key(folder) if key_path.exists() else _new_key(folder)
    body = json.dumps({"token": fields["token"], "public_key": _public(key)}).encode()
    try:
        reply = poster(f"{fields['url']}/v1/intake/enrolments", body, "application/json")
    except ClientError as exc:
        # The router can have the key already. The key stays for the next try.
        raise ClientError(f"{exc}. The key is saved: run the same join command again") from exc
    if reply.status != 201 or not isinstance(reply.body.get("key_id"), str):
        if reply.status in _REFUSED:
            key_path.unlink(missing_ok=True)
        raise ClientError(_join_failure(reply))
    profile = {
        "url": fields["url"],
        "intake_public_key": fields["intake_public_key"],
        "sources": reply.body.get("sources") or fields["sources"],
        "key_id": reply.body["key_id"],
        "expires_at": reply.body.get("expires_at"),
    }
    try:
        _save_profile(folder, profile)
    except OSError as exc:
        raise ClientError(
            f"cannot write the profile in {folder}. The key is saved: run the same join command again"
        ) from exc
    return profile


def _join_failure(reply: Reply) -> str:
    if reply.code == "intake_invite_rejected":
        return "the invite is not valid: it is used or expired. Ask the operator for a new invite"
    if reply.status == 429:
        return "too many attempts: run the same join command again later"
    if reply.status not in _REFUSED:
        return f"the router did not complete the enrolment ({reply.status}): run the same join command again"
    return f"the router refused the enrolment ({reply.status} {reply.code or 'no code'})"


def load_profile(folder: Path) -> dict[str, Any]:
    try:
        profile = json.loads((folder / _PROFILE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ClientError(
            f"no profile in {folder}: run `memory-router-intake join <invite>`"
        ) from exc
    wanted = ("url", "intake_public_key", "sources", "key_id")
    if not isinstance(profile, dict) or any(name not in profile for name in wanted):
        raise ClientError(f"the profile in {folder} is damaged")
    return profile


def expiry_warning(profile: dict[str, Any], now: datetime | None = None) -> str | None:
    """A line for a key that expires soon or is expired, or None."""
    value = profile.get("expires_at")
    if not isinstance(value, str):
        return None
    try:
        expires = datetime.fromisoformat(value)
    except ValueError:
        return None
    left = expires - (now or datetime.now(UTC))
    if left <= timedelta(0):
        return "warning: your key is expired. Ask the operator to renew it."
    if left <= timedelta(days=WARNING_DAYS):
        return f"warning: your key expires in {left.days + 1} days. Ask the operator to renew it."
    return None


def status(folder: Path) -> list[str]:
    """The profile for the contributor: never the private key."""
    profile = load_profile(folder)
    lines = [
        f"intake:  {profile['url']}",
        f"key ID:  {profile['key_id']}",
        f"sources: {', '.join(profile['sources'])}",
        # The router is the authority. This value is from the last join or accepted upload.
        f"expires: {profile.get('expires_at') or 'unknown'} (at the last join or upload)",
    ]
    warning = expiry_warning(profile)
    return [*lines, warning] if warning else lines


def _text(element: ElementTree.Element | None) -> str:
    return " ".join((element.text or "").split()) if element is not None else ""


def _epub_metadata(file: bytes) -> dict[str, str]:
    try:
        with zipfile.ZipFile(BytesIO(file)) as archive:
            container = ElementTree.fromstring(archive.read("META-INF/container.xml"))  # noqa: S314  # nosec B314
            rootfile = container.find(f".//{_CONTAINER}rootfile")
            path = rootfile.get("full-path", "") if rootfile is not None else ""
            package = ElementTree.fromstring(archive.read(path))  # noqa: S314  # nosec B314
    except (zipfile.BadZipFile, ElementTree.ParseError, KeyError, OSError):
        return {}
    found = {
        "title": _text(package.find(f".//{_DC}title")),
        "author": _text(package.find(f".//{_DC}creator")),
    }
    for identifier in package.iter(f"{_DC}identifier"):
        match = _ISBN.search(_text(identifier))
        if match:
            found["isbn"] = match.group(0)
            break
    return {key: value for key, value in found.items() if value}


def _pdf_metadata(file: bytes) -> dict[str, str]:
    try:
        from pypdf import PdfReader

        information = PdfReader(BytesIO(file)).metadata
    except Exception:  # noqa: BLE001 - a PDF without readable metadata has none
        return {}
    if information is None:
        return {}
    found = {"title": information.title, "author": information.author}
    return {key: " ".join(str(value).split()) for key, value in found.items() if value}


def file_metadata(format_: str, file: bytes) -> dict[str, str]:
    """Title, author and ISBN from the file itself, when it has them."""
    if format_ == "epub":
        return _epub_metadata(file)
    if format_ == "pdf":
        return _pdf_metadata(file)
    return {}


@dataclass(frozen=True, slots=True)
class Prepared:
    path: Path
    file: bytes
    header: UploadHeader


def prepare(path: Path, title: str | None, overrides: dict[str, str]) -> Prepared:
    """Read one file and build its header. A file without a title is an error."""
    format_ = path.suffix.removeprefix(".").lower()
    if format_ not in _FORMATS:
        raise ClientError(f"{path.name}: the format must be one of {', '.join(_FORMATS)}")
    try:
        file = path.read_bytes()
    except OSError as exc:
        raise ClientError(f"{path.name}: cannot read the file") from exc
    if not file:
        raise ClientError(f"{path.name}: the file is empty")
    found = file_metadata(format_, file)
    final_title = title or found.pop("title", "")
    found.pop("title", None)
    if not final_title:
        raise ClientError(f"{path.name}: the file has no title; give --title")
    try:
        header = UploadHeader(
            filename=path.name,
            format=format_,
            title=final_title[:500],
            metadata={**found, **overrides},
            file_sha256=hashlib.sha256(file).hexdigest(),
            size=len(file),
        )
    except ValueError as exc:
        raise ClientError(f"{path.name}: the title or the metadata is not valid") from exc
    return Prepared(path, file, header)


def _source(profile: dict[str, Any], source: str | None) -> str:
    sources = [str(item) for item in profile["sources"]]
    if source is None and len(sources) == 1:
        return sources[0]
    if source is None:
        raise ClientError(f"give --source: your key has {', '.join(sources)}")
    if source not in sources:
        raise ClientError(f"your key has no source {source}: it has {', '.join(sources)}")
    return source


def _send_keys(folder: Path, profile: dict[str, Any]) -> tuple[Ed25519PrivateKey, X25519PublicKey]:
    """The signing key of the contributor and the public key of the intake."""
    try:
        signing_key = serialization.load_pem_private_key(
            (folder / _PEM_FILE).read_bytes(), password=None
        )
        intake_key = X25519PublicKey.from_public_bytes(
            base64.b64decode(profile["intake_public_key"], validate=True)
        )
    except (OSError, ValueError) as exc:
        raise ClientError(f"the key or the profile in {folder} is damaged") from exc
    if not isinstance(signing_key, Ed25519PrivateKey):
        raise ClientError(f"the key in {folder} is damaged")
    return signing_key, intake_key


def send(
    paths: list[Path],
    folder: Path,
    *,
    source: str | None = None,
    title: str | None = None,
    metadata: dict[str, str] | None = None,
    poster: Any = post,
) -> tuple[list[str], bool]:
    """Seal and upload each file. Returns one line for each file, and True if all were accepted.

    Every file is read and checked first, so a file without a title sends nothing. A network
    failure stops the batch: the lines show the earlier results and the files that were not sent.
    """
    profile = load_profile(folder)
    target = _source(profile, source)
    if title and len(paths) > 1:
        raise ClientError("--title applies to one file; send the files one at a time")
    prepared = [prepare(path, title, metadata or {}) for path in paths]
    signing_key, intake_key = _send_keys(folder, profile)
    url = f"{profile['url']}/v1/intake/sources/{quote(target, safe='')}/uploads"
    lines: list[str] = []
    accepted = True
    renewed = False
    for index, item in enumerate(prepared):
        envelope = seal(
            item.file,
            item.header,
            source_id=target,
            key_id=profile["key_id"],
            signing_key=signing_key,
            intake_key=intake_key,
        )
        try:
            reply = poster(url, envelope, "application/octet-stream")
        except ClientError as exc:
            # Keep the results of the earlier files: the router has them already.
            accepted = False
            lines.append(f"{item.path.name}: not sent: {exc}")
            lines.extend(f"{later.path.name}: not tried" for later in prepared[index + 1 :])
            break
        ok = reply.status == 202
        accepted = accepted and ok
        lines.append(f"{item.path.name}: {_result(reply)}")
        fresh = reply.body.get("key_expires_at") if ok else None
        if isinstance(fresh, str) and fresh != profile.get("expires_at"):
            # The operator renewed the key: the router has the current expiry.
            profile["expires_at"] = fresh
            renewed = True
    if renewed:
        with contextlib.suppress(OSError):
            _save_profile(folder, profile)
    warning = expiry_warning(profile)
    return ([*lines, warning] if warning else lines), accepted


def _result(reply: Reply) -> str:
    if reply.status == 202:
        note = "accepted"
        if reply.body.get("supersedes"):
            note += " (replaces your earlier version)"
        elif reply.body.get("edition_of"):
            note += " (a new edition)"
        return note
    known = _RESULTS.get(reply.code)
    if known:
        return known
    if reply.status == 413:
        return _RESULTS["intake_upload_too_large"]
    return f"refused ({reply.status} {reply.code or 'no code'})"
