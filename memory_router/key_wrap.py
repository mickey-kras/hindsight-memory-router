from __future__ import annotations

import asyncio
import base64
import copy
import json
import re
from collections.abc import Awaitable, Sequence
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Literal, Protocol
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pydantic import BaseModel, ConfigDict, StrictStr

from .envelope import (
    KEY_WRAP_TOKEN_RE,
    MAX_QUARANTINE_RECIPIENTS,
    RecipientWrap,
    decode_public_key,
    recipient_key_id,
)
from .errors import HttpError

RSA_OAEP_KEY_WRAP = "RSA-OAEP-SHA256"
SIDECAR_KEY_WRAP = "WRAP-SIDECAR"
DEFAULT_SIDECAR_TIMEOUT_MS = 5_000
MAX_SIDECAR_TIMEOUT_MS = 60_000
DEFAULT_SIDECAR_NAME = "https-sidecar"
DEFAULT_SIDECAR_WRAPPED_KEY_BYTES = 512
MAX_WRAP_RESPONSE_BYTES = 65_536
MAX_WRAPPED_KEY_BYTES = 65_536
ADDITIONAL_PUBLIC_KEYS_SETTING = "QUARANTINE_ADDITIONAL_PUBLIC_KEYS"
_PEM_PUBLIC_KEY_RE = re.compile(r"-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----", re.DOTALL)
_LIST_SEPARATOR_RE = re.compile(r"[\s,]+")


@dataclass(frozen=True, slots=True)
class WrapProviderInfo:
    name: str
    version: int


class WrapProvider(Protocol):
    key_wrap: str
    wrapped_key_bytes: int

    def envelope_provider(self) -> WrapProviderInfo | None: ...

    def wrap(self, dek: bytes) -> Awaitable[bytes]: ...

    def close(self) -> Awaitable[None]: ...


def provider_envelope_metadata(info: WrapProviderInfo | None) -> dict[str, object] | None:
    if info is None:
        return None
    return {"name": info.name, "version": info.version}


def split_public_key_list(value: str) -> tuple[str, ...]:
    """Split a recipient list: concatenated PEM blocks, or comma/whitespace-separated
    base64-encoded PEM entries. Literal ``\\n`` escapes are accepted like a single key."""
    trimmed = value.strip()
    if not trimmed:
        return ()
    if "BEGIN PUBLIC KEY" in trimmed:
        text = trimmed.replace("\\n", "\n")
        blocks = tuple(_PEM_PUBLIC_KEY_RE.findall(text))
        if _PEM_PUBLIC_KEY_RE.sub("", text).strip(" \t\r\n,"):
            raise ValueError(
                f"{ADDITIONAL_PUBLIC_KEYS_SETTING} must contain only PEM public key blocks"
            )
        return blocks
    return tuple(entry for entry in _LIST_SEPARATOR_RE.split(trimmed) if entry)


def decode_recipient_public_keys(
    public_key: str, additional_public_keys: Sequence[str] = ()
) -> tuple[rsa.RSAPublicKey, ...]:
    """Decode the primary key and distinct additional recipients; fail closed."""
    keys = [decode_public_key(public_key)]
    for index, value in enumerate(additional_public_keys, start=1):
        keys.append(
            decode_public_key(value, name=f"{ADDITIONAL_PUBLIC_KEYS_SETTING} entry {index}")
        )
    if len(keys) > MAX_QUARANTINE_RECIPIENTS:
        raise ValueError(
            f"quarantine recipients must not exceed {MAX_QUARANTINE_RECIPIENTS} keys "
            f"(QUARANTINE_PUBLIC_KEY plus {ADDITIONAL_PUBLIC_KEYS_SETTING})"
        )
    key_ids = [recipient_key_id(key) for key in keys]
    if len(set(key_ids)) != len(key_ids):
        raise ValueError(f"{ADDITIONAL_PUBLIC_KEYS_SETTING} must not repeat a recipient key")
    return tuple(keys)


_RSA_OAEP_SHA256 = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


class RsaOaepWrapProvider(WrapProvider):
    def __init__(self, public_key: str, additional_public_keys: Sequence[str] = ()) -> None:
        keys = decode_recipient_public_keys(public_key, additional_public_keys)
        key = keys[0]
        self._key = key
        self.key_wrap = RSA_OAEP_KEY_WRAP
        self.wrapped_key_bytes = key.key_size // 8
        # Without additional keys the provider writes today's single-wrap v1 envelope.
        self._recipients: tuple[tuple[str, rsa.RSAPublicKey], ...] = (
            tuple((recipient_key_id(item), item) for item in keys) if len(keys) > 1 else ()
        )

    @property
    def recipients(self) -> tuple[tuple[str, int], ...]:
        """(key id, wrapped bytes) per recipient; empty in single-key mode."""
        return tuple((key_id, key.key_size // 8) for key_id, key in self._recipients)

    def with_recipients(self, additional: Sequence[rsa.RSAPublicKey]) -> RsaOaepWrapProvider:
        """A copy that also wraps for these keys. Single-key mode stays single-key."""
        if not additional or not self._recipients:
            return self
        extended = copy.copy(self)
        extended._recipients = self._recipients + tuple(
            (recipient_key_id(key), key) for key in additional
        )
        return extended

    def envelope_provider(self) -> WrapProviderInfo | None:
        return None

    def wrap(self, dek: bytes) -> Awaitable[bytes]:
        return asyncio.to_thread(self._key.encrypt, dek, _RSA_OAEP_SHA256)

    def wrap_recipients(self, dek: bytes) -> Awaitable[tuple[RecipientWrap, ...]]:
        if not self._recipients:
            raise RuntimeError("multi-recipient wrap requires additional recipient keys")
        return asyncio.to_thread(self._wrap_all, dek)

    def _wrap_all(self, dek: bytes) -> tuple[RecipientWrap, ...]:
        return tuple(
            RecipientWrap(key_id, key.encrypt(dek, _RSA_OAEP_SHA256))
            for key_id, key in self._recipients
        )

    def close(self) -> Awaitable[None]:
        return asyncio.sleep(0)


class WrapSidecarError(HttpError):
    def __init__(self, kind: Literal["timeout", "http", "invalid-response", "network"]) -> None:
        code = {
            "timeout": "quarantine_wrap_sidecar_timeout",
            "http": "quarantine_wrap_sidecar_http_error",
            "invalid-response": "quarantine_wrap_sidecar_invalid_response",
            "network": "quarantine_wrap_sidecar_unavailable",
        }[kind]
        message = {
            "timeout": "Quarantine wrap sidecar timed out",
            "http": "Quarantine wrap sidecar request failed",
            "invalid-response": "Quarantine wrap sidecar returned an invalid response",
            "network": "Quarantine wrap sidecar is unavailable",
        }[kind]
        super().__init__(504 if kind == "timeout" else 502, code, message)
        self.kind = kind


class _WrapSidecarResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    wrapped_key_b64: StrictStr


class SidecarWrapProvider(WrapProvider):
    def __init__(
        self,
        base_url: str,
        token: str | None,
        timeout_ms: int,
        name: str,
        version: int,
        wrapped_key_bytes: int,
    ) -> None:
        if not isinstance(name, str) or not KEY_WRAP_TOKEN_RE.fullmatch(name):
            raise RuntimeError("QUARANTINE_WRAP_SIDECAR_NAME must match [A-Za-z0-9._-]{1,64}")
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise RuntimeError("QUARANTINE_WRAP_SIDECAR_VERSION must be >= 1")
        if not 0 < timeout_ms <= MAX_SIDECAR_TIMEOUT_MS:
            raise RuntimeError(
                f"QUARANTINE_WRAP_SIDECAR_TIMEOUT_MS must be between 1 and {MAX_SIDECAR_TIMEOUT_MS}"
            )
        if not 0 < wrapped_key_bytes <= MAX_WRAPPED_KEY_BYTES:
            raise RuntimeError("QUARANTINE_WRAP_SIDECAR_WRAPPED_KEY_BYTES is out of range")
        assert_sidecar_url(base_url)
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.timeout_ms = timeout_ms
        self.key_wrap = SIDECAR_KEY_WRAP
        self.wrapped_key_bytes = wrapped_key_bytes
        self._info = WrapProviderInfo(name, version)
        self.client = httpx.AsyncClient(timeout=httpx.Timeout(timeout_ms / 1000.0))

    def envelope_provider(self) -> WrapProviderInfo | None:
        return self._info

    async def close(self) -> None:
        await self.client.aclose()

    async def wrap(self, dek: bytes) -> bytes:
        headers = {"content-type": "application/json", "accept-encoding": "identity"}
        if self._token:
            headers["authorization"] = f"Bearer {self._token}"
        request = self.client.build_request(
            "POST",
            f"{self.base_url}/wrap",
            headers=headers,
            json={"dek_b64": base64.b64encode(dek).decode("ascii")},
        )
        response: httpx.Response | None = None
        try:
            async with asyncio.timeout(self.timeout_ms / 1000.0):
                response = await self.client.send(request, stream=True)
                if not response.is_success:
                    raise WrapSidecarError("http")
                return self._parse_wrapped(await _read_bounded(response))
        except (TimeoutError, httpx.TimeoutException) as exc:
            raise WrapSidecarError("timeout") from exc
        except WrapSidecarError:
            raise
        except httpx.HTTPError as exc:
            raise WrapSidecarError("network") from exc
        finally:
            if response is not None:
                await response.aclose()

    def _parse_wrapped(self, raw: bytes) -> bytes:
        try:
            parsed = _WrapSidecarResponse.model_validate(json.loads(raw))
            wrapped = base64.b64decode(parsed.wrapped_key_b64, validate=True)
        except ValueError as exc:
            raise WrapSidecarError("invalid-response") from exc
        if not wrapped or len(wrapped) > self.wrapped_key_bytes:
            raise WrapSidecarError("invalid-response")
        return wrapped


async def _read_bounded(response: httpx.Response) -> bytes:
    if response.headers.get("content-encoding", "identity").strip().lower() != "identity":
        raise WrapSidecarError("invalid-response")
    chunks: list[bytes] = []
    size = 0
    async for chunk in response.aiter_bytes():
        size += len(chunk)
        if size > MAX_WRAP_RESPONSE_BYTES:
            raise WrapSidecarError("invalid-response")
        chunks.append(chunk)
    return b"".join(chunks)


def assert_sidecar_url(base_url: str) -> None:
    parsed = urlsplit(base_url)
    host = parsed.hostname or ""
    if parsed.scheme == "https" and host:
        return
    loopback = host == "localhost"
    if not loopback:
        try:
            loopback = ip_address(host).is_loopback
        except ValueError:
            loopback = False
    if parsed.scheme == "http" and loopback:
        return
    raise RuntimeError(
        "QUARANTINE_WRAP_SIDECAR_URL must use https (http allowed for loopback only)"
    )
