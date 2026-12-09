"""Trusted review-tool unwrapping. Not imported or configured by the router runtime."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import import_module
from importlib.metadata import entry_points
from typing import Any, Protocol, cast

from cryptography.hazmat.primitives.asymmetric import rsa

from .envelope import (
    DEFAULT_KEY_WRAP,
    KEY_WRAP_TOKEN_RE,
    decrypt_unwrapped_envelope,
    parse_envelope,
    recipient_key_id,
    unwrapped_item_key,
    wrapped_key_for,
)
from .pq_wrap import HYBRID_KEY_WRAP, PQ_ONLY_KEY_WRAP


@dataclass(frozen=True, slots=True)
class ReviewProviderId:
    key_wrap: str
    name: str | None = None
    version: int | None = None


class ReviewUnwrapProvider(Protocol):
    """Unwraps a DEK. Native RSA providers may also define ``recipient_key_id() -> str``
    (lowercase hex SHA-256 of the held key's DER SubjectPublicKeyInfo) to select their
    wrap from a multi-recipient (version 2) envelope."""

    identity: ReviewProviderId

    def unwrap(self, wrapped_dek: bytes, envelope: Mapping[str, Any]) -> bytes: ...


class ReviewProviderRegistry:
    def __init__(self, providers: Sequence[ReviewUnwrapProvider]) -> None:
        self._providers: dict[ReviewProviderId, ReviewUnwrapProvider] = {}
        for provider in providers:
            identity = provider.identity
            if (
                not isinstance(identity.key_wrap, str)
                or not KEY_WRAP_TOKEN_RE.fullmatch(identity.key_wrap)
                or (identity.name is None) != (identity.version is None)
                or (
                    identity.name is not None
                    and (
                        not isinstance(identity.name, str)
                        or not KEY_WRAP_TOKEN_RE.fullmatch(identity.name)
                        or not isinstance(identity.version, int)
                        or isinstance(identity.version, bool)
                        or identity.version < 1
                    )
                )
                or (identity.name is None and identity.key_wrap != DEFAULT_KEY_WRAP)
            ):
                raise ValueError("invalid review provider identity")
            if identity in self._providers:
                raise ValueError("duplicate review provider identity")
            self._providers[identity] = provider

    def decrypt(self, value: Any) -> dict[str, Any]:
        return self.decrypt_with_key_id(value)[0]

    def decrypt_with_key_id(
        self, value: Any, pq_share: bytes | None = None
    ) -> tuple[dict[str, Any], str | None]:
        """Decrypt, and return the recipient key id that selected the wrap.

        The key id is None for version 1 envelopes, which carry a single wrap.
        A version 3 hybrid envelope also needs ``pq_share``: the share that the
        ML-KEM key of a security key opened in the review console.
        """
        envelope = parse_envelope(value)
        encryption = envelope["encryption"]
        if encryption["key_wrap"] == PQ_ONLY_KEY_WRAP:
            raise ValueError("only the review console decrypts ML-KEM-only envelopes")
        provider_info = encryption.get("provider")
        identity = ReviewProviderId(
            # The RSA share of a hybrid envelope has the native RSA-OAEP wrap.
            DEFAULT_KEY_WRAP
            if encryption["key_wrap"] == HYBRID_KEY_WRAP
            else encryption["key_wrap"],
            provider_info["name"] if provider_info is not None else None,
            provider_info["version"] if provider_info is not None else None,
        )
        provider = self._providers.get(identity)
        if provider is None:
            raise ValueError("no matching review unwrap provider")
        selected: list[str] = []
        source = _recipient_key_id_source(provider)

        def key_id() -> str:
            selected.append(source())
            return selected[-1]

        wrapped = wrapped_key_for(encryption, key_id)
        dek = provider.unwrap(wrapped, envelope)
        if not isinstance(dek, bytes) or len(dek) != 32:
            raise ValueError("invalid decrypted quarantine key length")
        dek = unwrapped_item_key(envelope, dek, pq_share)
        return decrypt_unwrapped_envelope(envelope, dek), (selected[-1] if selected else None)


def _recipient_key_id_source(provider: ReviewUnwrapProvider) -> Callable[[], str]:
    def key_id() -> str:
        source = getattr(provider, "recipient_key_id", None)
        if not callable(source):
            raise ValueError("review unwrap provider cannot select a recipient wrapped key")
        value = source()
        if not isinstance(value, str):
            raise ValueError("review unwrap provider returned an invalid recipient key id")
        return value

    return key_id


class Pkcs11RsaOaepProvider:
    """RSA-OAEP-SHA256 with a token-held private key; PIN/touch remain token-governed."""

    identity = ReviewProviderId(DEFAULT_KEY_WRAP)

    def __init__(self, module: str, token_label: str, key_label: str, pin: str) -> None:
        if not all((module, token_label, key_label, pin)):
            raise ValueError("PKCS#11 module, token, key label and PIN are required")
        self._module = module
        self._token_label = token_label
        self._key_label = key_label
        self._pin = pin
        self._key_id: str | None = None

    @contextmanager
    def _private_key(self) -> Iterator[tuple[Any, Any]]:
        # Load the optional python-pkcs11 distribution only in the reviewer process.
        pkcs11 = import_module("pkcs11")
        token = pkcs11.lib(self._module).get_token(token_label=self._token_label)
        with token.open(user_pin=self._pin) as session:
            yield (
                pkcs11,
                session.get_key(
                    object_class=pkcs11.ObjectClass.PRIVATE_KEY,
                    key_type=pkcs11.KeyType.RSA,
                    label=self._key_label,
                ),
            )

    def recipient_key_id(self) -> str:
        """Key id of the token-held key, from its public modulus and exponent (no touch)."""
        if self._key_id is None:
            with self._private_key() as (pkcs11, key):
                modulus = key[pkcs11.Attribute.MODULUS]
                exponent = key[pkcs11.Attribute.PUBLIC_EXPONENT]
            public = rsa.RSAPublicNumbers(
                int.from_bytes(exponent, "big"), int.from_bytes(modulus, "big")
            ).public_key()
            self._key_id = recipient_key_id(public)
        return self._key_id

    def unwrap(self, wrapped_dek: bytes, envelope: Mapping[str, Any]) -> bytes:
        if "provider" in envelope["encryption"]:
            raise ValueError("PKCS#11 adapter only supports native RSA envelopes")
        mgf = import_module("pkcs11.mechanisms").MGF

        with self._private_key() as (pkcs11, key):
            # python-pkcs11 performs context-specific login after DecryptInit for
            # keys whose policy requires fresh authentication for each operation.
            auth = {"pin": self._pin} if key[pkcs11.Attribute.ALWAYS_AUTHENTICATE] else {}
            return cast(
                bytes,
                key.decrypt(
                    wrapped_dek,
                    mechanism=pkcs11.Mechanism.RSA_PKCS_OAEP,
                    mechanism_param=(pkcs11.Mechanism.SHA256, mgf.SHA256, None),
                    **auth,
                ),
            )


def load_review_provider(name: str) -> ReviewUnwrapProvider:
    """Load only an explicitly selected, independently installed review plugin."""
    matches = [
        entry
        for entry in entry_points(group="hindsight_memory_router.review_unwrap")
        if entry.name == name
    ]
    if len(matches) != 1:
        raise ValueError("review provider entry point is missing or ambiguous")
    provider = matches[0].load()()
    if not isinstance(getattr(provider, "identity", None), ReviewProviderId) or not callable(
        getattr(provider, "unwrap", None)
    ):
        raise ValueError("invalid external review provider")
    return cast(ReviewUnwrapProvider, provider)
