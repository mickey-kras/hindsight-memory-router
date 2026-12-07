"""Contributor and operator tool for knowledge intake uploads (#1026)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from memory_router.intake_envelope import UploadHeader, seal


def _private_pem(pair: Ed25519PrivateKey | X25519PrivateKey) -> bytes:
    return pair.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _raw_public(pair: Ed25519PrivateKey | X25519PrivateKey) -> str:
    raw = pair.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def keygen(kind: str, out: Path) -> str:
    """Write a new private key (mode 0600) and return its base64 raw public key."""
    key = Ed25519PrivateKey.generate() if kind == "contributor" else X25519PrivateKey.generate()
    out.touch(mode=0o600, exist_ok=False)
    out.write_bytes(_private_pem(key))
    return _raw_public(key)


def seal_file(
    path: Path,
    *,
    source_id: str,
    key_id: str,
    signing_key_file: Path,
    intake_public_key: str,
    title: str,
    metadata: dict[str, str],
) -> bytes:
    signing_key = serialization.load_pem_private_key(signing_key_file.read_bytes(), password=None)
    if not isinstance(signing_key, Ed25519PrivateKey):
        raise ValueError("the signing key must be an Ed25519 private key")
    intake_key = X25519PublicKey.from_public_bytes(
        base64.b64decode(intake_public_key, validate=True)
    )
    file = path.read_bytes()
    header = UploadHeader(
        filename=path.name,
        format=path.suffix.removeprefix(".").lower(),
        title=title,
        metadata=metadata,
        file_sha256=hashlib.sha256(file).hexdigest(),
        size=len(file),
    )
    return seal(
        file,
        header,
        source_id=source_id,
        key_id=key_id,
        signing_key=signing_key,
        intake_key=intake_key,
    )


def _metadata(pairs: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise ValueError(f"metadata must be key=value: {pair!r}")
        result[key] = value
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="memory-router-intake")
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("keygen", help="create a contributor or intake key")
    gen.add_argument("kind", choices=["contributor", "intake"])
    gen.add_argument("--out", type=Path, required=True, help="private key PEM to create")
    sealer = commands.add_parser("seal", help="sign and encrypt one file for a source")
    sealer.add_argument("file", type=Path)
    sealer.add_argument("--source", required=True)
    sealer.add_argument("--key-id", required=True)
    sealer.add_argument("--signing-key", type=Path, required=True)
    sealer.add_argument("--intake-public-key", required=True, help="base64 raw X25519 key")
    sealer.add_argument("--title", required=True)
    sealer.add_argument("--meta", action="append", default=[], help="key=value, repeatable")
    sealer.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            print(keygen(args.kind, args.out))
            return 0
        envelope = seal_file(
            args.file,
            source_id=args.source,
            key_id=args.key_id,
            signing_key_file=args.signing_key,
            intake_public_key=args.intake_public_key,
            title=args.title,
            metadata=_metadata(args.meta),
        )
        args.out.write_bytes(envelope)
        return 0
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
