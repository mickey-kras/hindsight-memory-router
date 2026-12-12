"""Contributor and operator tool for knowledge intake uploads (#1026).

`join`, `send` and `status` are the contributor commands (#1176). `keygen` and
`seal` stay for scripted use.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from memory_router.cli import intake_client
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


def _signing_key(path: Path) -> Ed25519PrivateKey:
    signing_key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(signing_key, Ed25519PrivateKey):
        raise ValueError("the signing key must be an Ed25519 private key")
    return signing_key


def _header(path: Path, file: bytes, title: str, metadata: dict[str, str]) -> UploadHeader:
    return UploadHeader(
        filename=path.name,
        format=path.suffix.removeprefix(".").lower(),
        title=title,
        metadata=metadata,
        file_sha256=hashlib.sha256(file).hexdigest(),
        size=len(file),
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
    home_help = f"profile folder (default: ${intake_client.HOME_ENV} or the user config folder)"
    joiner = commands.add_parser("join", help="enroll this machine with an invite")
    joiner.add_argument("invite")
    sender = commands.add_parser("send", help="seal and upload files")
    sender.add_argument("files", type=Path, nargs="+")
    sender.add_argument("--source", help="necessary only when your key has more than one source")
    sender.add_argument("--title", help="replaces the title of the file metadata")
    sender.add_argument("--meta", action="append", default=[], help="key=value, repeatable")
    shower = commands.add_parser("status", help="show the profile and the expiry of the key")
    for command in (joiner, sender, shower):
        command.add_argument("--home", type=Path, help=home_help)
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            print(keygen(args.kind, args.out))
            return 0
        if args.command in ("join", "send", "status"):
            return _contributor(args)
        file = args.file.read_bytes()
        envelope = seal(
            file,
            _header(args.file, file, args.title, _metadata(args.meta)),
            source_id=args.source,
            key_id=args.key_id,
            signing_key=_signing_key(args.signing_key),
            intake_key=X25519PublicKey.from_public_bytes(
                base64.b64decode(args.intake_public_key, validate=True)
            ),
        )
        args.out.write_bytes(envelope)
        return 0
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _contributor(args: argparse.Namespace) -> int:
    folder = intake_client.home(args.home)
    if args.command == "join":
        profile = intake_client.join(args.invite, folder)
        print(f"joined as {profile['key_id']} for {', '.join(profile['sources'])}")
        print(f"the key expires at {profile.get('expires_at') or 'an unknown time'}")
        return 0
    if args.command == "status":
        print("\n".join(intake_client.status(folder)))
        return 0
    lines, accepted = intake_client.send(
        args.files, folder, source=args.source, title=args.title, metadata=_metadata(args.meta)
    )
    print("\n".join(lines))
    return 0 if accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
