"""Encrypt a decrypted fixture again for one more recipient, with the router's code.

Usage: python3 rewrap.py <decrypted.json> <base64 DER SubjectPublicKeyInfo>
Prints a version 2 envelope: the fixture key, a throwaway key, and the given key.
"""

import asyncio
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from memory_router.envelope import (  # noqa: E402
    _create_prepared_recipient_envelope,
    _prepare_decrypted,
    decode_der_public_key,
)
from memory_router.key_wrap import RsaOaepWrapProvider  # noqa: E402

decrypted_path, public_key = sys.argv[1:]
fixtures = Path(decrypted_path).resolve().parent
second = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
provider = RsaOaepWrapProvider(
    (fixtures / "quarantine-public.pem").read_text(),
    [
        second.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
    ],
).with_recipients([decode_der_public_key(public_key)])
envelope = asyncio.run(
    _create_prepared_recipient_envelope(
        _prepare_decrypted(json.loads(Path(decrypted_path).read_text())), provider.wrap_recipients
    )
)
print(json.dumps(envelope))
