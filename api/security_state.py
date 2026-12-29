from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

KEY_DIR = Path(__file__).resolve().parent.parent / "data"
PRIVATE_KEY_PATH = KEY_DIR / "authority_private.pem"


def load_or_create_authority_keys():
    """Load persistent Fleet Authority keys or create them once."""

    KEY_DIR.mkdir(parents=True, exist_ok=True)

    if PRIVATE_KEY_PATH.exists():
        private_key = serialization.load_pem_private_key(
            PRIVATE_KEY_PATH.read_bytes(),
            password=None,
        )

        if not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError("Stored authority key is not an Ed25519 key")

    else:
        private_key = Ed25519PrivateKey.generate()

        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        PRIVATE_KEY_PATH.write_bytes(private_bytes)
        PRIVATE_KEY_PATH.chmod(0o600)

    public_key = private_key.public_key()

    return private_key, public_key


authority_private_key, authority_public_key = (
    load_or_create_authority_keys()
)
