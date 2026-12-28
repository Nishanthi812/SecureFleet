
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives import serialization


def generate_key_pair():
    """Generate a unique Ed25519 key pair for a vehicle."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    return private_key, public_key


def sign_data(private_key, data: bytes) -> bytes:
    """Sign data using the vehicle's private key."""
    return private_key.sign(data)


def verify_signature(public_key, data: bytes, signature: bytes) -> bool:
    """Verify the authenticity and integrity of signed data."""
    try:
        public_key.verify(signature, data)
        return True
    except InvalidSignature:
        return False


def export_public_key(public_key) -> bytes:
    """Export public key in PEM format."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
def generate_group_key() -> bytes:
    """Generate a 256-bit AES group key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_message(
    key: bytes,
    plaintext: bytes,
    associated_data: bytes = None,
) -> tuple:
    """Encrypt a message using AES-256-GCM."""
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext,
        associated_data,
    )

    return nonce, ciphertext


def decrypt_message(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    associated_data: bytes = None,
) -> bytes:
    """Decrypt and authenticate an AES-GCM message."""
    aesgcm = AESGCM(key)

    return aesgcm.decrypt(
        nonce,
        ciphertext,
        associated_data,
    )
