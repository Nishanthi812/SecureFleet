import pytest
from cryptography.exceptions import InvalidTag

from engine.crypto import (
    generate_group_key,
    encrypt_message,
    decrypt_message,
)


def test_message_encryption_decryption():
    key = generate_group_key()
    message = b"LANDSLIDE ALERT: Road blocked"

    nonce, ciphertext = encrypt_message(key, message)
    decrypted = decrypt_message(key, nonce, ciphertext)

    assert decrypted == message


def test_tampered_ciphertext_rejected():
    key = generate_group_key()
    message = b"Emergency vehicle alert"

    nonce, ciphertext = encrypt_message(key, message)

    tampered = bytearray(ciphertext)
    tampered[0] ^= 1

    with pytest.raises(InvalidTag):
        decrypt_message(key, nonce, bytes(tampered))


def test_wrong_key_rejected():
    key1 = generate_group_key()
    key2 = generate_group_key()
    message = b"SecureFleet test message"

    nonce, ciphertext = encrypt_message(key1, message)

    with pytest.raises(InvalidTag):
        decrypt_message(key2, nonce, ciphertext)


def test_associated_data_mismatch_rejected():
    key = generate_group_key()
    message = b"Vehicle emergency alert"

    nonce, ciphertext = encrypt_message(
        key,
        message,
        b"vehicle-A",
    )

    with pytest.raises(InvalidTag):
        decrypt_message(
            key,
            nonce,
            ciphertext,
            b"vehicle-B",
        )
