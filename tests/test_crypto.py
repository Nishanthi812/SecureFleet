from engine.crypto import (
    generate_key_pair,
    sign_data,
    verify_signature,
    export_public_key,
)


def test_valid_signature():
    private_key, public_key = generate_key_pair()
    message = b"SecureFleet vehicle authentication"

    signature = sign_data(private_key, message)

    assert verify_signature(public_key, message, signature)


def test_tampered_message():
    private_key, public_key = generate_key_pair()
    message = b"Original message"

    signature = sign_data(private_key, message)

    assert not verify_signature(
        public_key,
        b"Modified message",
        signature,
    )


def test_wrong_public_key():
    private_key, _ = generate_key_pair()
    _, another_public_key = generate_key_pair()

    message = b"SecureFleet test"
    signature = sign_data(private_key, message)

    assert not verify_signature(
        another_public_key,
        message,
        signature,
    )


def test_public_key_export():
    _, public_key = generate_key_pair()

    exported = export_public_key(public_key)

    assert exported.startswith(b"-----BEGIN PUBLIC KEY-----")
