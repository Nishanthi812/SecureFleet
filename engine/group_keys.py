import os

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from engine.revocation import verify_crl


def generate_vehicle_key_pair():
    """Generate an X25519 key pair for a vehicle."""
    private_key = X25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def derive_wrapping_key(private_key, peer_public_key, context):
    """Derive a 256-bit wrapping key using X25519 and HKDF."""

    shared_secret = private_key.exchange(peer_public_key)

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=context,
    ).derive(shared_secret)


def wrap_group_key(group_key, wrapping_key, associated_data):
    """Encrypt a group key for an authorised vehicle."""

    nonce = os.urandom(12)
    ciphertext = AESGCM(wrapping_key).encrypt(
        nonce,
        group_key,
        associated_data,
    )

    return {
        "nonce": nonce,
        "ciphertext": ciphertext,
    }


def unwrap_group_key(package, wrapping_key, associated_data):
    """Recover the group key and verify its authenticity."""

    return AESGCM(wrapping_key).decrypt(
        package["nonce"],
        package["ciphertext"],
        associated_data,
    )


def distribute_group_key(
    group_key,
    authority_private_key,
    vehicle_public_key,
    vehicle_id,
    group_id,
    key_version,
    crl,
    authority_public_key,
):
    """Prepare a group-key package for an authorised vehicle."""

    if not verify_crl(crl, authority_public_key):
        raise ValueError("Invalid CRL")

    if vehicle_id in crl["revoked_vehicles"]:
        raise ValueError("Revoked vehicle cannot receive group key")

    authority_exchange_private = X25519PrivateKey.generate()
    authority_exchange_public = authority_exchange_private.public_key()

    context = f"SecureFleet:{group_id}:{vehicle_id}:{key_version}".encode()

    wrapping_key = derive_wrapping_key(
        authority_exchange_private,
        vehicle_public_key,
        context,
    )

    associated_data = context

    package = wrap_group_key(
        group_key,
        wrapping_key,
        associated_data,
    )

    public_bytes = authority_exchange_public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    return {
        "vehicle_id": vehicle_id,
        "group_id": group_id,
        "key_version": key_version,
        "authority_exchange_public": public_bytes,
        "nonce": package["nonce"],
        "ciphertext": package["ciphertext"],
    }


def receive_group_key(
    package,
    vehicle_private_key,
):
    """Allow a vehicle to recover its wrapped group key."""

    peer_public_key = X25519PrivateKey.from_private_bytes(
        b"\x00" * 32
    ).public_key()

    peer_public_key = serialization.load_pem_public_key(
        b""
    ) if False else None

    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PublicKey,
    )

    authority_public_key = X25519PublicKey.from_public_bytes(
        package["authority_exchange_public"]
    )

    context = (
        f"SecureFleet:{package['group_id']}:"
        f"{package['vehicle_id']}:{package['key_version']}"
    ).encode()

    wrapping_key = derive_wrapping_key(
        vehicle_private_key,
        authority_public_key,
        context,
    )

    return unwrap_group_key(
        {
            "nonce": package["nonce"],
            "ciphertext": package["ciphertext"],
        },
        wrapping_key,
        context,
    )
