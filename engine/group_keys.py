
import os
import json
import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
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
        nonce, group_key, associated_data
    )
    return {"nonce": nonce, "ciphertext": ciphertext}


def unwrap_group_key(package, wrapping_key, associated_data):
    """Recover and authenticate a wrapped group key."""
    return AESGCM(wrapping_key).decrypt(
        package["nonce"],
        package["ciphertext"],
        associated_data,
    )


def _package_payload(package):
    """Create deterministic bytes for Fleet Authority signature."""
    payload = {
        "vehicle_id": package["vehicle_id"],
        "group_id": package["group_id"],
        "key_version": package["key_version"],
        "authority_exchange_public": base64.b64encode(
            package["authority_exchange_public"]
        ).decode("ascii"),
        "nonce": base64.b64encode(package["nonce"]).decode("ascii"),
        "ciphertext": base64.b64encode(
            package["ciphertext"]
        ).decode("ascii"),
    }

    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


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
    """Create an encrypted and authority-signed group-key package."""

    if not isinstance(group_key, bytes) or len(group_key) != 32:
        raise ValueError("Group key must be exactly 32 bytes")

    if not verify_crl(crl, authority_public_key):
        raise ValueError("Invalid CRL")

    if vehicle_id in crl["revoked_vehicles"]:
        raise ValueError("Revoked vehicle cannot receive group key")

    authority_exchange_private = X25519PrivateKey.generate()
    authority_exchange_public = authority_exchange_private.public_key()

    context = (
        f"SecureFleet:{group_id}:{vehicle_id}:{key_version}"
    ).encode()

    wrapping_key = derive_wrapping_key(
        authority_exchange_private,
        vehicle_public_key,
        context,
    )

    encrypted = wrap_group_key(
        group_key,
        wrapping_key,
        context,
    )

    package = {
        "vehicle_id": vehicle_id,
        "group_id": group_id,
        "key_version": key_version,
        "authority_exchange_public": (
            authority_exchange_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ),
        "nonce": encrypted["nonce"],
        "ciphertext": encrypted["ciphertext"],
    }

    package["signature"] = base64.b64encode(
        authority_private_key.sign(_package_payload(package))
    ).decode("ascii")

    return package


def receive_group_key(package, vehicle_private_key, authority_public_key):
    """Verify Fleet Authority signature before decrypting the key."""

    try:
        signature = base64.b64decode(
            package["signature"],
            validate=True,
        )

        authority_public_key.verify(
            signature,
            _package_payload(package),
        )

        authority_exchange_public = X25519PublicKey.from_public_bytes(
            package["authority_exchange_public"]
        )

        context = (
            f"SecureFleet:{package['group_id']}:"
            f"{package['vehicle_id']}:{package['key_version']}"
        ).encode()

        wrapping_key = derive_wrapping_key(
            vehicle_private_key,
            authority_exchange_public,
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

    except (
        InvalidSignature,
        ValueError,
        KeyError,
        TypeError,
    ) as exc:
        raise ValueError(
            "Invalid or unauthenticated group-key package"
        ) from exc
