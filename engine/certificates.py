import json
import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from engine.crypto import generate_key_pair


def _certificate_payload(vehicle_id, public_key_pem):
    """Create a deterministic certificate payload."""
    return {
        "vehicle_id": vehicle_id,
        "public_key": public_key_pem,
    }


def _serialize_payload(payload):
    """Serialize certificate data consistently for signing."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def create_fleet_authority():
    """Generate the Fleet Authority signing key pair."""
    return generate_key_pair()


def issue_vehicle_certificate(vehicle_id, vehicle_public_key, authority_private_key):
    """Issue a signed certificate for a simulated vehicle."""

    if not isinstance(vehicle_id, str) or not vehicle_id.strip():
        raise ValueError("Vehicle ID cannot be empty")

    public_key_pem = vehicle_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    payload = _certificate_payload(vehicle_id, public_key_pem)

    signature = authority_private_key.sign(
        _serialize_payload(payload)
    )

    return {
        **payload,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def verify_vehicle_certificate(certificate, authority_public_key):
    """Verify the Fleet Authority signature and certificate contents."""

    try:
        vehicle_id = certificate["vehicle_id"]
        public_key_pem = certificate["public_key"]
        signature = base64.b64decode(
            certificate["signature"],
            validate=True,
        )

        if not isinstance(vehicle_id, str) or not vehicle_id.strip():
            return False

        if not isinstance(public_key_pem, str):
            return False

        # Confirm that the certificate contains a valid public key.
        serialization.load_pem_public_key(
            public_key_pem.encode("utf-8")
        )

        payload = _certificate_payload(vehicle_id, public_key_pem)

        authority_public_key.verify(
            signature,
            _serialize_payload(payload),
        )

        return True

    except (
        InvalidSignature,
        ValueError,
        KeyError,
        TypeError,
    ):
        return False


def authenticate_vehicle(certificate, authority_public_key, claimed_vehicle_id):
    """Authenticate a vehicle against its signed certificate."""

    if not verify_vehicle_certificate(
        certificate,
        authority_public_key,
    ):
        return False

    return certificate["vehicle_id"] == claimed_vehicle_id
