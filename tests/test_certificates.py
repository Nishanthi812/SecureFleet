from engine.crypto import generate_key_pair
from engine.certificates import (
    create_fleet_authority,
    issue_vehicle_certificate,
    verify_vehicle_certificate,
    authenticate_vehicle,
)


def test_valid_vehicle_certificate():
    authority_private, authority_public = create_fleet_authority()
    vehicle_private, vehicle_public = generate_key_pair()

    certificate = issue_vehicle_certificate(
        "VEHICLE-001",
        vehicle_public,
        authority_private,
    )

    assert verify_vehicle_certificate(
        certificate,
        authority_public,
    )


def test_modified_certificate_rejected():
    authority_private, authority_public = create_fleet_authority()
    _, vehicle_public = generate_key_pair()

    certificate = issue_vehicle_certificate(
        "VEHICLE-001",
        vehicle_public,
        authority_private,
    )

    certificate["vehicle_id"] = "VEHICLE-999"

    assert not verify_vehicle_certificate(
        certificate,
        authority_public,
    )


def test_wrong_authority_rejected():
    authority_private, _ = create_fleet_authority()
    _, wrong_authority_public = create_fleet_authority()
    _, vehicle_public = generate_key_pair()

    certificate = issue_vehicle_certificate(
        "VEHICLE-001",
        vehicle_public,
        authority_private,
    )

    assert not verify_vehicle_certificate(
        certificate,
        wrong_authority_public,
    )


def test_vehicle_identity_authentication():
    authority_private, authority_public = create_fleet_authority()
    _, vehicle_public = generate_key_pair()

    certificate = issue_vehicle_certificate(
        "VEHICLE-001",
        vehicle_public,
        authority_private,
    )

    assert authenticate_vehicle(
        certificate,
        authority_public,
        "VEHICLE-001",
    )

    assert not authenticate_vehicle(
        certificate,
        authority_public,
        "VEHICLE-999",
    )
