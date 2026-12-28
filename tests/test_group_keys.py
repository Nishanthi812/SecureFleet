import pytest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from engine.certificates import create_fleet_authority
from engine.revocation import create_crl, sign_crl, revoke_vehicle

from engine.group_keys import (
    generate_vehicle_key_pair,
    derive_wrapping_key,
    wrap_group_key,
    unwrap_group_key,
    distribute_group_key,
    receive_group_key,
)


def test_x25519_key_exchange():
    a_private, a_public = generate_vehicle_key_pair()
    b_private, b_public = generate_vehicle_key_pair()

    key_a = derive_wrapping_key(
        a_private, b_public, b"test-context"
    )
    key_b = derive_wrapping_key(
        b_private, a_public, b"test-context"
    )

    assert key_a == key_b
    assert len(key_a) == 32


def test_group_key_wrap_and_unwrap():
    wrapping_key = AESGCM.generate_key(bit_length=256)
    group_key = AESGCM.generate_key(bit_length=256)

    package = wrap_group_key(
        group_key, wrapping_key, b"group-1"
    )

    recovered = unwrap_group_key(
        package, wrapping_key, b"group-1"
    )

    assert recovered == group_key


def test_tampered_package_rejected():
    wrapping_key = AESGCM.generate_key(bit_length=256)
    group_key = AESGCM.generate_key(bit_length=256)

    package = wrap_group_key(
        group_key, wrapping_key, b"group-1"
    )

    package["ciphertext"] = package["ciphertext"][:-1] + b"\x00"

    with pytest.raises(Exception):
        unwrap_group_key(
            package, wrapping_key, b"group-1"
        )


def test_authorised_vehicle_receives_group_key():
    authority_private, authority_public = create_fleet_authority()
    vehicle_private, vehicle_public = generate_vehicle_key_pair()

    group_key = AESGCM.generate_key(bit_length=256)

    crl = create_crl()
    sign_crl(crl, authority_private)

    package = distribute_group_key(
        group_key,
        authority_private,
        vehicle_public,
        "VEHICLE-001",
        "GROUP-01",
        1,
        crl,
        authority_public,
    )

    recovered = receive_group_key(
        package,
        vehicle_private,
        authority_public,

    )

    assert recovered == group_key



def test_revoked_vehicle_cannot_receive_group_key():
    authority_private, authority_public = create_fleet_authority()
    _, vehicle_public = generate_vehicle_key_pair()

    group_key = AESGCM.generate_key(bit_length=256)

    crl = create_crl()
    revoke_vehicle(crl, "VEHICLE-001")
    sign_crl(crl, authority_private)


    with pytest.raises(ValueError, match="Revoked vehicle"):
        distribute_group_key(
            group_key,
            authority_private,
            vehicle_public,
            "VEHICLE-001",
            "GROUP-01",
            2,
            crl,
            authority_public,
        )


def test_invalid_crl_rejected():
    authority_private, authority_public = create_fleet_authority()
    _, vehicle_public = generate_vehicle_key_pair()
    _, wrong_public = create_fleet_authority()

    crl = create_crl()
    sign_crl(crl, authority_private)

    with pytest.raises(ValueError, match="Invalid CRL"):
        distribute_group_key(
            AESGCM.generate_key(bit_length=256),
            authority_private,
            vehicle_public,
            "VEHICLE-001",
            "GROUP-01",
            1,
            crl,
            wrong_public,
        )
def test_tampered_group_key_package_rejected():
    authority_private, authority_public = create_fleet_authority()
    vehicle_private, vehicle_public = generate_vehicle_key_pair()

    group_key = AESGCM.generate_key(bit_length=256)

    crl = create_crl()
    sign_crl(crl, authority_private)

    package = distribute_group_key(
        group_key,
        authority_private,
        vehicle_public,
        "VEHICLE-001",
        "GROUP-01",
        1,
        crl,
        authority_public,
    )

    package["group_id"] = "GROUP-02"

    with pytest.raises(ValueError, match="unauthenticated"):
        receive_group_key(
            package,
            vehicle_private,
            authority_public,
        )


def test_wrong_authority_rejected():
    authority_private, authority_public = create_fleet_authority()
    _, wrong_authority_public = create_fleet_authority()

    vehicle_private, vehicle_public = generate_vehicle_key_pair()

    crl = create_crl()
    sign_crl(crl, authority_private)

    package = distribute_group_key(
        AESGCM.generate_key(bit_length=256),
        authority_private,
        vehicle_public,
        "VEHICLE-001",
        "GROUP-01",
        1,
        crl,
        authority_public,
    )

    with pytest.raises(ValueError, match="unauthenticated"):
        receive_group_key(
            package,
            vehicle_private,
            wrong_authority_public,
        )
