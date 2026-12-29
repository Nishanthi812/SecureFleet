
import pytest

from engine.network import NetworkSimulator


def create_network(**kwargs):
    network = NetworkSimulator(seed=42, **kwargs)
    network.register_vehicle("VEHICLE-001")
    network.register_vehicle("VEHICLE-002")
    return network


def test_successful_message_delivery():
    network = create_network()

    status = network.send_message(
        "MSG-001",
        "VEHICLE-001",
        "VEHICLE-002",
        "Road obstruction detected",
    )

    assert status == "delivered"
    assert network.get_message_status("MSG-001") == "delivered"


def test_offline_receiver_queues_message():
    network = create_network()

    network.set_vehicle_status("VEHICLE-002", False)

    status = network.send_message(
        "MSG-002",
        "VEHICLE-001",
        "VEHICLE-002",
        "Landslide warning",
    )

    assert status == "queued"


def test_message_delivered_after_reconnection():
    network = create_network()

    network.set_vehicle_status("VEHICLE-002", False)

    network.send_message(
        "MSG-003",
        "VEHICLE-001",
        "VEHICLE-002",
        "Emergency alert",
    )

    network.set_vehicle_status("VEHICLE-002", True)

    assert network.get_message_status("MSG-003") == "delivered"


def test_simulated_network_delay():
    network = create_network(
        min_delay=5,
        max_delay=5,
    )

    network.send_message(
        "MSG-004",
        "VEHICLE-001",
        "VEHICLE-002",
        "Weather update",
    )

    assert network.get_message_status("MSG-004") == "in_transit"

    network.process_network(4)

    assert network.get_message_status("MSG-004") == "in_transit"

    network.process_network(1)

    assert network.get_message_status("MSG-004") == "delivered"


def test_packet_loss():
    network = create_network(packet_loss_rate=1.0)

    network.send_message(
        "MSG-005",
        "VEHICLE-001",
        "VEHICLE-002",
        "Traffic update",
    )

    assert network.get_message_status("MSG-005") == "dropped"


def test_duplicate_message_rejected():
    network = create_network()

    network.send_message(
        "MSG-006",
        "VEHICLE-001",
        "VEHICLE-002",
        "Test message",
    )

    with pytest.raises(ValueError, match="Duplicate"):
        network.send_message(
            "MSG-006",
            "VEHICLE-001",
            "VEHICLE-002",
            "Duplicate message",
        )


def test_offline_sender_rejected():
    network = create_network()

    network.set_vehicle_status("VEHICLE-001", False)

    with pytest.raises(ValueError, match="Offline sender"):
        network.send_message(
            "MSG-007",
            "VEHICLE-001",
            "VEHICLE-002",
            "Test message",
        )


def test_invalid_vehicle_rejected():
    network = create_network()

    with pytest.raises(ValueError, match="not registered"):
        network.send_message(
            "MSG-008",
            "UNKNOWN",
            "VEHICLE-002",
            "Test message",
        )


def test_network_statistics():
    network = create_network(packet_loss_rate=1.0)

    network.send_message(
        "MSG-009",
        "VEHICLE-001",
        "VEHICLE-002",
        "Test message",
    )

    stats = network.get_statistics()

    assert stats["sent"] == 0
    assert stats["dropped"] == 1
