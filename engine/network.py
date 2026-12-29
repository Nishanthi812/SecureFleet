
import random
import time
from collections import deque


class NetworkSimulator:
    """Simulate intermittent communication between fleet vehicles."""

    def __init__(self, packet_loss_rate=0.0, min_delay=0.0,
                 max_delay=0.0, seed=None):

        if not 0.0 <= packet_loss_rate <= 1.0:
            raise ValueError("Packet loss rate must be between 0 and 1")

        if min_delay < 0 or max_delay < min_delay:
            raise ValueError("Invalid network delay range")

        self.packet_loss_rate = packet_loss_rate
        self.min_delay = min_delay
        self.max_delay = max_delay

        self.random = random.Random(seed)

        self.vehicles = {}
        self.queues = {}
        self.messages = {}

        self.current_time = 0.0

    def register_vehicle(self, vehicle_id, online=True):
        """Register a vehicle in the simulated network."""

        if not vehicle_id:
            raise ValueError("Vehicle ID cannot be empty")

        self.vehicles[vehicle_id] = online
        self.queues.setdefault(vehicle_id, deque())

    def set_vehicle_status(self, vehicle_id, online):
        """Update vehicle connectivity status."""

        if vehicle_id not in self.vehicles:
            raise ValueError("Vehicle not registered")

        self.vehicles[vehicle_id] = bool(online)

        if online:
            self.reconnect_vehicle(vehicle_id)

    def send_message(self, message_id, sender_id, receiver_id, payload):
        """Send a message or queue it when the receiver is offline."""

        if sender_id not in self.vehicles:
            raise ValueError("Sender not registered")

        if receiver_id not in self.vehicles:
            raise ValueError("Receiver not registered")

        if message_id in self.messages:
            raise ValueError("Duplicate message ID")

        if not self.vehicles[sender_id]:
            raise ValueError("Offline sender cannot transmit")

        message = {
            "message_id": message_id,
            "sender_id": sender_id,
            "receiver_id": receiver_id,
            "payload": payload,
            "status": "sent",
            "sent_at": self.current_time,
            "delivered_at": None,
        }

        self.messages[message_id] = message

        if not self.vehicles[receiver_id]:
            message["status"] = "queued"
            self.queues[receiver_id].append(message_id)
            return message["status"]

        self._schedule_delivery(message)

        return message["status"]

    def _schedule_delivery(self, message):
        """Apply simulated packet loss and network delay."""

        if self.random.random() < self.packet_loss_rate:
            message["status"] = "dropped"
            return

        delay = self.random.uniform(
            self.min_delay,
            self.max_delay,
        )

        message["status"] = "in_transit"
        message["delivery_time"] = self.current_time + delay

        if delay == 0:
            self._deliver(message)

    def _deliver(self, message):
        """Mark a message as successfully delivered."""

        message["status"] = "delivered"
        message["delivered_at"] = self.current_time

    def process_network(self, elapsed_time):
        """Advance simulated time and deliver due messages."""

        if elapsed_time < 0:
            raise ValueError("Elapsed time cannot be negative")

        self.current_time += elapsed_time

        for message in self.messages.values():
            if (
                message["status"] == "in_transit"
                and message["delivery_time"] <= self.current_time
            ):
                receiver = message["receiver_id"]

                if self.vehicles[receiver]:
                    self._deliver(message)
                else:
                    message["status"] = "queued"
                    self.queues[receiver].append(
                        message["message_id"]
                    )

    def reconnect_vehicle(self, vehicle_id):
        """Forward queued messages when a vehicle reconnects."""

        if vehicle_id not in self.vehicles:
            raise ValueError("Vehicle not registered")

        if not self.vehicles[vehicle_id]:
            return

        queue = self.queues[vehicle_id]

        while queue:
            message_id = queue.popleft()
            message = self.messages[message_id]

            if message["status"] == "queued":
                self._schedule_delivery(message)

    def get_message_status(self, message_id):
        """Return the current state of a message."""

        if message_id not in self.messages:
            raise ValueError("Message not found")

        return self.messages[message_id]["status"]

    def get_statistics(self):
        """Return network delivery statistics."""

        statistics = {
            "sent": 0,
            "queued": 0,
            "in_transit": 0,
            "delivered": 0,
            "dropped": 0,
        }

        for message in self.messages.values():
            statistics[message["status"]] += 1

        return statistics
