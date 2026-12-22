
"""
AntiSniff - ARP Monitor

Observes ARP packets visible to this computer and maintains
a history of observed IPv4-to-MAC address mappings.

This module is passive: it does not send ARP packets or
change network configuration.
"""

import logging
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Optional
from backend.monitoring.network_monitor import network_monitor

try:
    from scapy.all import sniff, ARP, get_if_list, get_if_addr
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


logger = logging.getLogger(__name__)

ARP_HISTORY_LIMIT = 200


class ARPMonitor:
    """Observe ARP traffic and track IP-to-MAC mappings."""

    def __init__(self, interface: Optional[str] = None):
        self.interface = interface

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._capture_thread = None

        self._running = False
        self._capture_error = None

        # Current observed mapping for each IPv4 address.
        self._arp_table = {}

        # History of mapping changes.
        self._mapping_changes = deque(maxlen=ARP_HISTORY_LIMIT)

        # Recent ARP packet observations.
        self._recent_observations = deque(maxlen=ARP_HISTORY_LIMIT)

        self._packet_count = 0
        self._request_count = 0
        self._reply_count = 0

    # ---------------------------------------------------------
    # TIMESTAMP
    # ---------------------------------------------------------

    @staticmethod
    def _timestamp():
        """Return a UTC timestamp."""

        return datetime.now(timezone.utc).isoformat()

    # ---------------------------------------------------------
    # ARP PACKET PROCESSING
    # ---------------------------------------------------------

    def process_packet(self, packet):
        """
        Process an ARP packet.

        Extracts:
        - Sender IP
        - Sender MAC
        - Target IP
        - Target MAC
        - ARP operation

        A mapping change is recorded when the same sender IP
        is subsequently observed with a different sender MAC.
        """

        if not SCAPY_AVAILABLE:
            return None

        if not packet.haslayer(ARP):
            return None

        try:
            arp = packet[ARP]

            sender_ip = str(arp.psrc)
            sender_mac = str(arp.hwsrc).lower()

            target_ip = str(arp.pdst)
            target_mac = str(arp.hwdst).lower()

            operation = int(arp.op)

            if operation == 1:
                operation_name = "REQUEST"
            elif operation == 2:
                operation_name = "REPLY"
            else:
                operation_name = "OTHER"

            # Ignore observations without a usable sender IP/MAC.
            if not sender_ip or sender_ip == "0.0.0.0":
                return None

            if not sender_mac or sender_mac == "00:00:00:00:00:00":
                return None

            timestamp = self._timestamp()

            observation = {
                "timestamp": timestamp,
                "operation": operation_name,
                "sender_ip": sender_ip,
                "sender_mac": sender_mac,
                "target_ip": target_ip,
                "target_mac": target_mac,
            }

            mapping_change = None

            with self._lock:
                self._packet_count += 1

                if operation == 1:
                    self._request_count += 1
                elif operation == 2:
                    self._reply_count += 1

                self._recent_observations.append(observation)

                previous_mapping = self._arp_table.get(sender_ip)

                if previous_mapping is None:
                    # First time this IP-to-MAC mapping was observed.
                    self._arp_table[sender_ip] = {
                        "ip_address": sender_ip,
                        "mac_address": sender_mac,
                        "first_seen": timestamp,
                        "last_seen": timestamp,
                        "observations": 1,
                    }

                elif previous_mapping["mac_address"] == sender_mac:
                    # Existing mapping remains unchanged.
                    previous_mapping["last_seen"] = timestamp
                    previous_mapping["observations"] += 1

                else:
                    # Same IP address observed with a different MAC.
                    mapping_change = {
                        "timestamp": timestamp,
                        "ip_address": sender_ip,
                        "previous_mac": previous_mapping["mac_address"],
                        "current_mac": sender_mac,
                        "operation": operation_name,
                        "status": "MAPPING_CHANGED",
                        "description": (
                            "An existing IP address was observed "
                            "with a different MAC address."
                        ),
                    }

                    self._mapping_changes.append(mapping_change)

                    logger.warning(
                        "ARP mapping changed: %s | %s -> %s",
                        sender_ip,
                        previous_mapping["mac_address"],
                        sender_mac,
                    )

                    # Update the currently observed mapping.
                    self._arp_table[sender_ip] = {
                        "ip_address": sender_ip,
                        "mac_address": sender_mac,
                        "first_seen": timestamp,
                        "last_seen": timestamp,
                        "observations": 1,
                    }

            return {
                "observation": observation,
                "mapping_change": mapping_change,
            }

        except Exception as exc:
            logger.exception("ARP packet processing failed: %s", exc)
            return None

    # ---------------------------------------------------------
    # ARP PACKET CAPTURE
    # ---------------------------------------------------------
    
    def _resolve_capture_interface(self):
        """
        Automatically identify the Npcap interface associated
        with AntiSniff's active Windows network connection.
        """

        # Respect an explicitly supplied interface.
        if self.interface:
            return self.interface

        try:
            network_info = network_monitor.get_network_info()

            local_ip = network_info.get("local_ip")

            if not local_ip:
                raise RuntimeError(
                    "Could not determine the active local IP address."
                )

            for interface in get_if_list():

                try:
                    interface_ip = get_if_addr(interface)

                    if interface_ip == local_ip:

                        logger.info(
                            "ARP capture interface selected: %s (%s)",
                            interface,
                            local_ip
                        )

                        return interface

                except Exception:
                    continue

            raise RuntimeError(
                f"No Scapy interface found for local IP {local_ip}."
            )

        except Exception as exc:

            logger.exception(
                "Could not resolve ARP capture interface: %s",
                exc
            )

            raise

    
    def _capture_packets(self):
        """Capture ARP packets on the active network interface."""

        try:
            logger.info("AntiSniff ARP monitoring started.")

            # Resolve the correct Wi-Fi/Npcap interface.
            capture_interface = self._resolve_capture_interface()

            # Store the resolved interface for status reporting.
            self.interface = capture_interface

            logger.info(
                "Listening for ARP packets on: %s",
                capture_interface
            )

            while not self._stop_event.is_set():

                sniff(
                    iface=capture_interface,
                    filter="arp",
                    store=False,
                    prn=self.process_packet,
                    timeout=1,
                )

        except Exception as exc:

            self._capture_error = str(exc)

            logger.exception(
                "ARP packet capture failed: %s",
                exc,
            )

        finally:

            with self._lock:
                self._running = False

            logger.info(
                "AntiSniff ARP monitoring stopped."
            )


    def start_monitoring(self):
        """Start passive ARP monitoring."""

        if not SCAPY_AVAILABLE:
            return {
                "success": False,
                "message": "Scapy is not installed.",
            }

        with self._lock:
            if self._running:
                return {
                    "success": True,
                    "message": "ARP monitoring is already running.",
                }

            self._stop_event.clear()
            self._capture_error = None
            self._running = True

            self._capture_thread = threading.Thread(
                target=self._capture_packets,
                name="AntiSniff-ARPMonitor",
                daemon=True,
            )

            self._capture_thread.start()

        return {
            "success": True,
            "message": "ARP monitoring started.",
            "interface": self.interface,
        }

    # ---------------------------------------------------------
    # STOP MONITORING
    # ---------------------------------------------------------

    def stop_monitoring(self):
        """Stop passive ARP monitoring."""

        self._stop_event.set()

        if (
            self._capture_thread
            and self._capture_thread.is_alive()
        ):
            self._capture_thread.join(timeout=3)

        return {
            "success": not self.is_running(),
            "message": (
                "ARP monitoring stopped."
                if not self.is_running()
                else "Stop requested; capture thread is still stopping."
            ),
        }

    # ---------------------------------------------------------
    # ARP TABLE
    # ---------------------------------------------------------

    def get_arp_table(self):
        """Return the currently observed IP-to-MAC mappings."""

        with self._lock:
            return [
                dict(mapping)
                for mapping in self._arp_table.values()
            ]

    def get_mapping(self, ip_address):
        """Return the currently observed mapping for an IP address."""

        with self._lock:
            mapping = self._arp_table.get(ip_address)

            return dict(mapping) if mapping else None

    # ---------------------------------------------------------
    # MAPPING CHANGE HISTORY
    # ---------------------------------------------------------

    def get_mapping_changes(self, limit=50):
        """Return recent IP-to-MAC mapping changes."""

        limit = max(1, min(int(limit), ARP_HISTORY_LIMIT))

        with self._lock:
            changes = list(self._mapping_changes)

        return list(reversed(changes[-limit:]))

    # ---------------------------------------------------------
    # RECENT ARP OBSERVATIONS
    # ---------------------------------------------------------

    def get_recent_observations(self, limit=50):
        """Return recent ARP packet metadata."""

        limit = max(1, min(int(limit), ARP_HISTORY_LIMIT))

        with self._lock:
            observations = list(self._recent_observations)

        return list(reversed(observations[-limit:]))

    # ---------------------------------------------------------
    # STATISTICS
    # ---------------------------------------------------------

    def get_statistics(self):
        """Return ARP monitoring statistics."""

        with self._lock:
            return {
                "packets_observed": self._packet_count,
                "requests_observed": self._request_count,
                "replies_observed": self._reply_count,
                "unique_ip_addresses": len(self._arp_table),
                "mapping_changes": len(self._mapping_changes),
                "monitoring": self._running,
            }

    # ---------------------------------------------------------
    # STATUS
    # ---------------------------------------------------------

    def is_running(self):
        """Check whether ARP monitoring is active."""

        with self._lock:
            return self._running

    def get_monitoring_status(self):
        """Return ARP monitor status."""

        return {
            "running": self.is_running(),
            "scapy_available": SCAPY_AVAILABLE,
            "interface": self.interface,
            "error": self._capture_error,
        }


# Shared ARP monitor instance.
arp_monitor = ARPMonitor()


# ---------------------------------------------------------
# MODULE TEST
# ---------------------------------------------------------

if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    print("\n========== ANTISNIFF ARP MONITOR ==========\n")

    monitor = ARPMonitor()

    result = monitor.start_monitoring()
    print(result)

    if result["success"]:
        try:
            print("\nMonitoring ARP traffic for 15 seconds...")
            threading.Event().wait(15)

        except KeyboardInterrupt:
            print("\nStopping ARP monitoring...")

        finally:
            print(monitor.stop_monitoring())

    print("\nARP Statistics:")
    print(monitor.get_statistics())

    print("\nObserved ARP Table:")
    for entry in monitor.get_arp_table():
        print(entry)

    print("\nRecent Mapping Changes:")
    for change in monitor.get_mapping_changes():
        print(change)

    print("\nRecent ARP Observations:")
    for observation in monitor.get_recent_observations():
        print(observation)
