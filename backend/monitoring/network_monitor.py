
"""
AntiSniff - Network Monitor

Collects local network information and observes packet metadata
visible to this Windows 11 laptop.

Packet payloads are deliberately not stored.
"""

import json
import logging
import subprocess
import threading

from collections import deque
from datetime import datetime, timezone
from typing import Optional

import psutil


try:
    from scapy.all import sniff

    SCAPY_AVAILABLE = True

except ImportError:
    SCAPY_AVAILABLE = False


logger = logging.getLogger(__name__)

# Keep only a limited number of recent packet metadata records.
PACKET_HISTORY_LIMIT = 100


class NetworkMonitor:
    """Collect network information and monitor visible packet metadata."""

    def __init__(self):

        self._lock = threading.Lock()
        self._stop_event = threading.Event()

        self._capture_thread: Optional[threading.Thread] = None

        self._running = False
        self._capture_error = None

        self._packet_count = 0
        self._bytes_observed = 0
        self._protocol_counts = {}

        self._recent_packets = deque(
            maxlen=PACKET_HISTORY_LIMIT
        )

    # ---------------------------------------------------------
    # NETWORK INFORMATION
    # ---------------------------------------------------------

    @staticmethod
    def _get_default_gateway():
        """
        Get the default IPv4 gateway and its Windows interface name.

        Uses Windows routing information instead of Scapy's
        Npcap interface identifiers.
        """

        powershell_script = r"""
        $route = Get-NetRoute `
            -AddressFamily IPv4 `
            -DestinationPrefix '0.0.0.0/0' `
            -ErrorAction Stop |
            Where-Object {
                $_.NextHop -and $_.NextHop -ne '0.0.0.0'
            } |
            Sort-Object RouteMetric, InterfaceMetric |
            Select-Object -First 1

        if ($null -eq $route) {
            throw 'No IPv4 default route found.'
        }

        $adapter = Get-NetAdapter `
            -InterfaceIndex $route.InterfaceIndex `
            -ErrorAction Stop

        [PSCustomObject]@{
            gateway_ip = $route.NextHop
            interface_name = $adapter.Name
            interface_index = $route.InterfaceIndex
        } | ConvertTo-Json -Compress
        """

        try:

            result = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    powershell_script
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=True
            )

            route_info = json.loads(result.stdout.strip())

            gateway_ip = route_info.get("gateway_ip")
            interface_name = route_info.get("interface_name")

            if not gateway_ip or not interface_name:
                return None, None

            logger.info(
                "Default gateway detected: %s via %s",
                gateway_ip,
                interface_name
            )

            return gateway_ip, interface_name

        except Exception as exc:

            logger.exception(
                "Unable to determine Windows default gateway: %s",
                exc
            )

            return None, None

    @staticmethod
    def _get_ipv4_addresses():
        """Return IPv4 addresses assigned to network interfaces."""

        addresses = {}

        try:

            interfaces = psutil.net_if_addrs()

            for interface_name, interface_addresses in interfaces.items():

                for address in interface_addresses:

                    if address.family.name == "AF_INET":

                        addresses[interface_name] = address.address
                        break

        except Exception as exc:

            logger.exception(
                "Could not read interface addresses: %s",
                exc
            )

        return addresses

    def get_network_info(self):
        """
        Return network interfaces, local IPv4 address,
        default gateway and connection status.
        """

        interface_addresses = self._get_ipv4_addresses()

        interface_stats = psutil.net_if_stats()

        gateway_ip, gateway_interface = self._get_default_gateway()

        interfaces = []

        for interface_name, local_ip in interface_addresses.items():

            stats = interface_stats.get(interface_name)

            interfaces.append({
                "name": interface_name,
                "ip_address": local_ip,
                "is_up": bool(stats.isup) if stats else False,
                "speed_mbps": stats.speed if stats else None,
                "mtu": stats.mtu if stats else None,
            })

        selected_interface = None
        local_ip = None

        # Match the Windows default-route interface to psutil.
        if gateway_interface:

            for interface in interfaces:

                if (
                    interface["name"].casefold()
                    == gateway_interface.casefold()
                ):

                    selected_interface = interface["name"]
                    local_ip = interface["ip_address"]

                    break

        # Do not silently select an unrelated adapter if
        # the default-route interface cannot be matched.
        connected = bool(
            selected_interface
            and local_ip
            and gateway_ip
        )

        return {
            "status": "Connected" if connected else "Disconnected",
            "connected": connected,
            "active_interface": selected_interface,
            "local_ip": local_ip,
            "gateway_ip": gateway_ip,
            "interfaces": interfaces,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    # ---------------------------------------------------------
    # SYSTEM NETWORK COUNTERS
    # ---------------------------------------------------------

    @staticmethod
    def get_system_traffic_stats():
        """
        Return cumulative bytes and packets reported by Windows.

        These counters are system interface counters, not exclusively
        the packets captured by AntiSniff.
        """

        try:

            counters = psutil.net_io_counters(pernic=True)

            result = {}

            for interface_name, stats in counters.items():

                result[interface_name] = {
                    "bytes_sent": stats.bytes_sent,
                    "bytes_received": stats.bytes_recv,
                    "packets_sent": stats.packets_sent,
                    "packets_received": stats.packets_recv,
                    "errors_in": stats.errin,
                    "errors_out": stats.errout,
                    "drops_in": stats.dropin,
                    "drops_out": stats.dropout,
                }

            return result

        except Exception as exc:

            logger.exception(
                "Could not read network counters: %s",
                exc
            )

            return {}

    # ---------------------------------------------------------
    # PACKET METADATA PROCESSING
    # ---------------------------------------------------------

    def _process_packet(self, packet):
        """Process one observed packet without retaining its payload."""

        try:

            packet_info = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source_ip": None,
                "destination_ip": None,
                "protocol": "OTHER",
                "length": len(packet),
            }

            if packet.haslayer("IP"):

                ip_layer = packet["IP"]

                packet_info["source_ip"] = ip_layer.src
                packet_info["destination_ip"] = ip_layer.dst

                if packet.haslayer("TCP"):

                    packet_info["protocol"] = "TCP"

                elif packet.haslayer("UDP"):

                    packet_info["protocol"] = "UDP"

                elif packet.haslayer("ICMP"):

                    packet_info["protocol"] = "ICMP"

                else:

                    packet_info["protocol"] = "IP"

            elif packet.haslayer("ARP"):

                arp_layer = packet["ARP"]

                packet_info["source_ip"] = arp_layer.psrc
                packet_info["destination_ip"] = arp_layer.pdst

                packet_info["protocol"] = "ARP"

            else:

                packet_info["protocol"] = "OTHER"

            with self._lock:

                self._packet_count += 1

                self._bytes_observed += packet_info["length"]

                protocol = packet_info["protocol"]

                self._protocol_counts[protocol] = (
                    self._protocol_counts.get(protocol, 0) + 1
                )

                self._recent_packets.append(packet_info)

        except Exception as exc:

            logger.debug(
                "Packet processing error: %s",
                exc
            )

    # ---------------------------------------------------------
    # BACKGROUND PACKET CAPTURE
    # ---------------------------------------------------------

    def _capture_packets(self):
        """Run Scapy packet capture in a background thread."""

        try:

            logger.info(
                "AntiSniff packet monitoring started."
            )

            # Capture IP and ARP metadata visible through Npcap.
            # store=False prevents Scapy from retaining raw packets.

            while not self._stop_event.is_set():

                sniff(
                    filter="ip or arp",
                    store=False,
                    prn=self._process_packet,
                    timeout=1
                )

        except Exception as exc:

            self._capture_error = str(exc)

            logger.exception(
                "Packet capture failed: %s",
                exc
            )

        finally:

            with self._lock:
                self._running = False

            logger.info(
                "AntiSniff packet monitoring stopped."
            )

    def start_monitoring(self):
        """Start packet monitoring if it is not already running."""

        if not SCAPY_AVAILABLE:

            return {
                "success": False,
                "message": "Scapy is unavailable. Install Scapy and Npcap.",
            }

        with self._lock:

            if self._running:

                return {
                    "success": True,
                    "message": "Network monitoring is already running.",
                }

            self._stop_event.clear()

            self._capture_error = None

            self._running = True

            self._capture_thread = threading.Thread(
                target=self._capture_packets,
                name="AntiSniff-NetworkMonitor",
                daemon=True
            )

            self._capture_thread.start()

        return {
            "success": True,
            "message": "Network monitoring started.",
        }

    def stop_monitoring(self):
        """Request the background capture thread to stop."""

        self._stop_event.set()

        if (
            self._capture_thread
            and self._capture_thread.is_alive()
        ):

            self._capture_thread.join(timeout=3)

        return {
            "success": not self._running,
            "message": (
                "Network monitoring stopped."
                if not self._running
                else "Stop requested; capture thread is still stopping."
            ),
        }

    # ---------------------------------------------------------
    # MONITORING RESULTS
    # ---------------------------------------------------------

    def get_traffic_stats(self):
        """Return packet-capture counters and Windows interface counters."""

        with self._lock:

            captured_stats = {
                "packets_observed": self._packet_count,
                "bytes_observed": self._bytes_observed,
                "protocol_counts": dict(self._protocol_counts),
            }

        return {
            "capture": captured_stats,
            "system_interfaces": self.get_system_traffic_stats(),
            "monitoring": self.is_running(),
        }

    def get_recent_packets(self, limit=20):
        """Return recent packet metadata, newest first."""

        limit = max(
            1,
            min(int(limit), PACKET_HISTORY_LIMIT)
        )

        with self._lock:

            packets = list(self._recent_packets)

        return list(reversed(packets[-limit:]))

    def is_running(self):
        """Return whether the capture thread is active."""

        with self._lock:

            return self._running

    def get_monitoring_status(self):
        """Return monitoring state and any capture error."""

        return {
            "running": self.is_running(),
            "scapy_available": SCAPY_AVAILABLE,
            "error": self._capture_error,
        }


# ---------------------------------------------------------
# SHARED MONITOR INSTANCE
# ---------------------------------------------------------

# Other AntiSniff modules import this shared instance.
network_monitor = NetworkMonitor()


# ---------------------------------------------------------
# SIMPLE MODULE TEST
# ---------------------------------------------------------

if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    print("\n========== ANTISNIFF NETWORK MONITOR ==========\n")

    monitor = NetworkMonitor()

    print("Network information:")

    print(monitor.get_network_info())

    print("\nSystem traffic counters:")

    print(monitor.get_system_traffic_stats())

    print("\nStarting packet monitoring...")

    result = monitor.start_monitoring()

    print(result)

    if result["success"]:

        try:

            print("\nMonitoring for 10 seconds...")

            threading.Event().wait(10)

        except KeyboardInterrupt:

            print("\nStopping monitoring...")

        finally:

            print(monitor.stop_monitoring())

    print("\nPacket statistics:")

    print(monitor.get_traffic_stats())

    print("\nRecent packet metadata:")

    for item in monitor.get_recent_packets():

        print(item)
