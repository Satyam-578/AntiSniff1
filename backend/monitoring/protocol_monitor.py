
import logging
import threading
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Optional
from scapy.all import IP, TCP, UDP, sniff, get_if_list, get_if_addr


from backend.monitoring.network_monitor import network_monitor





# Optional TLS layer support.
# TLS classification can still work using port-based detection
# if Scapy's TLS module is unavailable or fails to initialize.

try:
    from scapy.layers.tls.all import TLS
    TLS_LAYER_AVAILABLE = True

except Exception as exc:
    TLS = None
    TLS_LAYER_AVAILABLE = False

    logging.warning(
        "Scapy TLS layer unavailable. "
        "Using port-based TLS classification instead. Reason: %s",
        exc
    )



logger = logging.getLogger(__name__)


class ProtocolMonitor:
    """
    Passively monitors visible network traffic and identifies
    common protocols using packet metadata and port numbers.

    Does not intentionally inspect or store application payloads.
    """

    # Common protocol ports.
    HTTP_PORTS = {80, 8080, 8000, 8008, 8888}
    HTTPS_PORTS = {443, 8443}
    FTP_CONTROL_PORTS = {21}
    FTP_DATA_PORTS = {20}
    TELNET_PORTS = {23}

    def __init__(self, interface: Optional[str] = None):
        self.interface = interface

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._capture_thread: Optional[threading.Thread] = None

        self._running = False
        self._capture_error: Optional[str] = None

        self._recent_protocols = deque(maxlen=500)
        self._protocol_counts = Counter()
        self._transport_counts = Counter()

        self._packet_count = 0
        self._classified_count = 0
        self._unclassified_count = 0

    @staticmethod
    def _timestamp() -> str:
        """Return the current UTC timestamp."""
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _get_transport(packet) -> tuple:
        """Extract transport protocol and port information."""
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            return "TCP", int(tcp.sport), int(tcp.dport)

        if packet.haslayer(UDP):
            udp = packet[UDP]
            return "UDP", int(udp.sport), int(udp.dport)

        return "OTHER", None, None

    def _identify_protocol(
        self,
        packet,
        transport: str,
        source_port: Optional[int],
        destination_port: Optional[int],
    ) -> tuple:
        """
        Identify a protocol using TLS layer information and
        common source/destination port conventions.

        Returns:
            (protocol_name, encrypted, classification_method)
        """
        ports = {
            port
            for port in (source_port, destination_port)
            if port is not None
        }

        # A decoded TLS layer is stronger evidence than port-only detection.
        if TLS_LAYER_AVAILABLE and packet.haslayer(TLS):
            return "TLS", True, "TLS_LAYER"

        if ports.intersection(self.HTTPS_PORTS):
            return "TLS/HTTPS", True, "PORT"

        if ports.intersection(self.HTTP_PORTS):
            return "HTTP", False, "PORT"

        if transport == "TCP":
            if ports.intersection(self.FTP_CONTROL_PORTS):
                return "FTP_CONTROL", False, "PORT"

            if ports.intersection(self.FTP_DATA_PORTS):
                return "FTP_DATA", False, "PORT"

            if ports.intersection(self.TELNET_PORTS):
                return "TELNET", False, "PORT"

        return "OTHER", None, "UNCLASSIFIED"

    def process_packet(self, packet) -> Optional[dict]:
        """
        Process one captured packet and save protocol metadata.

        Payload contents are not read or stored.
        """
        if not packet.haslayer(IP):
            return None

        ip_layer = packet[IP]

        transport, source_port, destination_port = self._get_transport(
            packet
        )

        if transport == "OTHER":
            return None

        protocol, encrypted, method = self._identify_protocol(
            packet,
            transport,
            source_port,
            destination_port,
        )

        observation = {
            "timestamp": self._timestamp(),
            "source_ip": ip_layer.src,
            "destination_ip": ip_layer.dst,
            "source_port": source_port,
            "destination_port": destination_port,
            "transport": transport,
            "protocol": protocol,
            "encrypted": encrypted,
            "classification_method": method,
        }

        with self._lock:
            self._packet_count += 1
            self._transport_counts[transport] += 1

            if protocol == "OTHER":
                self._unclassified_count += 1
            else:
                self._classified_count += 1
                self._protocol_counts[protocol] += 1

            self._recent_protocols.append(observation)

        return observation

    def _resolve_capture_interface(self) -> str:
        """
        Resolve the Npcap interface matching the active network IP.
        """
        if self.interface:
            return self.interface

        network_info = network_monitor.get_network_info()
        local_ip = network_info.get("local_ip")

        if not local_ip:
            raise RuntimeError(
                "Cannot resolve capture interface: "
                "active network IP is unavailable."
            )

        for interface in get_if_list():
            try:
                interface_ip = get_if_addr(interface)

                if interface_ip == local_ip:
                    logger.info(
                        "Protocol monitor resolved capture interface: %s",
                        interface
                    )
                    return interface

            except Exception as exc:
                logger.debug(
                    "Could not inspect interface %s: %s",
                    interface,
                    exc
                )

        raise RuntimeError(
            f"No Scapy interface found for active IP {local_ip}."
        )

    def _capture_packets(self):
        """Capture TCP and UDP packets on the active network interface."""

        logger.info("Protocol monitoring started.")

        try:
            capture_interface = self._resolve_capture_interface()
            self.interface = capture_interface

            logger.info(
                "Protocol capture using interface: %s",
                capture_interface
            )

            while not self._stop_event.is_set():
                sniff(
                    iface=capture_interface,
                    filter="tcp or udp",
                    store=False,
                    prn=self.process_packet,
                    timeout=1,
                )

        except Exception as exc:
            self._capture_error = str(exc)
            logger.exception(
                "Protocol packet capture failed: %s",
                exc
            )

        finally:
            with self._lock:
                self._running = False

            logger.info("Protocol monitoring stopped.")


    def start_monitoring(self) -> bool:
        """Start passive protocol monitoring."""
        with self._lock:
            if self._running:
                return False

            if (
                self._capture_thread is not None
                and self._capture_thread.is_alive()
            ):
                return False

            self._stop_event.clear()
            self._capture_error = None
            self._running = True

            self._capture_thread = threading.Thread(
                target=self._capture_packets,
                name="AntiSniff-ProtocolMonitor",
                daemon=True,
            )

            self._capture_thread.start()

        logger.info("Protocol monitor thread started.")
        return True

    def stop_monitoring(self) -> bool:
        """Stop protocol monitoring and verify thread termination."""

        with self._lock:

            capture_thread = self._capture_thread

            if not self._running:
                if (
                    capture_thread is None
                    or not capture_thread.is_alive()
                ):
                    return True

            self._stop_event.set()

        # Wait for the capture thread to terminate.
        if (
            capture_thread is not None
            and capture_thread.is_alive()
            and capture_thread is not threading.current_thread()
        ):
            capture_thread.join(timeout=10)

        # Verify actual thread termination.
        if (
            capture_thread is not None
            and capture_thread.is_alive()
        ):
            logger.warning(
                "Protocol capture thread did not terminate within timeout."
            )
            return False

        with self._lock:
            return not self._running

    def get_recent_protocols(self, limit: int = 50) -> list:
        """Return recent protocol observations, newest first."""
        limit = max(1, min(int(limit), 500))

        with self._lock:
            return list(self._recent_protocols)[-limit:][::-1]

    def get_statistics(self) -> dict:
        """Return protocol and transport statistics."""
        with self._lock:
            return {
                "packet_count": self._packet_count,
                "classified_count": self._classified_count,
                "unclassified_count": self._unclassified_count,
                "protocol_counts": dict(self._protocol_counts),
                "transport_counts": dict(self._transport_counts),
                "recent_observation_count": len(
                    self._recent_protocols
                ),
            }

    def get_monitoring_status(self) -> dict:
        """Return the current monitor state."""
        with self._lock:
            return {
                "running": self._running,
                "interface": self.interface,
                "tls_layer_available": TLS_LAYER_AVAILABLE,
                "packet_count": self._packet_count,
                "classified_count": self._classified_count,
                "unclassified_count": self._unclassified_count,
                "error": self._capture_error,
            }

    def is_running(self) -> bool:
        """Check whether the monitor is running."""
        with self._lock:
            return self._running


# Shared instance used by the Flask application.
protocol_monitor = ProtocolMonitor()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    print("\nAntiSniff Protocol Monitor Test")
    print("=" * 40)

    print("\nStarting protocol monitoring...")
    protocol_monitor.start_monitoring()

    try:
        print("\nMonitoring for 15 seconds...")
        threading.Event().wait(15)

    except KeyboardInterrupt:
        print("\nTest interrupted.")

    finally:
        protocol_monitor.stop_monitoring()

        print("\nProtocol Statistics")
        print("-" * 40)
        print(protocol_monitor.get_statistics())

        print("\nRecent Protocol Observations")
        print("-" * 40)

        for observation in protocol_monitor.get_recent_protocols(10):
            print(observation)

        print("\nMonitor Status")
        print(protocol_monitor.get_monitoring_status())

        print("\nProtocol monitor test completed.")
