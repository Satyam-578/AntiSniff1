
import logging
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Optional

from backend.monitoring.protocol_monitor import protocol_monitor
from backend.database import add_security_event


logger = logging.getLogger(__name__)


class PlaintextDetector:
    """
    Detects potentially insecure plaintext protocols from
    ProtocolMonitor observations.

    This module analyzes metadata only. It does not inspect payloads,
    capture credentials, or modify network traffic.
    """

    # Protocols that should be investigated because they commonly
    # transmit application data without encryption.
    PLAINTEXT_PROTOCOLS = {
        "HTTP",
        "FTP_CONTROL",
        "FTP_DATA",
        "TELNET",
    }

    # Severity assigned to each protocol.
    PROTOCOL_SEVERITY = {
        "HTTP": "MEDIUM",
        "FTP_CONTROL": "HIGH",
        "FTP_DATA": "HIGH",
        "TELNET": "HIGH",
    }

    def __init__(self, check_interval: float = 3.0):
        self.check_interval = max(0.5, float(check_interval))

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._running = False
        self._error: Optional[str] = None

        # Each flow is reported only once during this detector's
        # lifetime, preventing repeated alerts for every packet.
        self._processed_flows = set()
        self._processed_order = deque(maxlen=2000)

        self._detected_count = 0
        self._last_analysis: Optional[str] = None
        self._recent_detections = deque(maxlen=100)

    @staticmethod
    def _timestamp() -> str:
        """Return the current UTC timestamp."""
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _make_flow_fingerprint(observation: dict) -> tuple:
        """
        Create a fingerprint using protocol and endpoint metadata.

        Timestamp is intentionally excluded so repeated packets
        belonging to the same flow do not generate duplicate alerts.
        """
        return (
            observation.get("protocol"),
            observation.get("source_ip"),
            observation.get("destination_ip"),
            observation.get("source_port"),
            observation.get("destination_port"),
            observation.get("transport"),
        )

    def _already_processed(self, fingerprint: tuple) -> bool:
        with self._lock:
            return fingerprint in self._processed_flows

    def _remember_processed(self, fingerprint: tuple):
        """Remember a processed flow while keeping memory bounded."""
        with self._lock:
            if fingerprint in self._processed_flows:
                return

            if len(self._processed_order) == self._processed_order.maxlen:
                oldest = self._processed_order.popleft()
                self._processed_flows.discard(oldest)

            self._processed_order.append(fingerprint)
            self._processed_flows.add(fingerprint)

    def _classify_observation(self, observation: dict) -> Optional[dict]:
        """
        Classify one protocol observation.

        Returns None for encrypted or unclassified protocols.
        """
        protocol = observation.get("protocol")

        if protocol not in self.PLAINTEXT_PROTOCOLS:
            return None

        # Require the monitor to have explicitly classified the
        # observation as unencrypted.
        if observation.get("encrypted") is not False:
            return None

        severity = self.PROTOCOL_SEVERITY[protocol]

        source_ip = observation.get("source_ip")
        destination_ip = observation.get("destination_ip")

        source_port = observation.get("source_port")
        destination_port = observation.get("destination_port")

        if not source_ip or not destination_ip:
            return None

        if protocol == "HTTP":
            description = (
                f"Potentially unencrypted HTTP communication detected "
                f"between {source_ip}:{source_port} and "
                f"{destination_ip}:{destination_port}. "
                "HTTP does not provide transport encryption by itself."
            )

        elif protocol in {"FTP_CONTROL", "FTP_DATA"}:
            description = (
                f"Potentially unencrypted FTP communication detected "
                f"between {source_ip}:{source_port} and "
                f"{destination_ip}:{destination_port}. "
                "Traditional FTP does not encrypt its communication."
            )

        else:
            description = (
                f"Potentially unencrypted Telnet communication detected "
                f"between {source_ip}:{source_port} and "
                f"{destination_ip}:{destination_port}. "
                "Telnet does not provide transport encryption."
            )

        return {
            "event_type": "PLAINTEXT_PROTOCOL_DETECTED",
            "protocol": protocol,
            "severity": severity,
            "description": description,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": source_port,
            "destination_port": destination_port,
            "transport": observation.get("transport"),
            "timestamp": observation.get("timestamp") or self._timestamp(),
        }

    def analyze_observation(self, observation: dict) -> Optional[dict]:
        """
        Analyze one protocol observation and save a security event
        if a potentially plaintext protocol is identified.

        Returns detection details, or None when no new detection
        is generated.
        """
        if not isinstance(observation, dict):
            return None

        detection = self._classify_observation(observation)

        if detection is None:
            return None

        fingerprint = self._make_flow_fingerprint(observation)

        if self._already_processed(fingerprint):
            return None

        try:
            event_id = add_security_event(
                event_type=detection["event_type"],
                severity=detection["severity"],
                description=detection["description"],
                source_ip=detection["source_ip"],
                destination_ip=detection["destination_ip"],
                status="Open",
            )

            detection["event_id"] = event_id

        except Exception as exc:
            logger.exception(
                "Could not save plaintext protocol event: %s",
                exc,
            )
            return None

        self._remember_processed(fingerprint)

        with self._lock:
            self._detected_count += 1
            self._recent_detections.append(detection)

        logger.warning(
            "Potential plaintext protocol detected: %s | %s:%s -> %s:%s",
            detection["protocol"],
            detection["source_ip"],
            detection["source_port"],
            detection["destination_ip"],
            detection["destination_port"],
        )

        return detection

    def analyze_once(self) -> list:
        """
        Analyze the latest protocol observations.

        Returns a list of newly generated detections.
        """
        detections = []

        try:
            observations = protocol_monitor.get_recent_protocols(
                limit=500
            )

            for observation in observations:
                detection = self.analyze_observation(observation)

                if detection is not None:
                    detections.append(detection)

            with self._lock:
                self._last_analysis = self._timestamp()

        except Exception as exc:
            with self._lock:
                self._error = str(exc)

            logger.exception("Plaintext protocol analysis failed.")

        return detections

    def _monitor_loop(self):
        """Continuously analyze protocol observations."""
        logger.info("Plaintext detection service started.")

        try:
            while not self._stop_event.is_set():
                self.analyze_once()
                self._stop_event.wait(self.check_interval)

        except Exception as exc:
            with self._lock:
                self._error = str(exc)

            logger.exception("Plaintext detection service failed.")

        finally:
            with self._lock:
                self._running = False

            logger.info("Plaintext detection service stopped.")

    def start_monitoring(self) -> bool:
        """Start continuous plaintext protocol detection."""
        with self._lock:
            if self._running:
                return False

            if self._thread is not None and self._thread.is_alive():
                return False

            self._stop_event.clear()
            self._error = None
            self._running = True

            self._thread = threading.Thread(
                target=self._monitor_loop,
                name="AntiSniff-PlaintextDetector",
                daemon=True,
            )

            self._thread.start()

        logger.info("Plaintext detector thread started.")
        return True

    def stop_monitoring(self) -> bool:
        """Stop continuous plaintext protocol detection."""
        with self._lock:
            if not self._running:
                return False

            self._stop_event.set()
            monitor_thread = self._thread

        if monitor_thread and monitor_thread.is_alive():
            monitor_thread.join(timeout=5)

        return True

    def get_recent_detections(self, limit: int = 50) -> list:
        """Return recent detections, newest first."""
        limit = max(1, min(int(limit), 100))

        with self._lock:
            return list(self._recent_detections)[-limit:][::-1]

    def get_statistics(self) -> dict:
        """Return plaintext detector statistics."""
        with self._lock:
            return {
                "running": self._running,
                "detected_count": self._detected_count,
                "processed_flow_count": len(self._processed_flows),
                "recent_detection_count": len(self._recent_detections),
                "last_analysis": self._last_analysis,
                "error": self._error,
            }

    def get_monitoring_status(self) -> dict:
        """Return detector and protocol monitor health information."""
        return {
            "detector": self.get_statistics(),
            "protocol_monitor_running": protocol_monitor.is_running(),
        }


# Shared detector instance used by the Flask application.
plaintext_detector = PlaintextDetector()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    print("\nAntiSniff Plaintext Detector Test")
    print("=" * 40)

    # Start the protocol monitor before the detector.
    print("\nStarting protocol monitor...")
    protocol_monitor.start_monitoring()

    print("Starting plaintext detector...")
    plaintext_detector.start_monitoring()

    try:
        print("\nMonitoring protocol activity for 20 seconds...")
        threading.Event().wait(20)

    except KeyboardInterrupt:
        print("\nTest interrupted.")

    finally:
        plaintext_detector.stop_monitoring()
        protocol_monitor.stop_monitoring()

        print("\nPlaintext Detector Statistics")
        print("-" * 40)
        print(plaintext_detector.get_statistics())

        print("\nRecent Detections")
        print("-" * 40)

        for detection in plaintext_detector.get_recent_detections(10):
            print(detection)

        print("\nPlaintext detector test completed.")
