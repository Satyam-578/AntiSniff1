
import logging
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Optional

from backend.monitoring.arp_monitor import arp_monitor
from backend.monitoring.gateway_monitor import gateway_monitor
from backend.database import add_security_event


logger = logging.getLogger(__name__)


class ARPDetector:
    """
    Analyzes ARP monitoring results and reports suspicious
    IP-to-MAC mapping changes.

    This detector is passive. It does not send packets, modify
    ARP tables, or automatically block network traffic.
    """

    def __init__(self, check_interval: float = 2.0):
        self.check_interval = max(0.5, float(check_interval))

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._running = False
        self._error: Optional[str] = None

        # Fingerprints prevent the same observation from generating
        # repeated database events on every polling cycle.
        self._processed_changes = set()
        self._processed_order = deque(maxlen=1000)

        self._detected_count = 0
        self._last_analysis: Optional[str] = None
        self._recent_detections = deque(maxlen=100)

    @staticmethod
    def _timestamp() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _normalise_mac(mac: Optional[str]) -> Optional[str]:
        if not mac:
            return None
        return str(mac).strip().upper()

    def _get_gateway_ip(self) -> Optional[str]:
        """Get the gateway IP from the gateway monitor."""
        try:
            status = gateway_monitor.get_gateway_status()
            return status.get("gateway_ip")
        except Exception:
            logger.exception("Could not get gateway information.")
            return None

    def _make_fingerprint(self, change: dict) -> tuple:
        """Build a unique identifier for an ARP mapping change."""
        return (
            change.get("timestamp"),
            change.get("ip_address"),
            self._normalise_mac(change.get("previous_mac")),
            self._normalise_mac(change.get("current_mac")),
        )

    def _already_processed(self, fingerprint: tuple) -> bool:
        with self._lock:
            return fingerprint in self._processed_changes

    def _remember_processed(self, fingerprint: tuple):
        """Remember a processed change, keeping memory bounded."""
        with self._lock:
            if fingerprint in self._processed_changes:
                return

            if len(self._processed_order) == self._processed_order.maxlen:
                oldest = self._processed_order.popleft()
                self._processed_changes.discard(oldest)

            self._processed_order.append(fingerprint)
            self._processed_changes.add(fingerprint)

    def _classify_change(self, change: dict, gateway_ip: Optional[str]):
        """
        Classify a mapping change.

        Gateway mapping changes are assigned HIGH severity.
        Other mapping changes are assigned MEDIUM severity.
        """
        ip_address = change.get("ip_address")
        previous_mac = self._normalise_mac(change.get("previous_mac"))
        current_mac = self._normalise_mac(change.get("current_mac"))

        is_gateway = bool(gateway_ip and ip_address == gateway_ip)

        if is_gateway:
            severity = "HIGH"
            event_type = "GATEWAY_ARP_MAPPING_CHANGED"
            description = (
                f"The default gateway IP {ip_address} changed its MAC "
                f"address from {previous_mac} to {current_mac}. "
                "This may indicate ARP spoofing or a legitimate network change."
            )
        else:
            severity = "MEDIUM"
            event_type = "ARP_MAPPING_CHANGED"
            description = (
                f"An ARP mapping change was observed for IP {ip_address}: "
                f"{previous_mac} changed to {current_mac}. "
                "Investigate whether this is a legitimate device or "
                "a possible ARP spoofing indicator."
            )

        return {
            "event_type": event_type,
            "severity": severity,
            "description": description,
            "source_ip": ip_address,
            "previous_mac": previous_mac,
            "current_mac": current_mac,
            "is_gateway": is_gateway,
            "timestamp": change.get("timestamp") or self._timestamp(),
        }

    def analyze_change(self, change: dict) -> Optional[dict]:
        """
        Analyze one ARP mapping change and save a security event.

        Returns the detection details, or None if the observation
        has already been processed or is invalid.
        """
        if not isinstance(change, dict):
            return None

        ip_address = change.get("ip_address")
        previous_mac = self._normalise_mac(change.get("previous_mac"))
        current_mac = self._normalise_mac(change.get("current_mac"))

        if not ip_address or not previous_mac or not current_mac:
            return None

        if previous_mac == current_mac:
            return None

        fingerprint = self._make_fingerprint(change)

        if self._already_processed(fingerprint):
            return None

        gateway_ip = self._get_gateway_ip()
        detection = self._classify_change(change, gateway_ip)

        try:
            event_id = add_security_event(
                event_type=detection["event_type"],
                severity=detection["severity"],
                description=detection["description"],
                source_ip=detection["source_ip"],
                destination_ip=None,
                status="Open",
            )

            detection["event_id"] = event_id

        except Exception as exc:
            logger.exception("Failed to save ARP security event: %s", exc)

            # Do not mark it processed if database storage failed.
            return None

        self._remember_processed(fingerprint)

        with self._lock:
            self._detected_count += 1
            self._recent_detections.append(detection)

        logger.warning(
            "Suspicious ARP mapping change detected: %s (%s -> %s)",
            ip_address,
            previous_mac,
            current_mac,
        )

        return detection

    def analyze_once(self) -> list:
        """
        Analyze currently available ARP mapping changes.

        Returns a list of newly generated detections.
        """
        detections = []

        try:
            changes = arp_monitor.get_mapping_changes(limit=200)

            for change in changes:
                detection = self.analyze_change(change)

                if detection is not None:
                    detections.append(detection)

            with self._lock:
                self._last_analysis = self._timestamp()

        except Exception as exc:
            self._error = str(exc)
            logger.exception("ARP analysis failed: %s", exc)

        return detections

    def _monitor_loop(self):
        """Continuously analyze ARP mapping changes."""
        logger.info("ARP detection service started.")

        try:
            while not self._stop_event.is_set():
                self.analyze_once()
                self._stop_event.wait(self.check_interval)

        except Exception as exc:
            self._error = str(exc)
            logger.exception("ARP detection service failed: %s", exc)

        finally:
            with self._lock:
                self._running = False

            logger.info("ARP detection service stopped.")

    def start_monitoring(self) -> bool:
        """Start continuous ARP analysis."""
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
                name="AntiSniff-ARPDetector",
                daemon=True,
            )

            self._thread.start()

        logger.info("ARP detector thread started.")
        return True

    def stop_monitoring(self) -> bool:
        """Stop continuous ARP analysis."""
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
        """Return ARP detector statistics."""
        with self._lock:
            return {
                "running": self._running,
                "detected_count": self._detected_count,
                "processed_change_count": len(self._processed_changes),
                "recent_detection_count": len(self._recent_detections),
                "last_analysis": self._last_analysis,
                "error": self._error,
            }

    def get_monitoring_status(self) -> dict:
        """Return detector and ARP monitor health information."""
        return {
            "detector": self.get_statistics(),
            "arp_monitor_running": arp_monitor.is_running(),
            "gateway_monitor": gateway_monitor.get_gateway_status(),
        }


# Shared detector instance used by the application.
arp_detector = ARPDetector()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    print("\nAntiSniff ARP Detector Test")
    print("=" * 40)

    # Start the source monitors before starting detection.
    print("\nStarting ARP monitor...")
    arp_monitor.start_monitoring()

    print("Starting gateway monitor...")
    gateway_monitor.start_monitoring()

    print("Starting ARP detector...")
    arp_detector.start_monitoring()

    try:
        print("\nAnalyzing ARP activity for 20 seconds...")
        threading.Event().wait(20)

    except KeyboardInterrupt:
        print("\nTest interrupted.")

    finally:
        arp_detector.stop_monitoring()
        gateway_monitor.stop_monitoring()
        arp_monitor.stop_monitoring()

        print("\nARP Detector Statistics")
        print("-" * 40)
        print(arp_detector.get_statistics())

        print("\nRecent Detections")
        print("-" * 40)

        for detection in arp_detector.get_recent_detections(10):
            print(detection)

        print("\nARP detector test completed.")
