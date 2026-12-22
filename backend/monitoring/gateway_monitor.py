
import json
import logging
import re
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Optional

from backend.monitoring.network_monitor import network_monitor
from backend.monitoring.arp_monitor import arp_monitor


logger = logging.getLogger(__name__)


class GatewayMonitor:
    """
    Monitors the default gateway's IP-to-MAC address mapping.

    Uses the existing NetworkMonitor to identify the gateway IP and
    the existing ARPMonitor to obtain observed IP-to-MAC mappings.

    A mapping change is recorded as a security indicator, not as
    definitive proof of ARP spoofing.
    """

    
    def __init__(self, check_interval: float = 2.0):
        self.check_interval = max(0.5, float(check_interval))

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._monitor_thread: Optional[threading.Thread] = None

        self._running = False
        self._capture_error: Optional[str] = None

        self._gateway_ip: Optional[str] = None
        self._baseline_mac: Optional[str] = None
        self._current_mac: Optional[str] = None
        self._baseline_source: Optional[str] = None

    # Track changed MAC addresses without automatically
    # trusting them as the new baseline.
        self._pending_mac: Optional[str] = None
        self._pending_count = 0
        self._pending_since: Optional[str] = None

        self._last_checked: Optional[str] = None
        self._last_change: Optional[dict] = None

        self._changes = deque(maxlen=100)


    @staticmethod
    def _timestamp() -> str:
        """Return the current UTC timestamp."""
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _extract_mac(mapping) -> Optional[str]:
        """
        Extract a MAC address from the value returned by ARPMonitor.

        ARPMonitor may return a MAC string directly or a dictionary
        containing the MAC address.
        """
        if isinstance(mapping, str):
            return mapping.strip().upper() or None

        if isinstance(mapping, dict):
            for key in ("mac_address", "mac", "hwsrc"):
                value = mapping.get(key)

                if isinstance(value, str) and value.strip():
                    return value.strip().upper()

        return None

    def _get_gateway_ip(self) -> Optional[str]:
        """Get the default gateway IP from NetworkMonitor."""
        try:
            network_info = network_monitor.get_network_info()

            if not isinstance(network_info, dict):
                return None

            gateway_ip = network_info.get("gateway_ip")

            if gateway_ip and gateway_ip != "0.0.0.0":
                return str(gateway_ip)

        except Exception:
            logger.exception("Could not retrieve default gateway information.")

        return None

    def _get_gateway_mac(self, gateway_ip: str) -> Optional[str]:
        """Get the currently observed MAC address of the gateway."""
        try:
            mapping = arp_monitor.get_mapping(gateway_ip)
            return self._extract_mac(mapping)

        except Exception:
            logger.exception(
                "Could not retrieve ARP mapping for gateway %s.",
                gateway_ip,
            )
            return None
    def _get_windows_gateway_mac(
        self,
        gateway_ip: str,
    ) -> Optional[str]:
        """
        Retrieve the gateway MAC from the Windows neighbor table.

        This is a fallback for Wi-Fi adapters that do not expose
        ARP frames to Scapy.
        """

        if not gateway_ip:
            return None

        powershell_script = (
            "Get-NetNeighbor "
            "-AddressFamily IPv4 "
            f"-IPAddress '{gateway_ip}' "
            "| Select-Object IPAddress,LinkLayerAddress,State "
            "| ConvertTo-Json -Compress"
        )

        try:
            result = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    powershell_script,
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )

            if not result.stdout.strip():
                return None

            neighbor = json.loads(result.stdout.strip())

            if isinstance(neighbor, list):
                neighbor = neighbor[0] if neighbor else None

            if not isinstance(neighbor, dict):
                return None

            if neighbor.get("IPAddress") != gateway_ip:
                return None

            state = neighbor.get("State")

            # Accept only usable neighbor states.
            if str(state).strip().lower() not in {
                "reachable",
                "stale",
                "delay",
                "probe",
                "5",
                "6",
                "7",
                "8",
            }:
                return None

            mac = neighbor.get("LinkLayerAddress", "")

            mac = str(mac).strip().lower().replace("-", ":")

            if not re.fullmatch(
                r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",
                mac,
            ):
                return None

            if mac == "00:00:00:00:00:00":
                return None

            return mac

        except Exception:
            logger.exception(
                "Could not retrieve gateway MAC from Windows neighbor table."
            )
            return None
    def _record_change(
        self,
        gateway_ip: str,
        previous_mac: Optional[str],
        current_mac: str,
    ) -> dict:
        """Record a gateway MAC address change."""
        change = {
            "timestamp": self._timestamp(),
            "gateway_ip": gateway_ip,
            "previous_mac": previous_mac,
            "current_mac": current_mac,
            "status": "GATEWAY_MAC_CHANGED",
            "severity": "HIGH",
            "description": (
                f"The MAC address associated with gateway {gateway_ip} "
                f"changed from {previous_mac or 'UNKNOWN'} to {current_mac}."
            ),
        }

        with self._lock:
            self._changes.append(change)
            self._last_change = change

        logger.warning(
            "Gateway MAC address changed: %s | %s -> %s",
            gateway_ip,
            previous_mac or "UNKNOWN",
            current_mac,
        )

        return change

    
    def check_gateway(self) -> dict:
        """
        Check the default gateway MAC address.

        Preserve the original baseline when a different MAC
        is observed. Track the changed MAC as an untrusted
        candidate and avoid duplicate change events.
        """

        gateway_ip = self._get_gateway_ip()

        if not gateway_ip:
            return {
                "success": False,
                "status": "NO_GATEWAY",
                "message": "Could not determine the default gateway.",
            }

        current_mac = self._get_gateway_mac(gateway_ip)
        mac_source = "arp_monitor"

        if not current_mac:
            current_mac = self._get_windows_gateway_mac(gateway_ip)
            mac_source = "windows_neighbor_table"

        if current_mac:
            current_mac = current_mac.strip().upper()

        with self._lock:

            self._last_checked = datetime.now(
                timezone.utc
            ).isoformat()

            self._gateway_ip = gateway_ip

            if not current_mac:
                return {
                    "success": True,
                    "status": "WAITING_FOR_ARP",
                    "gateway_ip": gateway_ip,
                    "baseline_mac": self._baseline_mac,
                    "current_mac": None,
                    "pending_mac": self._pending_mac,
                    "mac_source": None,
                    "message": (
                        "Gateway MAC address is not currently available."
                    ),
                }

            self._current_mac = current_mac

            # Establish the initial baseline.
            if self._baseline_mac is None:

                self._baseline_mac = current_mac
                self._baseline_source = mac_source

                self._pending_mac = None
                self._pending_count = 0
                self._pending_since = None

                return {
                    "success": True,
                    "status": "BASELINE_ESTABLISHED",
                    "gateway_ip": gateway_ip,
                    "baseline_mac": self._baseline_mac,
                    "current_mac": current_mac,
                    "mac_source": mac_source,
                    "message": "Gateway MAC baseline established.",
                }

            # The observed MAC matches the trusted baseline.
            if current_mac == self._baseline_mac:

                self._pending_mac = None
                self._pending_count = 0
                self._pending_since = None

                return {
                    "success": True,
                    "status": "UNCHANGED",
                    "gateway_ip": gateway_ip,
                    "baseline_mac": self._baseline_mac,
                    "current_mac": current_mac,
                    "mac_source": mac_source,
                    "message": "Gateway MAC address is unchanged.",
                }

            # A different MAC has been observed.
            if current_mac != self._pending_mac:

                self._pending_mac = current_mac
                self._pending_count = 1
                self._pending_since = self._last_checked

                change = {
                    "timestamp": self._last_checked,
                    "ip_address": gateway_ip,
                    "previous_mac": self._baseline_mac,
                    "current_mac": current_mac,
                    "mac_source": mac_source,
                    "observations": self._pending_count,
                }

                self._changes.append(change)
                self._last_change = change

                return {
                    "success": True,
                    "status": "MAC_CHANGED",
                    "gateway_ip": gateway_ip,
                    "baseline_mac": self._baseline_mac,
                    "current_mac": current_mac,
                    "pending_mac": self._pending_mac,
                    "pending_count": self._pending_count,
                    "mac_source": mac_source,
                    "change": change,
                    "message": (
                        "Gateway MAC differs from the trusted baseline. "
                        "The original baseline has been preserved."
                    ),
                }

            # Same untrusted MAC observed again.
            self._pending_count += 1

            return {
                "success": True,
                "status": "MAC_CHANGE_PERSISTING",
                "gateway_ip": gateway_ip,
                "baseline_mac": self._baseline_mac,
                "current_mac": current_mac,
                "pending_mac": self._pending_mac,
                "pending_count": self._pending_count,
                "pending_since": self._pending_since,
                "mac_source": mac_source,
                "last_change": self._last_change,
                "message": (
                    "The changed gateway MAC is still being observed. "
                    "The original baseline remains unchanged."
                ),
            }


    def _monitor_loop(self):
        """Periodically check the gateway mapping."""
        logger.info("Gateway monitoring started.")

        try:
            while not self._stop_event.is_set():
                self.check_gateway()
                self._stop_event.wait(self.check_interval)

        except Exception as exc:
            self._capture_error = str(exc)
            logger.exception("Gateway monitoring failed: %s", exc)

        finally:
            with self._lock:
                self._running = False

            logger.info("Gateway monitoring stopped.")

    def start_monitoring(self) -> bool:
        """Start the gateway monitoring background thread."""
        with self._lock:
            if self._running:
                return False

            if (
                self._monitor_thread is not None
                and self._monitor_thread.is_alive()
            ):
                return False

            self._stop_event.clear()
            self._capture_error = None
            self._running = True

            self._monitor_thread = threading.Thread(
                target=self._monitor_loop,
                name="AntiSniff-GatewayMonitor",
                daemon=True,
            )

            self._monitor_thread.start()

        logger.info("Gateway monitor thread started.")
        return True

    def stop_monitoring(self) -> bool:
        """Stop the gateway monitoring background thread."""
        with self._lock:
            if not self._running:
                return False

            self._stop_event.set()
            monitor_thread = self._monitor_thread

        if monitor_thread and monitor_thread.is_alive():
            monitor_thread.join(timeout=5)

        return True


    def get_gateway_status(self) -> dict:
        """Return the latest gateway monitoring information."""

        with self._lock:
            return {
                "running": self._running,
                "gateway_ip": self._gateway_ip,

                # Trusted gateway information
                "baseline_mac": self._baseline_mac,
                "baseline_source": self._baseline_source,

                # Currently observed gateway information
                "current_mac": self._current_mac,

                # Unverified MAC change information
                "pending_mac": self._pending_mac,
                "pending_count": self._pending_count,
                "pending_since": self._pending_since,

                "last_checked": self._last_checked,
                "last_change": self._last_change,

                "error": self._capture_error,
                "arp_monitor_running": arp_monitor.is_running(),
            }


    def get_gateway_changes(self, limit: int = 50) -> list:
        """Return recent gateway MAC address changes."""
        limit = max(1, min(int(limit), 100))

        with self._lock:
            return list(self._changes)[-limit:][::-1]

    def get_monitoring_status(self) -> dict:
        """Return a general monitoring status summary."""
        with self._lock:
            return {
                "running": self._running,
                "gateway_ip": self._gateway_ip,
                "baseline_mac": self._baseline_mac,
                "baseline_source": self._baseline_source,
                "current_mac": self._current_mac,
                "change_count": len(self._changes),
                "last_checked": self._last_checked,
                "error": self._capture_error,
            }


# Shared instance used by the application.
gateway_monitor = GatewayMonitor()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    print("\nAntiSniff Gateway Monitor Test")
    print("=" * 40)

    # The ARP monitor must be running first so it can observe
    # the gateway's IP-to-MAC mapping.
    print("\nStarting ARP monitor...")
    arp_monitor.start_monitoring()

    time.sleep(3)

    print("\nStarting gateway monitor...")
    gateway_monitor.start_monitoring()

    try:
        for iteration in range(5):
            time.sleep(3)

            print(f"\nGateway Check {iteration + 1}")
            print("-" * 30)
            print(gateway_monitor.get_gateway_status())

    except KeyboardInterrupt:
        print("\nStopping test...")

    finally:
        gateway_monitor.stop_monitoring()
        arp_monitor.stop_monitoring()

        print("\nGateway monitor test completed.")
