
"""
AntiSniff - Windows Firewall Log Monitor
-----------------------------------------
Reads Windows Defender Firewall log records in real time.

Responsibilities:
1. Monitor the Windows Firewall log file.
2. Parse ALLOW and DROP records.
3. Support IPv4, IPv6, TCP, UDP and ICMP.
4. Track newly appended records without repeatedly processing them.
5. Recover from log truncation and rotation.
6. Retain a bounded history of firewall observations.
7. Expose monitoring statistics to SecurityService.

Security:
- Read-only monitoring.
- Does not modify firewall rules or settings.
- Does not inspect packet payloads.
- Does not automatically classify DROP records as attacks.
- Does not insert ordinary traffic into security_events.
"""

import logging
import threading
import time

from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional


logger = logging.getLogger(__name__)


# =========================================================
# CONFIGURATION
# =========================================================

FIREWALL_LOG_PATH = Path(
    r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log"
)

POLL_INTERVAL = 1.0

HISTORY_LIMIT = 500

READ_CHUNK_SIZE = 65536

EXPECTED_FIELD_COUNT = 18


# =========================================================
# FIREWALL LOG MONITOR
# =========================================================

class FirewallLogMonitor:
    """Continuously read newly appended Windows Firewall records."""

    def __init__(
        self,
        log_path: Path = FIREWALL_LOG_PATH,
        poll_interval: float = POLL_INTERVAL,
    ):

        self.log_path = Path(log_path)

        self.poll_interval = max(0.2, float(poll_interval))

        self._lock = threading.RLock()

        self._stop_event = threading.Event()

        self._thread: Optional[threading.Thread] = None

        self._running = False

        self._error = None

        self._file_position = 0

        self._file_identity = None

        self._pending_data = b""

        self._field_names = []

        self._total_records = 0

        self._allow_count = 0

        self._drop_count = 0

        self._malformed_count = 0

        self._protocol_counts = Counter()

        self._action_counts = Counter()

        self._recent_records = deque(
            maxlen=HISTORY_LIMIT
        )

        self._last_record_time = None

        self._last_file_check = None

    # -----------------------------------------------------
    # TIMESTAMP
    # -----------------------------------------------------

    @staticmethod
    def _timestamp():

        return datetime.now(
            timezone.utc
        ).isoformat()

    # -----------------------------------------------------
    # FILE IDENTITY
    # -----------------------------------------------------

    def _get_file_identity(self):

        try:

            stat = self.log_path.stat()

            return (
                stat.st_dev,
                stat.st_ino,
            )

        except OSError:

            return None

    # -----------------------------------------------------
    # HEADER PARSING
    # -----------------------------------------------------

    def _parse_header(self, line: str) -> bool:
        """
        Read the Windows #Fields header.

        Returns True if the line contains field definitions.
        """

        if not line.startswith("#Fields:"):

            return False

        fields_text = line.split(
            ":",
            1
        )[1].strip()

        self._field_names = fields_text.split()

        return True

    # -----------------------------------------------------
    # RECORD PARSING
    # -----------------------------------------------------

    def _parse_record(self, line: str) -> Optional[Dict[str, Any]]:
        """
        Parse one Windows Firewall log record.

        Expected fields:

        date time action protocol src-ip dst-ip
        src-port dst-port size tcpflags tcpsyn
        tcpack tcpwin icmptype icmpcode info
        path pid
        """

        line = line.strip()

        if not line or line.startswith("#"):

            if line.startswith("#Fields:"):

                self._parse_header(line)

            return None

        fields = line.split()

        if len(fields) != EXPECTED_FIELD_COUNT:

            with self._lock:

                self._malformed_count += 1

            logger.debug(
                "Skipping malformed firewall record."
            )

            return None

        if self._field_names:

            if len(self._field_names) != len(fields):

                with self._lock:

                    self._malformed_count += 1

                return None

            record = dict(
                zip(
                    self._field_names,
                    fields
                )
            )

        else:

            names = [
                "date",
                "time",
                "action",
                "protocol",
                "src-ip",
                "dst-ip",
                "src-port",
                "dst-port",
                "size",
                "tcpflags",
                "tcpsyn",
                "tcpack",
                "tcpwin",
                "icmptype",
                "icmpcode",
                "info",
                "path",
                "pid",
            ]

            record = dict(
                zip(names, fields)
            )

        action = record.get(
            "action",
            ""
        ).upper()

        if action not in {"ALLOW", "DROP"}:

            with self._lock:

                self._malformed_count += 1

            return None

        protocol = record.get(
            "protocol",
            ""
        ).upper()

        if protocol not in {"TCP", "UDP", "ICMP", "ICMPV6"}:

            protocol = "OTHER"

        normalized = {
            "timestamp": (
                record.get("date", "")
                + " "
                + record.get("time", "")
            ),

            "action": action,

            "protocol": protocol,

            "source_ip": record.get("src-ip"),

            "destination_ip": record.get("dst-ip"),

            "source_port": self._safe_integer(
                record.get("src-port")
            ),

            "destination_port": self._safe_integer(
                record.get("dst-port")
            ),

            "size": self._safe_integer(
                record.get("size")
            ),

            "tcp_flags": record.get("tcpflags"),

            "icmp_type": record.get("icmptype"),

            "icmp_code": record.get("icmpcode"),

            "direction": record.get("path"),

            "process_id": self._safe_integer(
                record.get("pid")
            ),

            "observed_at": self._timestamp(),
        }

        return normalized

    # -----------------------------------------------------
    # SAFE INTEGER CONVERSION
    # -----------------------------------------------------

    @staticmethod
    def _safe_integer(value):

        try:

            if value in {
                None,
                "-",
                "",
                "*",
            }:

                return None

            return int(value)

        except (TypeError, ValueError):

            return None

    # -----------------------------------------------------
    # RECORD STORAGE
    # -----------------------------------------------------

    def _process_record(self, record):

        with self._lock:

            self._total_records += 1

            action = record["action"]

            protocol = record["protocol"]

            self._action_counts[action] += 1

            self._protocol_counts[protocol] += 1

            if action == "ALLOW":

                self._allow_count += 1

            elif action == "DROP":

                self._drop_count += 1

            self._last_record_time = record["observed_at"]

            self._recent_records.append(record)

    # -----------------------------------------------------
    # FILE READING
    # -----------------------------------------------------

    def _read_new_records(self):
        """
        Read only newly appended complete log lines.

        Incomplete final lines are retained until the next poll.
        File truncation or replacement resets the read position.
        """

        if not self.log_path.exists():

            self._error = "Firewall log file does not exist."

            return

        identity = self._get_file_identity()

        if identity is None:

            return

        file_size = self.log_path.stat().st_size

        # Detect replacement or truncation.
        if (
            self._file_identity != identity
            or file_size < self._file_position
        ):

            logger.info(
                "Firewall log file changed. Resetting read position."
            )

            self._file_position = 0

            self._pending_data = b""

            self._field_names = []

            self._file_identity = identity

        with self.log_path.open("rb") as file:

            file.seek(self._file_position)

            new_data = file.read(READ_CHUNK_SIZE)

            self._file_position = file.tell()

        if not new_data:

            return

        combined = self._pending_data + new_data

        lines = combined.split(b"\n")

        self._pending_data = lines.pop()

        for raw_line in lines:

            try:

                line = raw_line.decode(
                    "utf-8",
                    errors="replace"
                ).strip()

                if not line:

                    continue

                if line.startswith("#Fields:"):

                    self._parse_header(line)

                    continue

                record = self._parse_record(line)

                if record is not None:

                    self._process_record(record)

            except Exception as exc:

                with self._lock:

                    self._malformed_count += 1

                logger.debug(
                    "Firewall record processing failed: %s",
                    exc
                )

        self._last_file_check = self._timestamp()

        self._error = None

    # -----------------------------------------------------
    # BACKGROUND MONITORING
    # -----------------------------------------------------

    def _monitor_loop(self):

        logger.info(
            "Windows Firewall log monitoring started."
        )

        try:

            while not self._stop_event.is_set():

                try:

                    self._read_new_records()

                except Exception as exc:

                    self._error = str(exc)

                    logger.exception(
                        "Firewall log reading failed."
                    )

                self._stop_event.wait(
                    self.poll_interval
                )

        finally:

            with self._lock:

                self._running = False

            logger.info(
                "Windows Firewall log monitoring stopped."
            )

    # -----------------------------------------------------
    # START MONITORING
    # -----------------------------------------------------

    def start_monitoring(self):

        with self._lock:

            if self._running:

                return {
                    "success": True,
                    "message": (
                        "Firewall log monitoring is already running."
                    ),
                }

            if not self.log_path.exists():

                return {
                    "success": False,
                    "message": (
                        "Windows Firewall log file was not found."
                    ),
                    "log_path": str(self.log_path),
                }

            self._stop_event.clear()

            self._error = None

            self._thread = threading.Thread(
                target=self._monitor_loop,
                name="AntiSniff-FirewallLogMonitor",
                daemon=True,
            )

            self._running = True

            self._thread.start()

        return {
            "success": True,
            "message": "Firewall log monitoring started.",
            "log_path": str(self.log_path),
        }

    # -----------------------------------------------------
    # STOP MONITORING
    # -----------------------------------------------------

    def stop_monitoring(self):

        self._stop_event.set()

        if (
            self._thread
            and self._thread.is_alive()
        ):

            self._thread.join(timeout=3)

        running = self.is_running()

        return {
            "success": not running,
            "message": (
                "Firewall log monitoring stopped."
                if not running
                else "Firewall log monitor is still stopping."
            ),
        }

    # -----------------------------------------------------
    # RUNNING STATE
    # -----------------------------------------------------

    def is_running(self):

        with self._lock:

            return self._running

    # -----------------------------------------------------
    # MONITORING STATISTICS
    # -----------------------------------------------------

    def get_statistics(self):

        with self._lock:

            return {
                "total_records": self._total_records,

                "allow_records": self._allow_count,

                "drop_records": self._drop_count,

                "malformed_records": self._malformed_count,

                "protocol_counts": dict(
                    self._protocol_counts
                ),

                "action_counts": dict(
                    self._action_counts
                ),

                "last_record_time": self._last_record_time,

                "last_file_check": self._last_file_check,

                "log_path": str(self.log_path),

                "file_exists": self.log_path.exists(),

                "running": self._running,

                "error": self._error,
            }

    # -----------------------------------------------------
    # RECENT RECORDS
    # -----------------------------------------------------

    def get_recent_records(self, limit=50):

        limit = max(
            1,
            min(int(limit), HISTORY_LIMIT)
        )

        with self._lock:

            records = list(self._recent_records)

        return list(
            reversed(
                records[-limit:]
            )
        )

    # -----------------------------------------------------
    # STANDARD MONITORING STATUS
    # -----------------------------------------------------

    def get_monitoring_status(self):

        return {
            "running": self.is_running(),
            "log_path": str(self.log_path),
            "file_exists": self.log_path.exists(),
            "error": self._error,
        }


# =========================================================
# SHARED INSTANCE
# =========================================================

firewall_log_monitor = FirewallLogMonitor()


# =========================================================
# STANDALONE TEST
# =========================================================

if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format=(
            "%(asctime)s | %(levelname)s | %(message)s"
        ),
    )

    monitor = FirewallLogMonitor()

    print("\n========== FIREWALL LOG MONITOR ==========\n")

    print("Log file:", monitor.log_path)

    result = monitor.start_monitoring()

    print("\nStart result:")

    print(result)

    if result["success"]:

        try:

            print("\nMonitoring for 15 seconds...")

            time.sleep(15)

        except KeyboardInterrupt:

            print("\nStopping monitor...")

        finally:

            print(monitor.stop_monitoring())

    print("\nStatistics:")

    print(monitor.get_statistics())

    print("\nRecent firewall records:")

    for record in monitor.get_recent_records(10):

        print(record)

    print("\nFirewall log monitor test completed.")
