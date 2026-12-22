
import logging
import socket
import ipaddress
import threading
from datetime import datetime, timezone
from typing import Optional

import psutil

from backend.database import (
    add_security_event,
    get_security_events,
)

logger = logging.getLogger(__name__)


class PortAuditor:
    """
    Audits TCP listening ports and locally bound UDP sockets.

    Identifies potentially exposed services and retrieves associated
    process information where permitted by Windows.

    This module is read-only. It does not terminate processes,
    close ports, or modify firewall settings.
    """

    # Commonly sensitive services that deserve investigation
    # when exposed on non-loopback interfaces.
    RISKY_PORTS = {
        21: ("FTP", "HIGH"),
        22: ("SSH", "MEDIUM"),
        23: ("TELNET", "HIGH"),
        135: ("RPC", "MEDIUM"),
        139: ("NETBIOS", "HIGH"),
        445: ("SMB", "HIGH"),
        1433: ("MSSQL", "HIGH"),
        1521: ("ORACLE_DB", "HIGH"),
        3306: ("MYSQL", "HIGH"),
        3389: ("RDP", "HIGH"),
        5432: ("POSTGRESQL", "HIGH"),
        5900: ("VNC", "HIGH"),
        6379: ("REDIS", "HIGH"),
        27017: ("MONGODB", "HIGH"),
    }
    # Known UDP service ports worth auditing.
    # Arbitrary dynamically assigned UDP ports are excluded.
    MONITORED_UDP_PORTS = {
        53,     # DNS
        67,     # DHCP Server
        68,     # DHCP Client
        69,     # TFTP
        123,    # NTP
        137,    # NetBIOS Name Service
        138,    # NetBIOS Datagram Service
        161,    # SNMP
        500,    # IPsec IKE
        1900,   # SSDP
        5353,   # mDNS
        5355,   # LLMNR
    }
    UDP_SERVICES = {
        53: "DNS",
        67: "DHCP_SERVER",
        68: "DHCP_CLIENT",
        69: "TFTP",
        123: "NTP",
        137: "NETBIOS_NAME_SERVICE",
        138: "NETBIOS_DATAGRAM",
        161: "SNMP",
        500: "IPSEC_IKE",
        1900: "SSDP",
        5353: "MDNS",
        5355: "LLMNR",
    }

    def __init__(self):
        self._lock = threading.RLock()

        self._last_audit: Optional[dict] = None
        self._last_audit_time: Optional[str] = None
        self._last_error: Optional[str] = None

        self._finding_count = 0

        # Suppress repeated database events for unchanged sockets.
        self._recorded_findings = set()
        self._load_recorded_findings()

    @staticmethod
    def _timestamp() -> str:
        """Return the current UTC timestamp."""
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _normalise_address(address) -> tuple:
        """
        Extract IP and port from a psutil socket address.

        IPv4 addresses normally have two fields.
        IPv6 addresses may contain additional fields.
        """
        if not address:
            return None, None

        try:
            ip_address = str(address[0])
            port = int(address[1])
            return ip_address, port

        except (IndexError, TypeError, ValueError):
            return None, None

    @staticmethod
    def _is_loopback(ip_address: Optional[str]) -> bool:
        """Check whether an IP address is a loopback address."""
        if not ip_address:
            return False

        try:
            return ip_address.split("%")[0] in ("127.0.0.1", "::1") or (
                ip_address.startswith("127.")
            )
        except Exception:
            return False

    @staticmethod
    def _is_wildcard(ip_address: Optional[str]) -> bool:
        """Check whether a socket listens on all local interfaces."""
        if not ip_address:
            return False

        try:
            address = ipaddress.ip_address(
                ip_address.split("%")[0]
            )
            return address.is_unspecified

        except ValueError:
            return False
    
    @staticmethod
    def _is_link_local(ip_address: Optional[str]) -> bool:
        """Check whether an IP address is IPv6 link-local."""
        if not ip_address:
            return False

        try:
            address = ipaddress.ip_address(
                ip_address.split("%")[0]
            )
            return address.version == 6 and address.is_link_local

        except ValueError:
            return False


    @staticmethod
    def _get_process_info(pid: Optional[int]) -> dict:
        """
        Retrieve the process name and PID.

        Process information may be unavailable when Windows
        denies access to another process.
        """
        if pid is None:
            return {
                "pid": None,
                "process_name": "Unknown",
                "process_access": "PID unavailable",
            }

        try:
            process = psutil.Process(pid)

            return {
                "pid": pid,
                "process_name": process.name(),
                "process_access": "Available",
            }

        except psutil.NoSuchProcess:
            return {
                "pid": pid,
                "process_name": "Process no longer exists",
                "process_access": "Unavailable",
            }

        except psutil.AccessDenied:
            return {
                "pid": pid,
                "process_name": "Access denied",
                "process_access": "Access denied",
            }

        except Exception as exc:
            return {
                "pid": pid,
                "process_name": "Unknown",
                "process_access": str(exc),
            }

    def _get_network_connections(self) -> list:
        """
        Retrieve local TCP and UDP network connections.

        psutil may require elevated permissions to inspect
        connections belonging to all processes.
        """
        return psutil.net_connections(kind="inet")

    
    def _classify_socket(
        self,
        protocol: str,
        local_ip: str,
        local_port: int,
    ) -> Optional[dict]:
        """
        Classify potentially exposed TCP and UDP services.

        TCP risky services retain their existing classifications.
        UDP findings are limited to recognized service ports.
        """
        if self._is_loopback(local_ip):
            return None

        protocol = protocol.upper()

        if protocol not in ("TCP", "UDP"):
            return None

        # Ignore arbitrary UDP ports, especially temporary endpoints.
        if (
            protocol == "UDP"
            and local_port not in self.MONITORED_UDP_PORTS
        ):
            return None

        wildcard = self._is_wildcard(local_ip)
        link_local = self._is_link_local(local_ip)
        risky_service = self.RISKY_PORTS.get(local_port)
        udp_service = self.UDP_SERVICES.get(local_port)

        # Existing risky-port classifications are TCP-specific.
        if risky_service and protocol == "TCP":
            service_name, severity = risky_service

            return {
                "finding_type": "RISKY_SERVICE_EXPOSED",
                "severity": severity,
                "service": service_name,
                "description": (
                    f"A {service_name} service is listening on "
                    f"{local_ip}:{local_port} using TCP. "
                    "This service should be checked to ensure that "
                    "it is required and appropriately protected."
                ),
            }

        if wildcard:
            return {
                "finding_type": "SERVICE_LISTENING_ALL_INTERFACES",
                "severity": "MEDIUM",
                "service": (
                    udp_service
                    if protocol == "UDP" and udp_service
                    else "Unknown"
                ),
                "description": (
                    f"A {protocol} socket is bound to "
                    f"{local_ip}:{local_port}, which may make it "
                    "accessible through multiple network interfaces. "
                    "Verify whether this exposure is intentional."
                ),
            }

        return {
            "finding_type": "SERVICE_LISTENING_ON_NETWORK_INTERFACE",
            "severity": "LOW",
            "service": (
                udp_service
                if protocol == "UDP" and udp_service
                else "Unknown"
            ),
            "description": (
                f"A {protocol} socket is bound to "
                f"{local_ip}:{local_port}. "
                + (
                    "This is an IPv6 link-local address, limited to the "
                    "local network link. Verify whether this service is required."
                    if link_local
                    else "Check whether this network-facing service is required."
                )
            ),
        }


    def _build_socket_record(self, connection) -> Optional[dict]:
        """Convert a psutil connection into a standard socket record."""
        local_ip, local_port = self._normalise_address(
            connection.laddr
        )

        if local_ip is None or local_port is None:
            return None

        if connection.type == socket.SOCK_STREAM:
            protocol = "TCP"

            if connection.status != psutil.CONN_LISTEN:
                return None

            socket_status = "LISTEN"

        elif connection.type == socket.SOCK_DGRAM:
            protocol = "UDP"

            # UDP is connectionless, so it does not use LISTEN state.
            socket_status = "BOUND"

        else:
            return None

        process_info = self._get_process_info(connection.pid)

        finding = self._classify_socket(
            protocol=protocol,
            local_ip=local_ip,
            local_port=local_port,
        )

        return {
            "protocol": protocol,
            "local_ip": local_ip,
            "local_port": local_port,
            "status": socket_status,
            "pid": process_info["pid"],
            "process_name": process_info["process_name"],
            "process_access": process_info["process_access"],
            "finding": finding,
        }

    @staticmethod
    def _make_fingerprint(record: dict) -> tuple:
        """Create an identifier for a socket finding."""
        return (
            record["protocol"],
            record["local_ip"],
            record["local_port"],
            record["pid"],
            record["finding"]["finding_type"],
        )
    
   
    @staticmethod
    def _fingerprint_from_event(event: dict) -> Optional[tuple]:
        """
        Reconstruct a socket fingerprint from a stored security event.
        Uses the stored source IP to identify the correct port in both
        IPv4 and IPv6 descriptions.
        """
        import re

        event_type = event.get("event_type")
        source_ip = event.get("source_ip")
        description = event.get("description", "")

        if not event_type or not source_ip or not description:
            return None

        # Match the port immediately following the exact stored IP.
        ip_pattern = re.escape(str(source_ip))
        port_match = re.search(
            ip_pattern + r":(\d{1,5})\b",
            description,
            re.IGNORECASE,
        )

        protocol_match = re.search(
            r"\b(TCP|UDP)\b",
            description,
            re.IGNORECASE,
        )

        pid_match = re.search(
            r"\bPID:\s*(\d+)",
            description,
            re.IGNORECASE,
        )

        if not all([port_match, protocol_match, pid_match]):
            return None

        return (
            protocol_match.group(1).upper(),
            source_ip,
            int(port_match.group(1)),
            int(pid_match.group(1)),
            event_type,
        )

    def _load_recorded_findings(self) -> None:
        """
        Load existing open port findings from SQLite
        to prevent duplicate event insertion after restarts.
        """

        port_event_types = {
            "RISKY_SERVICE_EXPOSED",
            "SERVICE_LISTENING_ALL_INTERFACES",
            "SERVICE_LISTENING_ON_NETWORK_INTERFACE",
        }

        try:
            events = get_security_events(
                limit=1000,
                status="Open",
            )

            fingerprints = set()

            for event in events:

                if event.get("event_type") not in port_event_types:
                    continue

                fingerprint = self._fingerprint_from_event(event)

                if fingerprint is not None:
                    fingerprints.add(fingerprint)

            with self._lock:
                self._recorded_findings.update(fingerprints)

            logger.info(
                "Loaded %s existing port fingerprints.",
                len(fingerprints),
            )

        except Exception:
            logger.exception(
                "Could not load existing port fingerprints."
            )
    def _save_finding(self, record: dict) -> bool:
        """Save a new socket finding without duplicate insertion."""
        finding = record["finding"]
        fingerprint = self._make_fingerprint(record)

        description = (
            f"{finding['description']} "
            f"Associated process: {record['process_name']} "
            f"(PID: {record['pid']})."
        )

        try:
            with self._lock:

                if fingerprint in self._recorded_findings:
                    return False

                event_id = add_security_event(
                    event_type=finding["finding_type"],
                    severity=finding["severity"],
                    description=description,
                    source_ip=record["local_ip"],
                    destination_ip=None,
                    status="Open",
                )

                self._recorded_findings.add(fingerprint)
                self._finding_count += 1

            record["event_id"] = event_id

            logger.warning(
                "Port security finding: %s:%s | %s | %s",
                record["local_ip"],
                record["local_port"],
                finding["service"],
                finding["severity"],
            )

            return True

        except Exception:
            logger.exception(
                "Could not save port security finding."
            )
            return False

    def audit_ports(self) -> dict:
        """
        Perform a read-only audit of local listening TCP ports
        and bound UDP sockets.

        Returns socket information, security findings and summary.
        """
        audit_time = self._timestamp()

        try:
            connections = self._get_network_connections()

            sockets = []
            findings = []
            new_events = 0

            for connection in connections:
                try:
                    record = self._build_socket_record(connection)

                    if record is None:
                        continue

                    sockets.append({
                        key: value
                        for key, value in record.items()
                        if key != "finding"
                    })

                    if record["finding"] is not None:
                        findings.append(record)

                        if self._save_finding(record):
                            new_events += 1

                except Exception:
                    logger.exception(
                        "Failed to inspect an individual socket."
                    )

            high_count = sum(
                1 for record in findings
                if record["finding"]["severity"] == "HIGH"
            )

            medium_count = sum(
                1 for record in findings
                if record["finding"]["severity"] == "MEDIUM"
            )

            low_count = sum(
                1 for record in findings
                if record["finding"]["severity"] == "LOW"
            )

            tcp_count = sum(
                1 for record in sockets
                if record["protocol"] == "TCP"
            )

            udp_count = sum(
                1 for record in sockets
                if record["protocol"] == "UDP"
            )

            result = {
                "success": True,
                "audit_time": audit_time,
                "sockets": sockets,
                "findings": [
                    {
                        **record["finding"],
                        "local_ip": record["local_ip"],
                        "local_port": record["local_port"],
                        "protocol": record["protocol"],
                        "pid": record["pid"],
                        "process_name": record["process_name"],
                        "process_access": record["process_access"],
                        "event_id": record.get("event_id"),
                    }
                    for record in findings
                ],
                "summary": {
                    "total_sockets": len(sockets),
                    "tcp_listeners": tcp_count,
                    "udp_bound_sockets": udp_count,
                    "total_findings": len(findings),
                    "high": high_count,
                    "medium": medium_count,
                    "low": low_count,
                    "new_database_events": new_events,
                },
                "overall_status": (
                    "ISSUES_FOUND" if findings else "NO_ISSUES_DETECTED"
                ),
                "read_only": True,
            }

            with self._lock:
                self._last_audit = result
                self._last_audit_time = audit_time
                self._last_error = None

            logger.info(
                "Port audit completed. Sockets: %s, findings: %s",
                len(sockets),
                len(findings),
            )

            return result

        except psutil.AccessDenied as exc:
            return self._audit_failure(
                audit_time,
                "Access denied while reading network connections. "
                "Try running the terminal as Administrator. "
                f"Details: {exc}",
            )

        except Exception as exc:
            return self._audit_failure(audit_time, str(exc))

    def _audit_failure(self, audit_time: str, error: str) -> dict:
        """Create a consistent result when an audit fails."""
        with self._lock:
            self._last_error = error

        logger.error("Port audit failed: %s", error)

        return {
            "success": False,
            "audit_time": audit_time,
            "sockets": [],
            "findings": [],
            "summary": {
                "total_sockets": 0,
                "tcp_listeners": 0,
                "udp_bound_sockets": 0,
                "total_findings": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "new_database_events": 0,
            },
            "overall_status": "AUDIT_FAILED",
            "error": error,
            "read_only": True,
        }

    def get_last_audit(self) -> Optional[dict]:
        """Return the most recent port audit."""
        with self._lock:
            return self._last_audit

    def get_audit_status(self) -> dict:
        """Return auditor status."""
        with self._lock:
            return {
                "last_audit_time": self._last_audit_time,
                "recorded_finding_count": self._finding_count,
                "last_error": self._last_error,
                "audit_available": self._last_audit is not None,
            }


# Shared instance used by the Flask application.
port_auditor = PortAuditor()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    print("\nAntiSniff Port Auditor")
    print("=" * 45)

    print("\nStarting read-only port audit...")

    result = port_auditor.audit_ports()

    if result["success"]:
        print("\nOverall Status:", result["overall_status"])

        print("\nSocket Summary")
        print("-" * 40)
        print(result["summary"])

        print("\nListening TCP / Bound UDP Sockets")
        print("-" * 40)

        for record in result["sockets"]:
            print(
                f"{record['protocol']:4} "
                f"{record['local_ip']}:{record['local_port']} "
                f"| {record['status']} "
                f"| {record['process_name']} "
                f"| PID: {record['pid']}"
            )

        print("\nSecurity Findings")
        print("-" * 40)

        if result["findings"]:
            for finding in result["findings"]:
                print(
                    f"[{finding['severity']}] "
                    f"{finding['protocol']} "
                    f"{finding['local_ip']}:{finding['local_port']} "
                    f"| {finding['service']} "
                    f"| {finding['process_name']}"
                )

                print(f"  {finding['description']}")

        else:
            print("No potentially exposed services detected.")

    else:
        print("\nPort audit failed:")
        print(result.get("error"))

    print("\nAuditor Status")
    print("-" * 40)
    print(port_auditor.get_audit_status())

    print("\nPort audit completed.")
