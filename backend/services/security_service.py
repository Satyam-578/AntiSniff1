
"""
AntiSniff - Security Service
-----------------------------
Central integration service for the AntiSniff application.

Responsibilities:
1. Start and stop monitoring components.
2. Coordinate ARP and plaintext detection.
3. Run firewall and port security audits.
4. Perform overall security risk assessments.
5. Retrieve dashboard information and security alerts.
6. Coordinate firewall protection operations.
7. Expose a unified interface to the Flask application.

This module connects existing AntiSniff components.
It does not implement packet capture or detection algorithms itself.
"""

import logging
import threading

from datetime import datetime, timezone
from typing import Any, Dict, Optional
from backend.monitoring.firewall_log_monitor import (
    firewall_log_monitor,
)
from backend.monitoring.network_monitor import network_monitor
from backend.monitoring.arp_monitor import arp_monitor
from backend.monitoring.gateway_monitor import gateway_monitor
from backend.monitoring.protocol_monitor import protocol_monitor

from backend.detection.arp_detector import arp_detector
from backend.detection.plaintext_detector import plaintext_detector
from backend.detection.firewall_auditor import firewall_auditor
from backend.detection.port_auditor import port_auditor

from backend.services.risk_assessor import risk_assessor
from backend.protection.protection_engine import protection_engine

from backend.database import (
    initialize_database,
    get_security_events,
    get_database_statistics,
    update_security_event_status,
)


logger = logging.getLogger(__name__)


class SecurityService:
    """
    Main service coordinating AntiSniff's security components.
    """

    def __init__(self):

        self._lock = threading.RLock()

        self._initialized = False
        self._monitoring_started = False

        self._start_time = None
        self._last_scan = None

        self._component_errors = {}

        # Monitoring components, in dependency-aware start order.
        self._monitoring_components = [
            ("network_monitor", network_monitor),
            ("arp_monitor", arp_monitor),
            ("gateway_monitor", gateway_monitor),
            ("protocol_monitor", protocol_monitor),
            ("firewall_log_monitor", firewall_log_monitor),
            ("arp_detector", arp_detector),
            ("plaintext_detector", plaintext_detector),
        ]

    # ---------------------------------------------------------
    # GENERAL HELPERS
    # ---------------------------------------------------------

    @staticmethod
    def _timestamp() -> str:
        """Return current UTC timestamp."""

        return datetime.now(timezone.utc).isoformat()

    
    
    @staticmethod
    def _safe_call(
        component: Any,
        method_name: str,
        *args,
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Execute a component method safely.

        Propagate failures returned by component methods and
        catch unexpected exceptions.
        """

        method = getattr(component, method_name, None)

        if not callable(method):
            return {
                "success": False,
                "error": (
                    f"Method '{method_name}' is unavailable "
                    f"on {component.__class__.__name__}."
                ),
            }

        try:
            result = method(*args, **kwargs)

            # Propagate failures reported by the component itself.
            if isinstance(result, dict) and result.get("success") is False:
                return {
                    "success": False,
                    "data": result,
                    "error": result.get(
                        "error",
                        f"{method_name} reported failure.",
                    ),
                }

            return {
                "success": True,
                "data": result,
            }

        except Exception as exc:
            logger.exception(
                "%s.%s failed.",
                component.__class__.__name__,
                method_name,
            )

            return {
                "success": False,
                "error": str(exc),
            }


    @staticmethod
    def _extract_data(
        result: Dict[str, Any],
        default: Any = None,
    ) -> Any:
        """Extract data from a safe-call result."""

        if result.get("success"):
            return result.get("data", default)

        return default

    # ---------------------------------------------------------
    # INITIALIZATION
    # ---------------------------------------------------------

    def initialize(self) -> Dict[str, Any]:
        """
        Initialize the database and security service.

        Safe to call multiple times.
        """

        with self._lock:

            if self._initialized:

                return {
                    "success": True,
                    "message": "Security service already initialized.",
                    "timestamp": self._timestamp(),
                }

            try:

                initialize_database()

                self._initialized = True

                logger.info(
                    "AntiSniff security service initialized."
                )

                return {
                    "success": True,
                    "message": "Security service initialized successfully.",
                    "timestamp": self._timestamp(),
                }

            except Exception as exc:

                logger.exception(
                    "Security service initialization failed."
                )

                return {
                    "success": False,
                    "error": str(exc),
                    "timestamp": self._timestamp(),
                }

    # ---------------------------------------------------------
    # START MONITORING
    # ---------------------------------------------------------

    def start_monitoring(self) -> Dict[str, Any]:
        """
        Start all monitoring and detection components.

        Start order matters:
        - ARP monitoring starts before gateway monitoring.
        - Protocol monitoring starts before plaintext detection.

        A failure in one component does not prevent attempts to
        start the remaining components.
        """

        with self._lock:

            if not self._initialized:

                initialization = self.initialize()

                if not initialization["success"]:
                    return initialization

            if self._monitoring_started:

                return {
                    "success": True,
                    "message": "Monitoring is already running.",
                    "components": self.get_component_status(),
                }

            results = {}
            failed_components = []

            for name, component in self._monitoring_components:

                result = self._safe_call(
                    component,
                    "start_monitoring",
                )

                results[name] = result

                if not result["success"]:

                    failed_components.append(name)

                    self._component_errors[name] = (
                        result.get("error")
                    )

                else:

                    self._component_errors.pop(name, None)

            self._monitoring_started = any(
                self._component_is_running(component)
                for _, component in self._monitoring_components
            )

            if self._monitoring_started:
                self._start_time = self._timestamp()

            success = len(failed_components) == 0

            if success:

                message = "All monitoring components started."

            elif self._monitoring_started:

                message = (
                    "Monitoring partially started. "
                    "Some components reported errors."
                )

            else:

                message = "Monitoring could not be started."

            logger.info(message)

            return {
                "success": success,
                "partial_success": (
                    self._monitoring_started and not success
                ),
                "message": message,
                "components": results,
                "failed_components": failed_components,
                "timestamp": self._timestamp(),
            }

    # ---------------------------------------------------------
    # STOP MONITORING
    # ---------------------------------------------------------

    def stop_monitoring(self) -> Dict[str, Any]:
        """
        Stop monitoring and detection components.

        Stop in reverse order and verify each component's
        actual running state.
        """

        with self._lock:

            results = {}
            failed_components = []

            for name, component in reversed(
                self._monitoring_components
            ):

                result = self._safe_call(
                    component,
                    "stop_monitoring",
                )

                results[name] = result

                still_running = self._component_is_running(
                    component
                )

                if not result["success"] or still_running:

                    failed_components.append(name)

                    self._component_errors[name] = (
                        result.get(
                            "error",
                            "Component is still running after shutdown.",
                        )
                    )

                else:
                    self._component_errors.pop(name, None)

            running_components = [
                name
                for name, component in self._monitoring_components
                if self._component_is_running(component)
            ]

            self._monitoring_started = bool(running_components)

            if not self._monitoring_started:
                self._start_time = None

            success = not failed_components

            message = (
                "All monitoring components stopped."
                if success
                else "Some monitoring components could not be stopped."
            )

            logger.info(message)

            return {
                "success": success,
                "partial_success": (
                    bool(running_components)
                    and len(running_components)
                    < len(self._monitoring_components)
                ),
                "message": message,
                "components": results,
                "failed_components": failed_components,
                "running_components": running_components,
                "timestamp": self._timestamp(),
            }

    # ---------------------------------------------------------
    # COMPONENT STATUS
    # ---------------------------------------------------------

    @staticmethod
    def _component_is_running(component: Any) -> bool:
        """Check the actual running state of a monitoring component."""

        try:
            method = getattr(
                component,
                "is_running",
                None,
            )

            if callable(method):
                return bool(method())

            status_method = getattr(
                component,
                "get_monitoring_status",
                None,
            )

            if callable(status_method):

                status = status_method()

                if not isinstance(status, dict):
                    return False

                # Standard monitoring components.
                if "running" in status:
                    return bool(status["running"])

                # ARP and plaintext detectors.
                detector_status = status.get("detector", {})

                if isinstance(detector_status, dict):
                    return bool(detector_status.get("running", False))

        except Exception:
            logger.exception(
                "Could not determine component running state."
            )

        return False

    def get_component_status(self) -> Dict[str, Any]:
        """
        Return the current status of all monitoring components.
        """

        statuses = {}

        for name, component in self._monitoring_components:

            result = self._safe_call(
                component,
                "get_monitoring_status",
            )

            if result["success"]:

                statuses[name] = result["data"]

            else:

                statuses[name] = {
                    "running": self._component_is_running(component),
                    "error": result.get("error"),
                }

        return statuses

    def get_system_status(self) -> Dict[str, Any]:
        """Return an overall AntiSniff system status."""

        component_status = self.get_component_status()

        running_count = sum(
            1
            for _, component in self._monitoring_components
            if self._component_is_running(component)
        )

        total_components = len(self._monitoring_components)

        if running_count == total_components:

            monitoring_status = "RUNNING"

        elif running_count > 0:

            monitoring_status = "PARTIALLY_RUNNING"

        else:

            monitoring_status = "STOPPED"

        return {
            "service": "AntiSniff Security Service",
            "initialized": self._initialized,
            "monitoring_status": monitoring_status,
            "running_components": running_count,
            "total_components": total_components,
            "start_time": self._start_time,
            "timestamp": self._timestamp(),
            "component_status": component_status,
            "component_errors": dict(self._component_errors),
        }

    # ---------------------------------------------------------
    # NETWORK INFORMATION
    # ---------------------------------------------------------

    def get_network_information(self) -> Dict[str, Any]:
        """Retrieve local network information."""

        result = self._safe_call(
            network_monitor,
            "get_network_info",
        )

        if not result["success"]:

            return {
                "success": False,
                "error": result.get("error"),
            }

        return {
            "success": True,
            "network": result["data"],
        }

    def get_network_traffic(self) -> Dict[str, Any]:
        """Retrieve system network traffic statistics."""

        result = self._safe_call(
            network_monitor,
            "get_traffic_stats",
        )

        if not result["success"]:

            result = self._safe_call(
                network_monitor,
                "get_system_traffic_stats",
            )

        return {
            "success": result["success"],
            "traffic": self._extract_data(result, {}),
            "error": result.get("error"),
        }

    # ---------------------------------------------------------
    # ARP MONITORING INFORMATION
    # ---------------------------------------------------------

    def get_arp_information(self) -> Dict[str, Any]:
        """Retrieve ARP monitoring information."""

        table_result = self._safe_call(
            arp_monitor,
            "get_arp_table",
        )

        changes_result = self._safe_call(
            arp_monitor,
            "get_mapping_changes",
            limit=50,
        )

        statistics_result = self._safe_call(
            arp_monitor,
            "get_statistics",
        )

        return {
            "success": (
                table_result["success"]
                and changes_result["success"]
                and statistics_result["success"]
            ),
            "arp_table": self._extract_data(
                table_result,
                {},
            ),
            "mapping_changes": self._extract_data(
                changes_result,
                [],
            ),
            "statistics": self._extract_data(
                statistics_result,
                {},
            ),
        }

    # ---------------------------------------------------------
    # GATEWAY INFORMATION
    # ---------------------------------------------------------

    def get_gateway_information(self) -> Dict[str, Any]:
        """Retrieve gateway monitoring information."""

        result = self._safe_call(
            gateway_monitor,
            "get_gateway_status",
        )

        changes = self._safe_call(
            gateway_monitor,
            "get_gateway_changes",
            limit=50,
        )

        return {
            "success": result["success"] and changes["success"],
            "gateway": self._extract_data(result, {}),
            "changes": self._extract_data(changes, []),
        }

    # ---------------------------------------------------------
    # PROTOCOL INFORMATION
    # ---------------------------------------------------------

    def get_protocol_information(self) -> Dict[str, Any]:
        """Retrieve protocol monitoring information."""

        statistics = self._safe_call(
            protocol_monitor,
            "get_statistics",
        )

        recent = self._safe_call(
            protocol_monitor,
            "get_recent_protocols",
            limit=50,
        )

        return {
            "success": statistics["success"] and recent["success"],
            "statistics": self._extract_data(
                statistics,
                {},
            ),
            "recent_protocols": self._extract_data(
                recent,
                [],
            ),
        }
    
    # ---------------------------------------------------------
    # FIREWALL LOG INFORMATION
    # ---------------------------------------------------------

    def get_firewall_log_information(self) -> Dict[str, Any]:
        """Retrieve Windows Firewall log monitoring information."""

        statistics = self._safe_call(
            firewall_log_monitor,
            "get_statistics",
        )

        recent_records = self._safe_call(
            firewall_log_monitor,
            "get_recent_records",
            limit=50,
        )

        monitoring_status = self._safe_call(
            firewall_log_monitor,
            "get_monitoring_status",
        )

        return {
            "success": (
                statistics["success"]
                and recent_records["success"]
                and monitoring_status["success"]
            ),

            "statistics": self._extract_data(
                statistics,
                {},
            ),

            "recent_records": self._extract_data(
                recent_records,
                [],
            ),

            "monitoring_status": self._extract_data(
                monitoring_status,
                {},
            ),
        }

    # ---------------------------------------------------------
    # DETECTION INFORMATION
    # ---------------------------------------------------------

    def get_detection_status(self) -> Dict[str, Any]:
        """Retrieve detection module status."""

        arp_result = self._safe_call(
            arp_detector,
            "get_detection_status",
        )

        plaintext_result = self._safe_call(
            plaintext_detector,
            "get_detection_status",
        )

        # Use status methods available in the implemented modules.
        if not arp_result["success"]:

            arp_result = self._safe_call(
                arp_detector,
                "get_statistics",
            )

        if not plaintext_result["success"]:

            plaintext_result = self._safe_call(
                plaintext_detector,
                "get_statistics",
            )

        return {
            "success": arp_result["success"] and plaintext_result["success"],
            "arp_detector": self._extract_data(
                arp_result,
                {},
            ),
            "plaintext_detector": self._extract_data(
                plaintext_result,
                {},
            ),
        }

    # ---------------------------------------------------------
    # FIREWALL AUDIT
    # ---------------------------------------------------------

    def audit_firewall(self) -> Dict[str, Any]:
        """Run a read-only Windows Firewall audit."""

        result = self._safe_call(
            firewall_auditor,
            "audit_firewall",
        )

        return {
            "success": result["success"],
            "audit": self._extract_data(result, {}),
            "error": result.get("error"),
        }
    


    # ---------------------------------------------------------
    # ACTUAL FIREWALL PROTECTION STATUS
    # ---------------------------------------------------------

    def get_actual_protection_status(self) -> Dict[str, Any]:
        """
        Retrieve and verify actual AntiSniff firewall rules.

        This performs a read-only audit. It does not modify
        Windows Firewall settings.
        """

        result = self._safe_call(
            firewall_auditor,
            "audit_firewall",
        )

        if not result["success"]:
            return {
                "success": False,
                "error": result.get("error"),
            }

        audit = result.get("data", {})

        if not isinstance(audit, dict) or not audit.get("success"):
            return {
                "success": False,
                "error": "Windows Firewall audit failed.",
            }

        rules = audit.get("antisniff_rules", [])

        if not isinstance(rules, list):
            return {
                "success": False,
                "error": "Invalid AntiSniff firewall rule information.",
            }

        expected_rules = {
            "ftp": {
                "name": "AntiSniff - Block Outbound FTP",
                "port": "21",
            },
            "telnet": {
                "name": "AntiSniff - Block Outbound Telnet",
                "port": "23",
            },
        }

        protections = {}

        for protocol_name, expected in expected_rules.items():

            matching_rules = [
                rule for rule in rules
                if isinstance(rule, dict)
                and rule.get("DisplayName") == expected["name"]
            ]

            verified_rules = []

            for rule in matching_rules:

                enabled = self._to_firewall_bool(
                    rule.get("Enabled")
                )

                direction = str(
                    rule.get("Direction", "")
                ).strip().lower()

                action = str(
                    rule.get("Action", "")
                ).strip().lower()

                protocol = str(
                    rule.get("Protocol", "")
                ).strip().lower()

                remote_port = rule.get("RemotePort", [])

                if not isinstance(remote_port, list):
                    remote_port = [remote_port]

                port_matches = expected["port"] in {
                    str(port).strip()
                    for port in remote_port
                }

                verified_rules.append(
                    enabled
                    and direction in {"outbound", "2"}
                    and action in {"block", "4"}
                    and protocol in {"tcp", "6"}
                    and port_matches
                )

            active = (
                bool(matching_rules)
                and all(verified_rules)
            )

            protections[protocol_name] = {
                "name": expected["name"],
                "enabled": active,
                "status": "ACTIVE" if active else "INACTIVE",
                "port": int(expected["port"]),
                "protocol": "TCP",
                "direction": "OUTBOUND",
                "action": "BLOCK",
                "verified": active,
                "matching_rules": matching_rules,
            }

        return {
            "success": True,
            "protections": protections,
            "active_protections": sum(
                1
                for item in protections.values()
                if item["enabled"]
            ),
            "total_protections": len(protections),
            "timestamp": self._timestamp(),
        }

    @staticmethod
    def _to_firewall_bool(value: Any) -> bool:
        """Convert Windows Firewall boolean representations."""

        if isinstance(value, bool):
            return value

        if isinstance(value, int):
            return value == 1

        return str(value).strip().lower() in {
            "true", "1", "yes", "enabled"
        }


    # ---------------------------------------------------------
    # PORT AUDIT
    # ---------------------------------------------------------

    def audit_ports(self) -> Dict[str, Any]:
        """Audit listening TCP ports and bound UDP sockets."""

        result = self._safe_call(
            port_auditor,
            "audit_ports",
        )

        return {
            "success": result["success"],
            "audit": self._extract_data(result, {}),
            "error": result.get("error"),
        }

    # ---------------------------------------------------------
    # RUN COMPLETE SECURITY SCAN
    # ---------------------------------------------------------

    def run_security_scan(self) -> Dict[str, Any]:
        """
        Run firewall audit, port audit and risk assessment.

        Monitoring can continue while this scan runs.
        No protection settings are modified.
        """

        logger.info("Starting AntiSniff security scan.")

        firewall_result = self.audit_firewall()

        port_result = self.audit_ports()

        risk_result = self._safe_call(
            risk_assessor,
            "assess_risk",
        )

        risk_assessment = self._extract_data(
            risk_result,
            {},
        )

        scan = {
            "success": (
                firewall_result["success"]
                and port_result["success"]
                and risk_result["success"]
                and risk_assessment.get("success", False)
            ),
            "timestamp": self._timestamp(),
            "firewall_audit": firewall_result,
            "port_audit": port_result,
            "risk_assessment": risk_assessment,
        }

        with self._lock:
            self._last_scan = scan

        logger.info(
            "AntiSniff security scan completed. Success: %s",
            scan["success"],
        )

        return scan

    # ---------------------------------------------------------
    # RISK ASSESSMENT
    # ---------------------------------------------------------

    def get_risk_assessment(self) -> Dict[str, Any]:
        """Return a fresh risk assessment."""

        result = self._safe_call(
            risk_assessor,
            "assess_risk",
        )

        return self._extract_data(
            result,
            {
                "success": False,
                "error": result.get("error"),
            },
        )

    # ---------------------------------------------------------
    # SECURITY ALERTS
    # ---------------------------------------------------------

    def get_alerts(
        self,
        limit: int = 100,
        severity: Optional[str] = None,
        status: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Retrieve security events from SQLite.

        Args:
            limit: Maximum events to retrieve.
            severity: Optional LOW, MEDIUM, HIGH or CRITICAL filter.
            status: Optional Open, Under Investigation,
                    Resolved or False Positive filter.
        """

        limit = max(1, min(int(limit), 500))

        valid_severities = {
            "LOW",
            "MEDIUM",
            "HIGH",
            "CRITICAL",
        }

        valid_statuses = {
            "Open",
            "Under Investigation",
            "Resolved",
            "False Positive",
        }

        if severity is not None:

            severity = str(severity).upper()

            if severity not in valid_severities:

                return {
                    "success": False,
                    "error": "Invalid severity filter.",
                    "alerts": [],
                }

        if status is not None and status not in valid_statuses:

            return {
                "success": False,
                "error": "Invalid alert status filter.",
                "alerts": [],
            }

        try:

            alerts = get_security_events(
                limit=limit,
                severity=severity,
                status=status,
            )

            return {
                "success": True,
                "count": len(alerts),
                "alerts": alerts,
                "timestamp": self._timestamp(),
            }

        except Exception as exc:

            logger.exception(
                "Could not retrieve security alerts."
            )

            return {
                "success": False,
                "count": 0,
                "alerts": [],
                "error": str(exc),
            }

    # ---------------------------------------------------------
    # UPDATE ALERT STATUS
    # ---------------------------------------------------------

    def update_alert_status(
        self,
        event_id: int,
        status: str,
    ) -> Dict[str, Any]:
        """Update the status of an existing security event."""

        valid_statuses = {
            "Open",
            "Under Investigation",
            "Resolved",
            "False Positive",
        }

        if status not in valid_statuses:

            return {
                "success": False,
                "error": "Invalid alert status.",
            }

        try:

            updated = update_security_event_status(
                event_id=event_id,
                status=status,
            )

            if updated is False or updated == 0:

                return {
                    "success": False,
                    "error": (
                        "Security event was not found or "
                        "could not be updated."
                    ),
                }

            return {
                "success": True,
                "event_id": event_id,
                "status": status,
                "timestamp": self._timestamp(),
            }

        except Exception as exc:

            logger.exception(
                "Could not update security event status."
            )

            return {
                "success": False,
                "error": str(exc),
            }

    # ---------------------------------------------------------
    # DATABASE STATISTICS
    # ---------------------------------------------------------

    def get_database_overview(self) -> Dict[str, Any]:
        """Retrieve database security statistics."""

        result = self._safe_call(
            self,
            "_get_database_statistics",
        )

        return {
            "success": result["success"],
            "statistics": self._extract_data(
                result,
                {},
            ),
            "error": result.get("error"),
        }

    @staticmethod
    def _get_database_statistics() -> Dict[str, Any]:
        return get_database_statistics()

    # ---------------------------------------------------------
    # DASHBOARD DATA
    # ---------------------------------------------------------

    def get_dashboard_data(self) -> Dict[str, Any]:
        """Collect all information required by the dashboard."""

        network = self.get_network_information()
        traffic = self.get_network_traffic()
        gateway = self.get_gateway_information()
        protocol = self.get_protocol_information()
        firewall_log = self.get_firewall_log_information()
        database = self.get_database_overview()
        alerts = self.get_alerts(limit=10, status="Open")
        system = self.get_system_status()

        sections = {
            "network": network,
            "traffic": traffic,
            "gateway": gateway,
            "protocol": protocol,
            "firewall_log": firewall_log,
            "database": database,
            "recent_alerts": alerts,
        }

        failed_sections = [
            name
            for name, result in sections.items()
            if isinstance(result, dict)
            and result.get("success") is False
        ]

        return {
            "success": len(failed_sections) == 0,
            "timestamp": self._timestamp(),
            "system": system,
            "network": network,
            "traffic": traffic,
            "gateway": gateway,
            "protocol": protocol,
            "database": database,
            "recent_alerts": alerts,
            "failed_sections": failed_sections,
            "firewall_log": firewall_log,
        }

    # ---------------------------------------------------------
    # PROTECTION ENGINE INTEGRATION
    # ---------------------------------------------------------

    def generate_protection_plan(self) -> Dict[str, Any]:
        """Generate a protection plan from current security findings."""

        result = self._safe_call(
            protection_engine,
            "generate_protection_plan",
        )

        return self._extract_data(
            result,
            {
                "success": False,
                "error": result.get("error"),
            },
        )

    def approve_protection(
        self,
        action: str,
        approved: bool,
        approved_by: str = "user",
    ) -> Dict[str, Any]:
        """Approve or reject a proposed protection action."""

        result = self._safe_call(
            protection_engine,
            "approve_action",
            action=action,
            approved=approved,
            approved_by=approved_by,
        )

        return self._extract_data(
            result,
            {
                "success": False,
                "error": result.get("error"),
            },
        )

    def execute_protection(
        self,
        action: str,
        approved_by: str = "user",
    ) -> Dict[str, Any]:
        """Execute a previously approved protection action."""

        result = self._safe_call(
            protection_engine,
            "execute_approved_action",
            action=action,
            approved_by=approved_by,
        )

        return self._extract_data(
            result,
            {
                "success": False,
                "error": result.get("error"),
            },
        )

    def execute_approved_protection_plan(
        self,
        approved_by: str = "user",
    ) -> Dict[str, Any]:
        """Execute all individually approved actions."""

        result = self._safe_call(
            protection_engine,
            "execute_approved_plan",
            approved_by=approved_by,
        )

        return self._extract_data(
            result,
            {
                "success": False,
                "error": result.get("error"),
            },
        )

    def get_protection_status(self) -> Dict[str, Any]:
        """Return protection engine status and current plan."""

        status = self._safe_call(
            protection_engine,
            "get_engine_status",
        )

        plan = self._safe_call(
            protection_engine,
            "get_last_plan",
        )

        execution = self._safe_call(
            protection_engine,
            "get_last_execution",
        )

        return {
            "success": status["success"],
            "engine_status": self._extract_data(status, {}),
            "last_plan": self._extract_data(plan),
            "last_execution": self._extract_data(execution),
        }

    # ---------------------------------------------------------
    # LAST SECURITY SCAN
    # ---------------------------------------------------------

    def get_last_scan(self) -> Optional[Dict[str, Any]]:
        """Return the most recent complete security scan."""

        with self._lock:
            return self._last_scan

    # ---------------------------------------------------------
    # COMPLETE SERVICE STATUS
    # ---------------------------------------------------------

    def get_service_status(self) -> Dict[str, Any]:
        """Return the overall service status."""

        return {
            "success": True,
            "system": self.get_system_status(),
            "protection": self.get_protection_status(),
            "last_scan": self.get_last_scan(),
            "timestamp": self._timestamp(),
        }


# -------------------------------------------------------------
# SHARED INSTANCE
# -------------------------------------------------------------

security_service = SecurityService()


# -------------------------------------------------------------
# STANDALONE TEST
# -------------------------------------------------------------

if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    service = SecurityService()

    print("\n========== ANTISNIFF SECURITY SERVICE ==========\n")

    # Initialize the database.
    print("Initializing AntiSniff...")

    initialization = service.initialize()

    print(initialization)

    if not initialization["success"]:
        raise SystemExit(1)

    # Display system status.
    print("\nSystem status:")

    print(service.get_system_status())

    # Display network information.
    print("\nNetwork information:")

    print(service.get_network_information())

    # Display database statistics.
    print("\nDatabase overview:")

    print(service.get_database_overview())

    # Display current alerts.
    print("\nRecent alerts:")

    print(
        service.get_alerts(
            limit=10,
            status="Open",
        )
    )

    print("\nSecurity service test completed.")

    print(
        "Monitoring has not been started by this test."
    )
