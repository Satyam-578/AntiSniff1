
"""
AntiSniff - Risk Assessor
-------------------------
Evaluates the security risk of the local Windows 11 system.

Responsibilities:
1. Collect security events from SQLite.
2. Classify findings by severity.
3. Calculate a weighted risk score.
4. Identify major risk contributors.
5. Generate security recommendations.
6. Provide an overall risk assessment.

Risk score:
    0 - 19   : LOW
    20 - 39  : MEDIUM
    40 - 69  : HIGH
    70 - 100 : CRITICAL

This module is read-only. It does not modify Windows settings.
"""

import logging
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.database import get_security_events


logger = logging.getLogger(__name__)


class RiskAssessor:
    """
    Calculates an overall security risk score for AntiSniff.
    """

    # Severity weights.
    SEVERITY_WEIGHTS = {
        "LOW": 5,
        "MEDIUM": 15,
        "HIGH": 30,
        "CRITICAL": 45,
    }

    # Risk category boundaries.
    RISK_THRESHOLDS = {
        "LOW": 19,
        "MEDIUM": 39,
        "HIGH": 69,
        "CRITICAL": 100,
    }

    # Maximum contribution from an individual event.
    MAX_EVENT_CONTRIBUTION = 45
        # Diminishing contribution multipliers for repeated
    # equivalent security findings.
    DUPLICATE_CONTRIBUTION_WEIGHTS = {
        1: 1.00,
        2: 0.50,
        3: 0.25,
    }

    # Contribution multiplier for the fourth and subsequent
    # equivalent findings.
    SUBSEQUENT_DUPLICATE_WEIGHT = 0.10

    # Recency multipliers.
    RECENCY_WEIGHTS = {
        "recent": 1.0,
        "today": 0.9,
        "week": 0.7,
        "month": 0.5,
        "old": 0.3,
        "unknown": 0.5,
    }

    # Event types that deserve additional attention.
    HIGH_RISK_EVENT_TYPES = {
        "GATEWAY_ARP_MAPPING_CHANGED",
        "ARP_MAPPING_CHANGED",
        "PLAINTEXT_PROTOCOL_DETECTED",
        "FIREWALL_PROFILE_DISABLED",
        "FIREWALL_SERVICE_STOPPED",
        "FIREWALL_INBOUND_ALLOW",
    }

    def __init__(self):

        self._lock = threading.RLock()

        self._last_assessment = None

        self._assessment_history = []

        self._max_history = 100

    # ---------------------------------------------------------
    # GENERAL HELPERS
    # ---------------------------------------------------------

    @staticmethod
    def _timestamp() -> str:
        """Return current UTC timestamp."""

        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _normalise_severity(severity: Any) -> str:
        """Normalise event severity."""

        value = str(severity or "LOW").strip().upper()

        if value not in {
            "LOW",
            "MEDIUM",
            "HIGH",
            "CRITICAL",
        }:
            return "LOW"

        return value

    @staticmethod
    def _normalise_event_type(event_type: Any) -> str:
        """Normalise security event type."""

        return (
            str(event_type or "UNKNOWN")
            .strip()
            .upper()
            .replace("-", "_")
            .replace(" ", "_")
        )

    # ---------------------------------------------------------
    # EVENT TIMESTAMP HANDLING
    # ---------------------------------------------------------

    @staticmethod
    def _parse_timestamp(timestamp: Any) -> Optional[datetime]:
        """
        Parse an event timestamp into a timezone-aware datetime.
        """

        if not timestamp:
            return None

        try:

            value = str(timestamp).strip()

            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )

            if parsed.tzinfo is None:
                parsed = parsed.replace(
                    tzinfo=timezone.utc
                )

            return parsed.astimezone(timezone.utc)

        except (ValueError, TypeError):
            return None

    def _get_recency_weight(
        self,
        timestamp: Any,
    ) -> Dict[str, Any]:
        """
        Calculate an event recency multiplier.

        Recent events contribute more to the risk score.
        """

        parsed = self._parse_timestamp(timestamp)

        if parsed is None:

            return {
                "category": "unknown",
                "weight": self.RECENCY_WEIGHTS["unknown"],
            }

        now = datetime.now(timezone.utc)

        age_seconds = max(
            0,
            (now - parsed).total_seconds(),
        )

        age_days = age_seconds / 86400

        if age_days <= 1:

            category = "recent"

        elif age_days <= 7:

            category = "week"

        elif age_days <= 30:

            category = "month"

        else:

            category = "old"

        return {
            "category": category,
            "weight": self.RECENCY_WEIGHTS[category],
            "age_days": round(age_days, 2),
        }

    # ---------------------------------------------------------
    # EVENT COLLECTION
    # ---------------------------------------------------------

    def collect_events(
        self,
        limit: int = 500,
        status: Optional[str] = "Open",
    ) -> Dict[str, Any]:
        """
        Collect security events from the AntiSniff database.

        Args:
            limit: Maximum number of events.
            status: Event status filter. None returns all statuses.
        """

        limit = max(
            1,
            min(int(limit), 1000),
        )

        try:

            if status is None:

                events = get_security_events(
                    limit=limit
                )

            else:

                events = get_security_events(
                    limit=limit,
                    status=status,
                )

            return {
                "success": True,
                "count": len(events),
                "events": events,
                "timestamp": self._timestamp(),
            }

        except Exception as exc:

            logger.exception(
                "Failed to collect security events."
            )

            return {
                "success": False,
                "count": 0,
                "events": [],
                "error": str(exc),
                "timestamp": self._timestamp(),
            }

    # ---------------------------------------------------------
    # EVENT ANALYSIS
    # ---------------------------------------------------------

    def analyse_event(
        self,
        event: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Analyse one security event and calculate its contribution.
        """

        severity = self._normalise_severity(
            event.get("severity")
        )

        event_type = self._normalise_event_type(
            event.get("event_type")
        )

        severity_weight = self.SEVERITY_WEIGHTS[severity]

        recency = self._get_recency_weight(
            event.get("timestamp")
        )

        recency_weight = recency["weight"]

        # High-risk event types receive additional weight.
        event_type_multiplier = (
            1.25
            if event_type in self.HIGH_RISK_EVENT_TYPES
            else 1.0
        )

        contribution = (
            severity_weight
            * recency_weight
            * event_type_multiplier
        )

        contribution = min(
            contribution,
            self.MAX_EVENT_CONTRIBUTION,
        )

        return {
            "event_id": event.get("event_id"),
            "event_type": event_type,
            "severity": severity,
            "description": event.get("description"),
            "source_ip": event.get("source_ip"),
            "destination_ip": event.get("destination_ip"),
            "timestamp": event.get("timestamp"),
            "recency": recency["category"],
            "severity_weight": severity_weight,
            "recency_weight": recency_weight,
            "event_type_multiplier": event_type_multiplier,
            "risk_contribution": round(contribution, 2),
        }
    # ---------------------------------------------------------
    # EVENT GROUPING
    # ---------------------------------------------------------

    @staticmethod
    def _get_event_group_key(
        event: Dict[str, Any],
    ) -> tuple:
        """
        Generate an identity key for equivalent security findings.

        IPv4 and IPv6 wildcard bindings are treated as one
        finding when they belong to the same protocol, port
        and process.

        Different services, ports, protocols, processes
        and firewall profiles remain separate.
        """

        import re

        event_type = str(
            event.get("event_type") or "UNKNOWN"
        ).strip().upper()

        source_ip = str(
            event.get("source_ip") or ""
        ).strip().lower()

        destination_ip = str(
            event.get("destination_ip") or ""
        ).strip().lower()

        description = str(
            event.get("description") or ""
        ).strip().lower()

        # Extract listening port using the exact source IP.
        port = ""

        if source_ip:
            ip_pattern = re.escape(source_ip)

            port_match = re.search(
                ip_pattern + r":(\d{1,5})\b",
                description,
                re.IGNORECASE,
            )

            if port_match:
                port = port_match.group(1)

        # Extract transport protocol.
        protocol_match = re.search(
            r"\b(tcp|udp)\b",
            description,
            re.IGNORECASE,
        )

        protocol = (
            protocol_match.group(1).upper()
            if protocol_match
            else ""
        )

        # Extract associated process.
        process_match = re.search(
            r"associated process:\s*([^\s(]+)",
            description,
            re.IGNORECASE,
        )

        process = (
            process_match.group(1).lower()
            if process_match
            else ""
        )

        # Extract process ID.
        pid_match = re.search(
            r"\bpid:\s*(\d+)",
            description,
            re.IGNORECASE,
        )

        pid = (
            pid_match.group(1)
            if pid_match
            else ""
        )

        # Extract firewall profile.
        profile_match = re.search(
            r"\b(domain|private|public)\s+profile\b",
            description,
            re.IGNORECASE,
        )

        profile = (
            profile_match.group(1).lower()
            if profile_match
            else ""
        )

        # Normalize IPv4 and IPv6 wildcard bindings
        # for all-interface listening findings only.
        if (
            event_type == "SERVICE_LISTENING_ALL_INTERFACES"
            and source_ip in ("0.0.0.0", "::")
        ):
            source_ip = "ALL_INTERFACES"

        return (
            event_type,
            source_ip,
            destination_ip,
            port,
            process,
            pid,
            profile,
            protocol,
        )
    
    
    
    def calculate_grouped_risk_contribution(
        self,
        analysed_events: List[Dict[str, Any]],
    ) -> float:
        """
        Calculate risk contribution using diminishing returns
        for repeated equivalent findings.

        Each event's contribution already includes severity,
        recency and event-type weighting.
        """

        from collections import defaultdict

        grouped_events = defaultdict(list)

        for event in analysed_events:
            group_key = self._get_event_group_key(event)
            grouped_events[group_key].append(event)

        total_contribution = 0.0

        for events in grouped_events.values():

            # Newest events contribute first.
            events.sort(
                key=lambda event: (
                    self._parse_timestamp(
                        event.get("timestamp")
                    ) or datetime.min.replace(
                        tzinfo=timezone.utc
                    )
                ),
                reverse=True,
            )

            for index, event in enumerate(events):

                if index < 3:
                    multiplier = (
                        self.DUPLICATE_CONTRIBUTION_WEIGHTS[
                            index + 1
                        ]
                    )
                else:
                    multiplier = (
                        self.SUBSEQUENT_DUPLICATE_WEIGHT
                    )

                contribution = float(
                    event.get("risk_contribution", 0)
                )

                total_contribution += (
                    contribution * multiplier
                )

        return round(total_contribution, 2)


    # ---------------------------------------------------------
    # RISK SCORE CALCULATION
    # ---------------------------------------------------------


    
    def calculate_risk_score(
        self,
        analysed_events: List[Dict[str, Any]],
    ) -> float:
        """
        Calculate the overall security risk score.

        The calculation:
        1. Groups equivalent findings.
        2. Applies severity-sensitive contribution weights.
        3. Applies diminishing returns to duplicates.
        4. Converts the adjusted contribution into a
           bounded score between 0 and 100.
        """

        import math

        if not analysed_events:
            return 0.0

        adjusted_contribution = (
            self.calculate_grouped_risk_contribution(
                analysed_events
            )
        )

        # Calibration constant.
        calibration_scale = 900.0

        score = 100.0 * (
            1.0 - math.exp(
                -adjusted_contribution / calibration_scale
            )
        )

        return round(
            max(0.0, min(score, 100.0)),
            2,
        )



    # ---------------------------------------------------------
    # RISK CLASSIFICATION
    # ---------------------------------------------------------

    def classify_risk(
        self,
        score: float,
    ) -> str:
        """Convert a numeric risk score into a risk category."""

        score = max(
            0.0,
            min(float(score), 100.0),
        )

        if score <= self.RISK_THRESHOLDS["LOW"]:
            return "LOW"

        if score <= self.RISK_THRESHOLDS["MEDIUM"]:
            return "MEDIUM"

        if score <= self.RISK_THRESHOLDS["HIGH"]:
            return "HIGH"

        return "CRITICAL"

    # ---------------------------------------------------------
    # SEVERITY STATISTICS
    # ---------------------------------------------------------

    def get_severity_statistics(
        self,
        analysed_events: List[Dict[str, Any]],
    ) -> Dict[str, int]:
        """Count events by severity."""

        statistics = {
            "LOW": 0,
            "MEDIUM": 0,
            "HIGH": 0,
            "CRITICAL": 0,
        }

        for event in analysed_events:

            severity = self._normalise_severity(
                event.get("severity")
            )

            statistics[severity] += 1

        return statistics

    # ---------------------------------------------------------
    # RISK CONTRIBUTORS
    # ---------------------------------------------------------

    def get_top_risk_contributors(
        self,
        analysed_events: List[Dict[str, Any]],
        limit: int = 5,
    ) -> List[Dict[str, Any]]:
        """
        Return the events contributing most to overall risk.
        """

        limit = max(
            1,
            min(int(limit), 20),
        )

        return sorted(
            analysed_events,
            key=lambda event: event.get(
                "risk_contribution",
                0,
            ),
            reverse=True,
        )[:limit]

    # ---------------------------------------------------------
    # RECOMMENDATIONS
    # ---------------------------------------------------------

    
    def generate_recommendations(
        self,
        analysed_events: List[Dict[str, Any]],
        risk_level: str,
    ) -> List[Dict[str, str]]:
        """
        Generate defensive recommendations based on findings.

        Recommendations are informational. They do not execute
        protection actions.
        """

        recommendations = []

        event_types = {
            event.get("event_type")
            for event in analysed_events
        }

        if (
            "GATEWAY_ARP_MAPPING_CHANGED" in event_types
            or "ARP_MAPPING_CHANGED" in event_types
        ):
            recommendations.append({
                "priority": "HIGH",
                "title": "Investigate ARP mapping changes",
                "description": (
                    "Check whether the gateway or another device "
                    "has legitimately changed its MAC address. "
                    "Unexpected changes can indicate ARP spoofing, "
                    "but may also result from normal network changes."
                ),
            })

        if "PLAINTEXT_PROTOCOL_DETECTED" in event_types:
            recommendations.append({
                "priority": "HIGH",
                "title": "Avoid unencrypted protocols",
                "description": (
                    "Prefer HTTPS, SFTP or other encrypted alternatives "
                    "instead of HTTP, FTP and Telnet where possible."
                ),
            })

        if "RISKY_SERVICE_EXPOSED" in event_types:
            recommendations.append({
                "priority": "HIGH",
                "title": "Review exposed risky services",
                "description": (
                    "Inspect services using sensitive ports such as "
                    "SMB, NetBIOS, RDP and database ports. Disable "
                    "unnecessary services and restrict access using "
                    "appropriate firewall rules."
                ),
            })

        if "SERVICE_LISTENING_ALL_INTERFACES" in event_types:
            recommendations.append({
                "priority": "HIGH",
                "title": "Restrict services listening on all interfaces",
                "description": (
                    "Review services bound to all network interfaces. "
                    "Where possible, bind them only to required "
                    "interfaces and restrict access."
                ),
            })

        if "SERVICE_LISTENING_ON_NETWORK_INTERFACE" in event_types:
            recommendations.append({
                "priority": "MEDIUM",
                "title": "Review network-accessible services",
                "description": (
                    "Identify services listening on network interfaces "
                    "and ensure that only authorized devices can access "
                    "them."
                ),
            })

        if (
            "FIREWALL_PROFILE_DISABLED" in event_types
            or "FIREWALL_DISABLED" in event_types
        ):
            recommendations.append({
                "priority": "CRITICAL",
                "title": "Enable Windows Firewall",
                "description": (
                    "Review the affected firewall profiles and "
                    "enable the appropriate profiles."
                ),
            })

        if (
            "FIREWALL_SERVICE_STOPPED" in event_types
            or "FIREWALL_SERVICE_NOT_RUNNING" in event_types
        ):
            recommendations.append({
                "priority": "HIGH",
                "title": "Check Windows Firewall service",
                "description": (
                    "Check the Windows Defender Firewall service "
                    "and restore it if it was unexpectedly stopped."
                ),
            })

        if "FIREWALL_INBOUND_ALLOW" in event_types:
            recommendations.append({
                "priority": "HIGH",
                "title": "Review inbound firewall policy",
                "description": (
                    "Review inbound firewall rules and consider "
                    "blocking unsolicited inbound connections."
                ),
            })

        if (
            "FIREWALL_LOGGING_DISABLED" in event_types
            or "FIREWALL_ALLOWED_LOGGING_DISABLED" in event_types
            or "FIREWALL_BLOCK_LOGGING_DISABLED" in event_types
        ):
            recommendations.append({
                "priority": "MEDIUM",
                "title": "Enable firewall logging",
                "description": (
                    "Enable both allowed-traffic and blocked-traffic "
                    "logging for all firewall profiles to improve "
                    "security monitoring and investigation."
                ),
            })

        if risk_level == "CRITICAL":
            recommendations.append({
                "priority": "CRITICAL",
                "title": "Investigate critical security findings",
                "description": (
                    "Review critical and high-severity events, "
                    "confirm whether they are legitimate, and "
                    "apply appropriate approved protections."
                ),
            })

        if not recommendations:
            recommendations.append({
                "priority": "LOW",
                "title": "Continue monitoring",
                "description": (
                    "No specific remediation recommendation was "
                    "generated from the current security events."
                ),
            })

        return recommendations



    def assess_risk(
        self,
        event_limit: int = 500,
        status: Optional[str] = "Open",
    ) -> Dict[str, Any]:
        """
        Perform a complete security risk assessment.

        Returns:
            Overall risk score, risk category, event statistics,
            major contributors and recommendations.
        """

        try:

            collection = self.collect_events(
                limit=event_limit,
                status=status,
            )

            if not collection.get("success", False):
                return {
                    "success": False,
                    "error": collection.get(
                        "error",
                        "Could not collect security events.",
                    ),
                    "timestamp": self._timestamp(),
                }

            events = collection.get("events", [])

            if not isinstance(events, list):
                raise ValueError(
                    "Event collection returned an invalid format."
                )

            analysed_events = [
                self.analyse_event(event)
                for event in events
                if isinstance(event, dict)
            ]

            risk_score = self.calculate_risk_score(
                analysed_events
            )

            risk_level = self.classify_risk(
                risk_score
            )

            severity_statistics = self.get_severity_statistics(
                analysed_events
            )

            top_contributors = self.get_top_risk_contributors(
                analysed_events
            )

            recommendations = self.generate_recommendations(
                analysed_events,
                risk_level,
            )

            assessment = {
                "success": True,
                "timestamp": self._timestamp(),
                "risk_score": risk_score,
                "risk_level": risk_level,
                "total_events": len(analysed_events),
                "severity_statistics": severity_statistics,
                "top_risk_contributors": top_contributors,
                "recommendation_count": len(recommendations),
                "recommendations": recommendations,
                "events_analysed": analysed_events,
            }

            with self._lock:

                self._last_assessment = assessment

                self._assessment_history.append(
                    assessment
                )

                if len(self._assessment_history) > self._max_history:

                    self._assessment_history = (
                        self._assessment_history[
                            -self._max_history:
                        ]
                    )

            logger.info(
                "Risk assessment completed. "
                "Score: %.2f | Level: %s",
                risk_score,
                risk_level,
            )

            return assessment

        except Exception as error:

            logger.exception(
                "Risk assessment failed."
            )

            return {
                "success": False,
                "error": str(error),
                "timestamp": self._timestamp(),
            }


    # ---------------------------------------------------------
    # LAST ASSESSMENT
    # ---------------------------------------------------------

    def get_last_assessment(self) -> Optional[Dict[str, Any]]:
        """Return the most recent risk assessment safely."""

        with self._lock:
            return self._last_assessment

    # ---------------------------------------------------------
    # ASSESSMENT HISTORY
    # ---------------------------------------------------------

    def get_assessment_history(
        self,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Return recent risk assessments safely."""

        limit = max(
            1,
            min(int(limit), 100),
        )

        with self._lock:
            return list(
                reversed(
                    self._assessment_history[-limit:]
                )
            )

    # ---------------------------------------------------------
    # RISK ASSESSOR STATUS
    # ---------------------------------------------------------

    def get_assessor_status(self) -> Dict[str, Any]:
        """Return risk assessor status safely."""

        with self._lock:
            return {
                "module": "RiskAssessor",
                "timestamp": self._timestamp(),
                "last_assessment_available": (
                    self._last_assessment is not None
                ),
                "assessment_history_count": len(
                    self._assessment_history
                ),
                "severity_weights": self.SEVERITY_WEIGHTS.copy(),
                "risk_thresholds": self.RISK_THRESHOLDS.copy(),
            }


# -------------------------------------------------------------
# SHARED INSTANCE
# -------------------------------------------------------------

risk_assessor = RiskAssessor()


# -------------------------------------------------------------
# STANDALONE TEST
# -------------------------------------------------------------

if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    assessor = RiskAssessor()

    print("\n========== ANTISNIFF RISK ASSESSOR ==========\n")

    print("Running security risk assessment...")

    result = assessor.assess_risk()

    if result["success"]:

        print("\nRisk Assessment Summary")

        print("-" * 45)

        print(
            f"Risk Score: {result['risk_score']}/100"
        )

        print(
            f"Risk Level: {result['risk_level']}"
        )

        print(
            f"Total Events: {result['total_events']}"
        )

        print("\nSeverity Statistics:")

        for severity, count in result[
            "severity_statistics"
        ].items():

            print(f"{severity}: {count}")

        print("\nTop Risk Contributors:")

        for event in result["top_risk_contributors"]:

            print(
                f"- {event['event_type']} "
                f"({event['severity']}) "
                f"Contribution: {event['risk_contribution']}"
            )

        print("\nRecommendations:")

        for recommendation in result["recommendations"]:

            print(
                f"\n[{recommendation['priority']}] "
                f"{recommendation['title']}"
            )

            print(
                recommendation["description"]
            )

    else:

        print(
            "\nRisk assessment failed:",
            result.get("error"),
        )

    print("\n========== ASSESSMENT COMPLETE ==========\n")
