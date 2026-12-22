
"""
AntiSniff - Protection Engine
------------------------------
Central coordinator for AntiSniff security protection.

Responsibilities:
1. Collect security findings.
2. Assess the current security situation.
3. Generate protection recommendations.
4. Build protection plans.
5. Require explicit approval before applying changes.
6. Execute approved actions through FirewallManager.
7. Verify protection results.
8. Maintain protection operation history.

Security:
- No arbitrary PowerShell commands.
- No automatic firewall modifications without approval.
- Only predefined protection actions are allowed.
"""

import logging
import threading

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


from backend.protection.firewall_manager import firewall_manager
from backend.protection.powershell_helper import powershell_helper
from backend.database import (
    add_protection_history,
    get_security_events,
)


logger = logging.getLogger(__name__)


class ProtectionEngine:
    """
    Coordinates security protection operations across AntiSniff.
    """

    # Mapping between security findings and available protections.
    RECOMMENDATION_MAP = {
        "FIREWALL_DISABLED": {
            "action": "enable_firewall_profiles",
            "reason": (
                "One or more Windows Firewall profiles are disabled."
            ),
        },

        "FIREWALL_PROFILE_DISABLED": {
            "action": "enable_firewall_profiles",
            "reason": (
                "A firewall profile is disabled and should be enabled."
            ),
        },

        "FIREWALL_INBOUND_ALLOW": {
            "action": "set_default_inbound_block",
            "reason": (
                "The default inbound firewall policy allows connections."
            ),
        },

        "FIREWALL_LOGGING_DISABLED": {
            "action": "enable_firewall_logging",
            "reason": (
                "Firewall blocked-traffic logging is disabled."
            ),
        },
        
        "FIREWALL_ALLOWED_LOGGING_DISABLED": {
            "action": "enable_firewall_logging",
            "reason": "Firewall allowed-traffic logging is disabled.",
        },

        "FIREWALL_BLOCK_LOGGING_DISABLED": {
            "action": "enable_firewall_logging",
            "reason": "Firewall blocked-traffic logging is disabled.",
        },

        "FIREWALL_SERVICE_NOT_RUNNING": {
            "action": "enable_firewall_service",
            "reason": "The Windows Firewall service is not running.",
        },

        
        "FIREWALL_SERVICE_STOPPED": {
            "action": "enable_firewall_service",
            "reason": (
                "The Windows Firewall service is not running."
            ),
        },
    }

    # Only these actions can be managed by this engine.
    ALLOWED_ACTIONS = {
        "enable_firewall_profiles",
        "set_default_inbound_block",
        "enable_firewall_logging",
        "enable_firewall_service",
        "block_outbound_ftp",
        "block_outbound_telnet",
    }

    def __init__(self):

        self._lock = threading.RLock()

        self._last_assessment = None
        self._last_plan = None
        self._last_execution = None

        self._operation_history = []

        self._approved_actions = set()

    # ---------------------------------------------------------
    # GENERAL HELPERS
    # ---------------------------------------------------------

    @staticmethod
    def _timestamp() -> str:
        """Return current UTC timestamp."""

        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _normalise_severity(severity: Any) -> str:
        """Normalise security event severity."""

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
        """Convert event type into a consistent identifier."""

        return (
            str(event_type or "")
            .strip()
            .upper()
            .replace("-", "_")
            .replace(" ", "_")
        )

    # ---------------------------------------------------------
    # COLLECT SECURITY EVENTS
    # ---------------------------------------------------------

    def collect_security_events(
        self,
        limit: int = 100,
        status: Optional[str] = "Open",
    ) -> Dict[str, Any]:
        """
        Retrieve security events from the AntiSniff database.

        Args:
            limit: Maximum number of events to retrieve.
            status: Event status filter. Use None for all statuses.
        """

        limit = max(1, min(int(limit), 500))

        try:

            if status is None:

                events = get_security_events(limit=limit)

            else:

                events = get_security_events(
                    limit=limit,
                    status=status,
                )

            return {
                "success": True,
                "timestamp": self._timestamp(),
                "count": len(events),
                "events": events,
            }

        except Exception as exc:

            logger.exception(
                "Could not collect security events."
            )

            return {
                "success": False,
                "timestamp": self._timestamp(),
                "count": 0,
                "events": [],
                "error": str(exc),
            }

    # ---------------------------------------------------------
    # ANALYSE SECURITY FINDINGS
    # ---------------------------------------------------------

    def analyse_findings(
        self,
        events: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Analyse detected security events and generate recommendations.

        This method does not apply protection.
        """

        recommendations = []
        unmatched_events = []

        severity_counts = {
            "LOW": 0,
            "MEDIUM": 0,
            "HIGH": 0,
            "CRITICAL": 0,
        }

        recommended_actions = set()

        for event in events:

            if not isinstance(event, dict):
                continue

            event_type = self._normalise_event_type(
                event.get("event_type")
            )

            severity = self._normalise_severity(
                event.get("severity")
            )

            severity_counts[severity] += 1

            recommendation = self.RECOMMENDATION_MAP.get(
                event_type
            )

    # Handle plaintext protocol detections separately.
    # FTP and Telnet have dedicated firewall protections.
    # HTTP remains a detection-only recommendation for now.
            if recommendation is None and event_type == "PLAINTEXT_PROTOCOL_DETECTED":

                description = str(
                    event.get("description") or ""
                ).upper()

                protocol = str(
                    event.get("protocol") or ""
                ).upper()

                detected_protocol = f"{protocol} {description}"

                if "FTP_CONTROL" in detected_protocol or "FTP_DATA" in detected_protocol:

                    recommendation = {
                        "action": "block_outbound_ftp",
                        "reason": (
                            "Unencrypted FTP traffic was detected. "
                            "Blocking outbound FTP connections can reduce "
                            "the risk of exposing credentials and data."
                        ),
                    }

                elif "TELNET" in detected_protocol:

                    recommendation = {
                        "action": "block_outbound_telnet",
                        "reason": (
                            "Unencrypted Telnet traffic was detected. "
                            "Blocking outbound Telnet connections can reduce "
                             "the risk of exposing credentials and data."
                        ),
                    }
            if recommendation is None:
                unmatched_events.append({
                    "event_type": event_type,
                    "severity": severity,
                    "description": event.get("description"),
                })
                continue

            action = recommendation["action"]

            if action not in self.ALLOWED_ACTIONS:
                continue

            if action in recommended_actions:
                continue

            recommended_actions.add(action)

            recommendations.append({
                "action": action,
                "reason": recommendation["reason"],
                "trigger_event": event_type,
                "severity": severity,
                "event_id": event.get("event_id"),
                "description": event.get("description"),
                "requires_approval": True,
            })

        critical_count = severity_counts["CRITICAL"]
        high_count = severity_counts["HIGH"]

        if critical_count > 0:
            risk_level = "CRITICAL"

        elif high_count > 0:
            risk_level = "HIGH"

        elif severity_counts["MEDIUM"] > 0:
            risk_level = "MEDIUM"

        else:
            risk_level = "LOW"

        return {
            "success": True,
            "timestamp": self._timestamp(),
            "total_events": len(events),
            "severity_counts": severity_counts,
            "risk_level": risk_level,
            "recommendation_count": len(recommendations),
            "recommendations": recommendations,
            "unmatched_events": unmatched_events,
        }

    # ---------------------------------------------------------
    # SECURITY ASSESSMENT
    # ---------------------------------------------------------

    def assess_security(
        self,
        event_limit: int = 100,
    ) -> Dict[str, Any]:
        """
        Perform an assessment using current database security events.
        """

        collection = self.collect_security_events(
            limit=event_limit,
            status="Open",
        )

        if not collection["success"]:

            return {
                "success": False,
                "error": collection.get("error"),
            }

        assessment = self.analyse_findings(
            collection["events"]
        )

        assessment["events_collected"] = collection["count"]

        with self._lock:
            self._last_assessment = assessment

        logger.info(
            "Security assessment completed. Risk level: %s",
            assessment["risk_level"],
        )

        return assessment

    # ---------------------------------------------------------
    # GENERATE PROTECTION PLAN
    # ---------------------------------------------------------

    
    def generate_protection_plan(
        self,
        assessment: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Generate a protection plan without modifying Windows settings."""

        if assessment is None:
            assessment = self.assess_security()

        if not isinstance(assessment, dict) or not assessment.get("success"):
            return {
                "success": False,
                "error": "Security assessment failed.",
            }

        recommendations = assessment.get("recommendations", [])
        plan_actions = []
        preview_failures = []

        for recommendation in recommendations:
            action = recommendation.get("action")

            if action not in self.ALLOWED_ACTIONS:
                continue

            preview = firewall_manager.preview_protection(action)

            if not preview.get("success"):
                preview_failures.append({
                    "action": action,
                    "error": preview.get(
                        "error",
                        "Protection preview failed.",
                    ),
                })
                continue

            plan_actions.append({
                "action": action,
                "reason": recommendation.get("reason", ""),
                "severity": recommendation.get("severity", "UNKNOWN"),
                "preview": preview,
                "approval_required": True,
                "status": "AWAITING_APPROVAL",
            })

        plan = {
            "success": True,
            "plan_id": self._timestamp(),
            "created_at": self._timestamp(),
            "risk_level": assessment.get("risk_level", "LOW"),
            "total_actions": len(plan_actions),
            "actions": plan_actions,
            "preview_failures": preview_failures,
            "approval_required": True,
            "automatic_execution": False,
        }

        with self._lock:
            self._last_plan = plan
            self._approved_actions.clear()

        logger.info(
            "Protection plan generated with %d actions and %d preview failures.",
            len(plan_actions),
            len(preview_failures),
        )

        return plan


    # ---------------------------------------------------------
    # APPROVE PROTECTION ACTION
    # ---------------------------------------------------------

    def approve_action(
        self,
        action: str,
        approved: bool,
        approved_by: str = "user",
    ) -> Dict[str, Any]:
        """
        Record explicit approval or rejection of a protection action.

        Approval is valid only for the current protection plan.
        """

        if action not in self.ALLOWED_ACTIONS:

            return {
                "success": False,
                "error": "Unsupported protection action.",
            }

        if not isinstance(approved, bool):

            return {
                "success": False,
                "error": "Approval must be a boolean value.",
            }

        with self._lock:

            if not self._last_plan:

                return {
                    "success": False,
                    "error": "No active protection plan exists.",
                }

            plan_action = next(
                (
                    item
                    for item in self._last_plan["actions"]
                    if item["action"] == action
                ),
                None,
            )

            if plan_action is None:

                return {
                    "success": False,
                    "error": (
                        "Action is not included in the current plan."
                    ),
                }

            if approved:

                self._approved_actions.add(action)

                plan_action["status"] = "APPROVED"

            else:

                self._approved_actions.discard(action)

                plan_action["status"] = "REJECTED"

            plan_action["approved_by"] = approved_by

        logger.info(
            "Protection action %s was %s.",
            action,
            "approved" if approved else "rejected",
        )

        return {
            "success": True,
            "action": action,
            "approved": approved,
            "status": (
                "APPROVED"
                if approved
                else "REJECTED"
            ),
        }

    # ---------------------------------------------------------
    # APPLY APPROVED PROTECTION
    # ---------------------------------------------------------

    
    def execute_approved_action(
        self,
        action: str,
        approved_by: str = "user",
    ) -> Dict[str, Any]:
        """Execute one action explicitly approved in the current plan."""

        with self._lock:

            if not self._last_plan:
                return {
                    "success": False,
                    "action": action,
                    "error": "No active protection plan exists.",
                }

            plan_action = next(
                (
                    item
                    for item in self._last_plan["actions"]
                    if item["action"] == action
                ),
                None,
            )

            if plan_action is None:
                return {
                    "success": False,
                    "action": action,
                    "error": "Action not found in current plan.",
                }

            if action not in self._approved_actions:
                return {
                    "success": False,
                    "action": action,
                    "error": (
                        "Action has not been approved "
                        "in the current protection plan."
                    ),
                }

            if plan_action.get("status") != "APPROVED":
                return {
                    "success": False,
                    "action": action,
                    "error": "Action is not in APPROVED status.",
                }

            # Consume approval before execution to prevent replay.
            self._approved_actions.discard(action)
            plan_action["status"] = "EXECUTING"

        result = firewall_manager.apply_protection(
            action=action,
            approved=True,
            approved_by=approved_by,
        )

        with self._lock:
            plan_action["status"] = result.get("status", "FAILED")
            plan_action["result"] = result

            self._last_execution = result
            self._operation_history.append(result)

        logger.info(
            "Protection action execution completed: %s",
            action,
        )

        return result


    # ---------------------------------------------------------
    # EXECUTE ALL APPROVED ACTIONS
    # ---------------------------------------------------------

    def execute_approved_plan(
        self,
        approved_by: str = "user",
    ) -> Dict[str, Any]:
        """
        Execute all individually approved actions in the current plan.

        Unapproved and rejected actions are skipped.
        Each action is executed independently.
        """

        with self._lock:

            if not self._last_plan:
                return {
                    "success": False,
                    "error": "No active protection plan exists.",
                }

            approved_actions = [
                item["action"]
                for item in self._last_plan["actions"]
                if (
                    item["action"] in self._approved_actions
                    and item.get("status") == "APPROVED"
                )
            ]

        if not approved_actions:
            return {
                "success": True,
                "message": "No approved actions available for execution.",
                "timestamp": self._timestamp(),
                "total_approved": 0,
                "successful": 0,
                "failed": 0,
                "results": [],
            }

        results = []

        for action in approved_actions:

            try:
                result = self.execute_approved_action(
                    action=action,
                    approved_by=approved_by,
                )

            except Exception as exc:

                logger.exception(
                    "Unexpected error while executing protection action: %s",
                    action,
                )

                result = {
                    "success": False,
                    "action": action,
                    "error": str(exc),
                }

            results.append(result)

        successful = sum(
            1 for result in results
            if result.get("success") is True
        )

        failed = len(results) - successful

        summary = {
            "success": failed == 0,
            "timestamp": self._timestamp(),
            "total_approved": len(approved_actions),
            "successful": successful,
            "failed": failed,
            "results": results,
        }

        logger.info(
            "Protection plan execution finished. "
            "Successful: %d, Failed: %d",
            successful,
            failed,
        )

        return summary
    # ---------------------------------------------------------
    # VERIFY PROTECTION
    # ---------------------------------------------------------

    def verify_action(self, action: str) -> Dict[str, Any]:
        """
        Verify an action using FirewallManager.
        """

        if action not in self.ALLOWED_ACTIONS:

            return {
                "success": False,
                "error": "Unsupported protection action.",
            }

        return firewall_manager.verify_protection(action)

    # ---------------------------------------------------------
    # PROTECTION ENGINE STATUS
    # ---------------------------------------------------------

    def get_last_assessment(self) -> Optional[Dict[str, Any]]:

        with self._lock:
            return self._last_assessment

    def get_last_plan(self) -> Optional[Dict[str, Any]]:

        with self._lock:
            return self._last_plan

    def get_last_execution(self) -> Optional[Dict[str, Any]]:

        with self._lock:
            return self._last_execution

    def get_operation_history(
        self,
        limit: int = 20,
    ) -> List[Dict[str, Any]]:
        """Return recent protection operations."""

        limit = max(1, min(int(limit), 100))

        with self._lock:
            return list(
                reversed(self._operation_history[-limit:])
            )

    def get_engine_status(self) -> Dict[str, Any]:
        """Return an overview of the protection engine."""

        with self._lock:

            approved_count = len(self._approved_actions)

            plan_exists = self._last_plan is not None

        return {
            "engine": "ProtectionEngine",
            "timestamp": self._timestamp(),
            "plan_exists": plan_exists,
            "approved_actions": approved_count,
            "allowed_actions": sorted(self.ALLOWED_ACTIONS),
            "last_assessment_available": (
                self._last_assessment is not None
            ),
            "last_execution_available": (
                self._last_execution is not None
            ),
            "powershell_environment": (
                powershell_helper.get_environment_status()
            ),
        }


# -------------------------------------------------------------
# SHARED INSTANCE
# -------------------------------------------------------------

protection_engine = ProtectionEngine()


# -------------------------------------------------------------
# STANDALONE TEST
# -------------------------------------------------------------

if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    engine = ProtectionEngine()

    print("\n========== ANTISNIFF PROTECTION ENGINE ==========\n")

    print("Engine status:")

    print(
        engine.get_engine_status()
    )

    print("\nPerforming security assessment...")

    assessment = engine.assess_security()

    print("\nSecurity Assessment:")

    print(
        assessment
    )

    if assessment.get("success"):

        print("\nGenerating protection plan...")

        plan = engine.generate_protection_plan(
            assessment
        )

        print("\nProtection Plan:")

        print(
            plan
        )

        print(
            "\nNo protection actions have been approved or executed."
        )

    else:

        print(
            "\nAssessment failed. No protection plan was generated."
        )
