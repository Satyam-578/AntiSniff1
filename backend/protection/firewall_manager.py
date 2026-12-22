
"""
AntiSniff - Firewall Manager
----------------------------
Manages Windows Firewall protection actions.

Workflow:
    1. Preview the requested protection.
    2. Obtain explicit approval.
    3. Execute the predefined PowerShell action.
    4. Audit the firewall again.
    5. Verify whether the requested protection was applied.
    6. Save the result in the SQLite protection history.

This module does not accept arbitrary PowerShell commands.
"""

import json
import logging
import threading

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from backend.protection.powershell_helper import powershell_helper
from backend.detection.firewall_auditor import firewall_auditor
from backend.database import add_protection_history


logger = logging.getLogger(__name__)


class FirewallManager:
    """
    Controls approved Windows Firewall protection operations.
    """

    # Descriptions and expected post-application states.
    
    PROTECTION_ACTIONS = {
        "enable_firewall_profiles": {
            "name": "Enable Windows Firewall Profiles",
            "description": (
                "Enable the Domain, Private and Public Windows Firewall profiles."
            ),
            "expected_state": "All firewall profiles enabled",
        },

        "block_outbound_ftp": {
            "name": "Block Outbound FTP Connections",
            "description": (
                "Create an outbound Windows Firewall rule blocking "
                "unencrypted FTP connections over TCP port 21."
            ),
            "expected_state": (
                "Outbound TCP connections to remote port 21 are blocked"
            ),
        },

        "block_outbound_telnet": {
            "name": "Block Outbound Telnet Connections",
            "description": (
                "Create an outbound Windows Firewall rule blocking "
                "unencrypted Telnet connections over TCP port 23."
            ),
            "expected_state": (
                "Outbound TCP connections to remote port 23 are blocked"
            ),
        },


        "set_default_inbound_block": {
            "name": "Block Unsolicited Inbound Connections",
            "description": (
                "Set the default inbound firewall action to Block "
                "for all firewall profiles."
            ),
            "expected_state": (
                "Default inbound action is Block for all profiles"
            ),
        },

        "enable_firewall_logging": {
            "name": "Enable Firewall Logging",
            "description": (
                "Enable logging of both allowed and blocked traffic "
                "for all Windows Firewall profiles."
            ),
            "expected_state": (
                "Allowed and blocked traffic logging enabled "
                "for Domain, Private and Public profiles"
            ),
        },

        "enable_firewall_service": {
            "name": "Enable Windows Firewall Service",
            "description": (
                "Set the Windows Defender Firewall service to "
                "Automatic startup and start the service."
            ),
            "expected_state": "Windows Firewall service is running",
        },
    }


    def __init__(self):

        self._lock = threading.RLock()

        self._last_operation = None
        self._last_audit = None

        self._operation_history = []

    # ---------------------------------------------------------
    # GENERAL HELPERS
    # ---------------------------------------------------------

    @staticmethod
    def _timestamp() -> str:
        """Return the current UTC timestamp."""

        return datetime.now(timezone.utc).isoformat()

    def _validate_action(self, action: str) -> bool:
        """Check whether the requested action is supported."""

        return (
            isinstance(action, str)
            and action in self.PROTECTION_ACTIONS
            and powershell_helper.validate_action(action)
        )

    @staticmethod
    def _serialise_state(state: Any) -> Optional[str]:
        """Convert a state object into a JSON string for SQLite."""

        try:
            return json.dumps(state, default=str)

        except (TypeError, ValueError):
            return str(state)

    def _record_history(
        self,
        action: str,
        result: str,
        previous_state: Any = None,
        new_state: Any = None,
        details: Optional[str] = None,
        approved_by: str = "user",
    ) -> None:
        """
        Save a protection operation to the database.

        Database errors are logged without hiding the original
        protection operation result.
        """

        try:
            add_protection_history(
                action_name=action,
                approved_by=approved_by,
                result=result,
                previous_state=self._serialise_state(previous_state),
                new_state=self._serialise_state(new_state),
                details=details,
            )

        except Exception:
            logger.exception(
                "Could not save firewall protection history."
            )

    # ---------------------------------------------------------
    # FIREWALL AUDIT
    # ---------------------------------------------------------

    
    def get_firewall_status(self) -> Dict[str, Any]:
        """
        Run a read-only firewall audit.

        Returns the latest firewall configuration and audit findings.
        """

        try:
            audit_result = firewall_auditor.audit_firewall()

            audit_success = (
                isinstance(audit_result, dict)
                and audit_result.get("success") is True
                and audit_result.get("overall_status") != "AUDIT_FAILED"
            )

            with self._lock:
                self._last_audit = audit_result

            return {
                "success": audit_success,
                "timestamp": self._timestamp(),
                "audit": audit_result,
            }

        except Exception as exc:
            logger.exception("Firewall status audit failed.")

            return {
                "success": False,
                "timestamp": self._timestamp(),
                "error": str(exc),
                "audit": None,
            }


    # ---------------------------------------------------------
    # PREVIEW PROTECTION
    # ---------------------------------------------------------

    
    def preview_protection(self, action: str) -> Dict[str, Any]:
        """
        Preview a protection action without changing Windows settings.

        Detect whether the requested security state is already satisfied.
        """

        if not self._validate_action(action):
            return {
                "success": False,
                "action": action,
                "error": "Unsupported firewall protection action.",
            }

        action_info = self.PROTECTION_ACTIONS[action]

        current_status = self.get_firewall_status()

        if not current_status["success"]:
            return {
                "success": False,
                "action": action,
                "error": (
                    "Could not obtain a reliable firewall audit. "
                    "Protection preview cannot be completed."
                ),
                "current_status": current_status,
            }

        audit_result = current_status.get("audit")

        if not isinstance(audit_result, dict):
            return {
                "success": False,
                "action": action,
                "error": "Invalid firewall audit information.",
                "current_status": current_status,
            }

        verification = self._verify_action(action, audit_result)
        already_satisfied = verification.get("verified") is True

        return {
            "success": True,
            "action": action,
            "name": action_info["name"],
            "description": action_info["description"],
            "expected_state": action_info["expected_state"],
            "current_state": audit_result,
            "already_satisfied": already_satisfied,
            "will_modify_system": not already_satisfied,
            "requires_admin": True,
            "approval_required": True,
            "preview_only": True,
            "verification": verification,
            "message": (
                "The requested security state is already satisfied. "
                "No changes are currently necessary."
                if already_satisfied
                else "The requested security state is not satisfied. "
                     "Applying this action may modify Windows settings."
            ),
        }


    # ---------------------------------------------------------
    # VERIFY FIREWALL CONFIGURATION
    # ---------------------------------------------------------

    @staticmethod
    def _find_values(data: Any, target_key: str) -> list:
        """
        Recursively find values matching a dictionary key.

        PowerShell property names can vary in capitalization.
        """

        values = []

        if isinstance(data, dict):

            for key, value in data.items():

                if str(key).lower() == target_key.lower():
                    values.append(value)

                values.extend(
                    FirewallManager._find_values(
                        value,
                        target_key,
                    )
                )

        elif isinstance(data, (list, tuple)):

            for item in data:
                values.extend(
                    FirewallManager._find_values(
                        item,
                        target_key,
                    )
                )

        return values

    @staticmethod
    def _to_bool(value: Any) -> Optional[bool]:
        """Convert common PowerShell boolean representations."""

        if isinstance(value, bool):
            return value

        if isinstance(value, int):
            return bool(value)

        if isinstance(value, str):

            normalised = value.strip().lower()

            if normalised in ("true", "1", "yes", "enabled"):
                return True

            if normalised in ("false", "0", "no", "disabled"):
                return False

        return None

    
    
    
    def _verify_action(
        self,
        action: str,
        audit_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Verify a protection action using a fresh firewall audit."""

        if not isinstance(audit_result, dict):
            return {
                "verified": False,
                "reason": "Invalid firewall audit result.",
            }

        if not audit_result.get("success", False):
            return {
                "verified": False,
                "reason": "Firewall audit failed.",
            }

        required_profiles = {"Domain", "Private", "Public"}

        profiles = audit_result.get("profiles")

        if action in (
            "enable_firewall_profiles",
            "set_default_inbound_block",
            "enable_firewall_logging",
        ):
            if not isinstance(profiles, list):
                return {
                    "verified": False,
                    "reason": "Firewall profile information is missing or invalid.",
                }

            profile_map = {
                profile.get("Name"): profile
                for profile in profiles
                if isinstance(profile, dict)
                and isinstance(profile.get("Name"), str)
            }

            missing_profiles = sorted(
                required_profiles - set(profile_map.keys())
            )

            if missing_profiles:
                return {
                    "verified": False,
                    "reason": (
                        "Could not verify these firewall profiles: "
                        + ", ".join(missing_profiles)
                    ),
                }

            if action == "enable_firewall_profiles":
                states = {
                    name: self._to_bool(profile_map[name].get("Enabled"))
                    for name in sorted(required_profiles)
                }

                verified = all(state is True for state in states.values())

                return {
                    "verified": verified,
                    "observed_values": states,
                    "reason": (
                        "All firewall profiles are enabled."
                        if verified
                        else "One or more firewall profiles are disabled or unknown."
                    ),
                }

            if action == "set_default_inbound_block":
                states = {}

                for name in sorted(required_profiles):
                    value = profile_map[name].get("DefaultInboundAction")
                    value_text = str(value).strip().upper()

                    if value_text in ("4", "BLOCK"):
                        states[name] = "BLOCK"
                    elif value_text in ("1", "ALLOW"):
                        states[name] = "ALLOW"
                    else:
                        states[name] = "UNKNOWN"

                verified = all(
                    state == "BLOCK"
                    for state in states.values()
                )

                return {
                    "verified": verified,
                    "observed_values": states,
                    "reason": (
                        "Default inbound action is Block for all profiles."
                        if verified
                        else "One or more profiles do not use Block."
                    ),
                }

            if action == "enable_firewall_logging":
                states = {
                    name: {
                        "LogBlocked": self._to_bool(
                            profile_map[name].get("LogBlocked")
                        ),
                        "LogAllowed": self._to_bool(
                            profile_map[name].get("LogAllowed")
                        ),
                    }
                    for name in sorted(required_profiles)
                }

                verified = all(
                    values["LogBlocked"] is True
                    and values["LogAllowed"] is True
                    for values in states.values()
                )

                return {
                    "verified": verified,
                    "observed_values": states,
                    "reason": (
                        "Allowed and blocked traffic logging is enabled "
                        "for all three firewall profiles."
                        if verified
                        else "Allowed or blocked traffic logging is disabled or unknown "
                             "for one or more profiles."
                    ),
                }

        if action == "enable_firewall_service":
            service_data = audit_result.get("service")

            if not isinstance(service_data, dict):
                return {
                    "verified": False,
                    "reason": "Firewall service information was not returned.",
                }

            status = service_data.get("status", "Unknown")
            status_text = str(status).strip().lower()

            verified = status_text in ("4", "running")

            return {
                "verified": verified,
                "observed_values": [status],
                "reason": (
                    "Windows Firewall service is running."
                    if verified
                    else "Windows Firewall service is not running."
                ),
            }
        
        
        if action in (
            "block_outbound_ftp",
            "block_outbound_telnet",
        ):
            expected_rules = {
                "block_outbound_ftp": {
                    "name": "AntiSniff - Block Outbound FTP",
                    "port": "21",
                },
                "block_outbound_telnet": {
                    "name": "AntiSniff - Block Outbound Telnet",
                    "port": "23",
                },
            }

            expected = expected_rules[action]
            rules = audit_result.get("antisniff_rules")

            if not isinstance(rules, list):
                return {
                    "verified": False,
                    "reason": "AntiSniff firewall rule information is missing.",
                }

            matching_rules = [
                rule for rule in rules
                if isinstance(rule, dict)
                and rule.get("DisplayName") == expected["name"]
            ]

            if not matching_rules:
                return {
                    "verified": False,
                    "observed_values": [],
                    "reason": (
                        f"The required firewall rule "
                        f"'{expected['name']}' does not exist."
                    ),
                }

            verified_rules = []

            for rule in matching_rules:
                enabled = self._to_bool(rule.get("Enabled"))

                direction = str(
                    rule.get("Direction", "")
                ).strip().lower()

                firewall_action = str(
                    rule.get("Action", "")
                ).strip().lower()

                protocol = str(
                    rule.get("Protocol", "")
                ).strip().lower()

                remote_ports = rule.get("RemotePort", [])

                if not isinstance(remote_ports, list):
                    remote_ports = [remote_ports]

                port_matches = expected["port"] in {
                    str(port).strip()
                    for port in remote_ports
                }

                direction_matches = direction in {
                    "outbound", "2"
                }

                action_matches = firewall_action in {
                    "block", "4"
                }

                protocol_matches = protocol in {
                    "tcp", "6"
                }

                verified_rules.append(
                    enabled is True
                    and direction_matches
                    and action_matches
                    and protocol_matches
                    and port_matches
                )

            verified = all(verified_rules)

            return {
                "verified": verified,
                "observed_values": matching_rules,
                "reason": (
                    "The AntiSniff firewall rule is enabled and "
                    "correctly configured."
                    if verified
                    else "The AntiSniff firewall rule exists but its "
                         "configuration is incorrect or disabled."
                ),
            }



        return {
            "verified": False,
            "reason": "No verification rule exists for this action.",
        }




    # ---------------------------------------------------------
    # APPLY PROTECTION
    # ---------------------------------------------------------

    
    def apply_protection(
        self,
        action: str,
        approved: bool = False,
        approved_by: str = "user",
    ) -> Dict[str, Any]:
        """
        Apply an approved firewall protection action.

        Refuses unnecessary actions when the desired state
        is already satisfied.
        """

        if not self._validate_action(action):
            return {
                "success": False,
                "action": action,
                "error": "Unsupported firewall protection action.",
            }

        action_info = self.PROTECTION_ACTIONS[action]

        with self._lock:

            # Explicit approval is mandatory.
            if approved is not True:
                details = "Protection action was not approved."

                self._record_history(
                    action=action_info["name"],
                    result="Rejected",
                    details=details,
                    approved_by=approved_by,
                )

                return {
                    "success": False,
                    "action": action,
                    "status": "REJECTED",
                    "error": details,
                }

            # Obtain the original firewall configuration.
            previous_audit = self.get_firewall_status()

            if not previous_audit["success"]:
                details = (
                    "Initial firewall audit failed. "
                    "Protection was not applied."
                )

                self._record_history(
                    action=action_info["name"],
                    result="Failed",
                    details=details,
                    approved_by=approved_by,
                )

                return {
                    "success": False,
                    "action": action,
                    "status": "FAILED",
                    "error": details,
                }

            previous_state = previous_audit["audit"]

            # Check whether the requested protection already exists.
            current_verification = self._verify_action(
                action,
                previous_state,
            )

            if current_verification.get("verified") is True:
                details = (
                    "Requested security state is already satisfied. "
                    "No system modification was performed."
                )

                operation = {
                    "success": True,
                    "action": action,
                    "name": action_info["name"],
                    "status": "ALREADY_SATISFIED",
                    "execution": None,
                    "verification": current_verification,
                    "previous_state": previous_state,
                    "new_state": previous_state,
                    "timestamp": self._timestamp(),
                    "message": details,
                }

                self._record_history(
                    action=action_info["name"],
                    result="Success",
                    previous_state=previous_state,
                    new_state=previous_state,
                    details=details,
                    approved_by=approved_by,
                )

                self._last_operation = operation
                self._operation_history.append(operation)

                return operation

            # Execute only the predefined PowerShell action.
            execution_result = powershell_helper.execute_action(
                action=action
            )

            if not isinstance(execution_result, dict):
                execution_result = {
                    "success": False,
                    "error": "Invalid PowerShell execution result.",
                }

            if not execution_result.get("success", False):
                details = (
                    execution_result.get("error")
                    or execution_result.get("stderr")
                    or "PowerShell execution failed."
                )

                self._record_history(
                    action=action_info["name"],
                    result="Failed",
                    previous_state=previous_state,
                    details=details,
                    approved_by=approved_by,
                )

                operation = {
                    "success": False,
                    "action": action,
                    "status": "FAILED",
                    "execution": execution_result,
                    "verification": None,
                    "error": details,
                    "timestamp": self._timestamp(),
                }

                self._last_operation = operation
                self._operation_history.append(operation)

                return operation

            # Obtain a fresh audit after execution.
            verification_audit = self.get_firewall_status()

            if not verification_audit["success"]:
                verification = {
                    "verified": False,
                    "reason": "Post-application firewall audit failed.",
                }
                new_state = None

            else:
                new_state = verification_audit.get("audit")

                verification = self._verify_action(
                    action,
                    new_state,
                )

            success = verification.get("verified") is True

            final_status = (
                "SUCCESS"
                if success
                else "FAILED_VERIFICATION"
            )

            details = verification.get(
                "reason",
                "Protection verification failed.",
            )

            self._record_history(
                action=action_info["name"],
                result="Success" if success else "Failed",
                previous_state=previous_state,
                new_state=new_state,
                details=details,
                approved_by=approved_by,
            )

            operation = {
                "success": success,
                "action": action,
                "name": action_info["name"],
                "status": final_status,
                "execution": execution_result,
                "verification": verification,
                "previous_state": previous_state,
                "new_state": new_state,
                "timestamp": self._timestamp(),
            }

            self._last_operation = operation
            self._operation_history.append(operation)

            logger.info(
                "Firewall protection %s: %s",
                action,
                final_status,
            )

            return operation


    # ---------------------------------------------------------
    # VERIFY CURRENT PROTECTION
    # ---------------------------------------------------------

    def verify_protection(self, action: str) -> Dict[str, Any]:
        """
        Verify an existing firewall protection setting.

        This method is read-only. It does not apply any changes.
        """

        if not self._validate_action(action):
            return {
                "success": False,
                "action": action,
                "error": "Unsupported firewall protection action.",
            }

        audit = self.get_firewall_status()

        if not audit["success"]:
            return {
                "success": False,
                "action": action,
                "verified": False,
                "error": "Could not audit the firewall.",
                "audit": audit,
            }

        verification = self._verify_action(
            action,
            audit["audit"],
        )

        return {
            "success": True,
            "action": action,
            "verified": verification["verified"],
            "verification": verification,
            "timestamp": self._timestamp(),
        }

    # ---------------------------------------------------------
    # MANAGER STATUS
    # ---------------------------------------------------------

    def get_available_protections(self) -> list:
        """Return all supported firewall protection actions."""

        return [
            {
                "action": action,
                "name": info["name"],
                "description": info["description"],
                "expected_state": info["expected_state"],
            }
            for action, info in self.PROTECTION_ACTIONS.items()
        ]

    def get_last_operation(self) -> Optional[Dict[str, Any]]:
        """Return the most recent protection operation."""

        with self._lock:
            return self._last_operation

    def get_operation_history(self, limit: int = 20) -> list:
        """Return recent operations performed during this session."""

        limit = max(1, min(int(limit), 100))

        with self._lock:
            return list(
                reversed(self._operation_history[-limit:])
            )

    def get_manager_status(self) -> Dict[str, Any]:
        """Return an overview of firewall manager readiness."""

        environment = powershell_helper.get_environment_status()

        return {
            "manager": "FirewallManager",
            "timestamp": self._timestamp(),
            "powershell_ready": environment["ready"],
            "is_admin": environment["is_admin"],
            "script_exists": environment["script_exists"],
            "available_protections": len(self.PROTECTION_ACTIONS),
            "last_operation": self._last_operation,
        }


# -------------------------------------------------------------
# SHARED INSTANCE
# -------------------------------------------------------------

firewall_manager = FirewallManager()


# -------------------------------------------------------------
# STANDALONE TEST
# -------------------------------------------------------------

if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    manager = FirewallManager()

    print("\n========== ANTISNIFF FIREWALL MANAGER ==========\n")

    print("Manager status:")

    status = manager.get_manager_status()

    for key, value in status.items():
        print(f"{key}: {value}")

    print("\nAvailable protections:")

    for protection in manager.get_available_protections():

        print(f"\nAction: {protection['action']}")
        print(f"Name: {protection['name']}")
        print(f"Description: {protection['description']}")

    print("\nRunning read-only firewall audit...")

    firewall_status = manager.get_firewall_status()

    if firewall_status["success"]:

        print("\nFirewall audit completed.")

        print(
            json.dumps(
                firewall_status["audit"],
                indent=4,
                default=str,
            )
        )

    else:

        print("\nFirewall audit failed.")

        print(
            firewall_status.get(
                "error",
                "Unknown error.",
            )
        )

    print("\nNo firewall settings were modified.")
