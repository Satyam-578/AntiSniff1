
import json
import logging
import platform
import subprocess
import threading
from datetime import datetime, timezone
from typing import Optional
from backend.database import (
    add_security_event,
    add_security_status,
    get_security_events,
)


logger = logging.getLogger(__name__)


class FirewallAuditor:
    """
    Performs a read-only audit of Windows Defender Firewall.

    Checks:
    - Domain, Private and Public firewall profiles.
    - Firewall enabled/disabled state.
    - Default inbound and outbound actions.
    - Firewall logging configuration.
    - Windows Defender Firewall service status.

    This module does not modify firewall settings.
    """

    REQUIRED_PROFILES = {
        "Domain",
        "Private",
        "Public",
    }

    def __init__(self, command_timeout: int = 15):
        self.command_timeout = max(5, int(command_timeout))

        self._lock = threading.RLock()

        self._last_audit: Optional[dict] = None
        self._last_audit_time: Optional[str] = None
        self._last_error: Optional[str] = None

        self._finding_count = 0
        self._recorded_findings = set()
        self._load_recorded_findings()

    @staticmethod
    def _timestamp() -> str:
        """Return the current UTC timestamp."""
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _normalise_action(value) -> str:
        """Normalise PowerShell firewall action values."""
        if value is None:
            return "UNKNOWN"

        return str(value).strip().upper()

    @staticmethod
    def _normalise_bool(value) -> Optional[bool]:
        """Convert PowerShell boolean representations to Python bool."""
        if isinstance(value, bool):
            return value

        if isinstance(value, str):
            value = value.strip().lower()

            if value == "true":
                return True

            if value == "false":
                return False

        if isinstance(value, int):
            return bool(value)

        return None

    def _run_powershell(self, script: str):
        """
        Execute a fixed, internally defined read-only PowerShell command.

        No browser or user-supplied command is accepted.
        """
        if platform.system() != "Windows":
            raise RuntimeError(
                "Windows Defender Firewall auditing is supported "
                "only on Windows."
            )

        command = [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=self.command_timeout,
            check=False,
            encoding="utf-8",
            errors="replace",
        )

        if result.returncode != 0:
            error_message = result.stderr.strip() or (
                "PowerShell command failed."
            )

            raise RuntimeError(error_message)

        output = result.stdout.strip()

        if not output:
            raise RuntimeError(
                "PowerShell returned no firewall audit information."
            )

        return output

    def _get_firewall_profiles(self) -> list:
        """Retrieve the active firewall profile configurations."""
        script = r"""
$profiles = Get-NetFirewallProfile -PolicyStore ActiveStore |
    Select-Object `
        Name, `
        Enabled, `
        DefaultInboundAction, `
        DefaultOutboundAction, `
        NotifyOnListen, `
        LogAllowed, `
        LogBlocked

$profiles | ConvertTo-Json -Depth 4 -Compress
"""

        output = self._run_powershell(script)
        data = json.loads(output)

        # ConvertTo-Json returns an object instead of an array
        # when PowerShell outputs only one profile.
        if isinstance(data, dict):
            data = [data]

        if not isinstance(data, list):
            raise RuntimeError(
                "Unexpected firewall profile information returned."
            )

        return data
    def _get_antisniff_rules(self) -> list:
        """
        Retrieve AntiSniff FTP and Telnet firewall rules.

        This method is strictly read-only. It does not create,
        enable, disable, or modify any firewall rule.
        """

        script = r"""
        $ruleNames = @(
            'AntiSniff - Block Outbound FTP',
            'AntiSniff - Block Outbound Telnet'
        )

        $results = @()

        foreach ($ruleName in $ruleNames) {

        $rules = @(
            Get-NetFirewallRule `
                -DisplayName $ruleName `
                -ErrorAction SilentlyContinue
        )

        foreach ($rule in $rules) {

            $portFilters = @(
                $rule | Get-NetFirewallPortFilter
            )

            foreach ($portFilter in $portFilters) {

                $results += [PSCustomObject]@{
                    DisplayName = $rule.DisplayName
                    Enabled     = $rule.Enabled
                    Direction   = $rule.Direction
                    Action      = $rule.Action
                    Profile     = $rule.Profile
                    Protocol    = $portFilter.Protocol
                    RemotePort  = $portFilter.RemotePort
                }
            }
        }
    }

@{ rules = @($results) } |
    ConvertTo-Json -Depth 5 -Compress
"""

        output = self._run_powershell(script)
        data = json.loads(output)

        if not isinstance(data, dict):
            raise RuntimeError(
                "Unexpected AntiSniff firewall rule information."
            )

        rules = data.get("rules", [])

        if rules is None:
            return []

        if isinstance(rules, dict):
            rules = [rules]

        if not isinstance(rules, list):
            raise RuntimeError(
                "Invalid AntiSniff firewall rule information."
            )

        return rules
    def _get_firewall_service_status(self) -> dict:
        """Check the Windows Defender Firewall service."""
        script = r"""
$service = Get-Service -Name 'mpssvc' -ErrorAction Stop |
    Select-Object Name, Status, StartType

$service | ConvertTo-Json -Depth 3 -Compress
"""

        output = self._run_powershell(script)
        data = json.loads(output)

        if not isinstance(data, dict):
            raise RuntimeError(
                "Unexpected firewall service information returned."
            )

        return {
            "name": data.get("Name", "mpssvc"),
            "status": data.get("Status", "Unknown"),
            "start_type": data.get("StartType", "Unknown"),
        }

    def _analyse_profile(self, profile: dict) -> list:
        """Analyse one firewall profile and return its findings."""
        findings = []

        profile_name = str(profile.get("Name", "Unknown"))
        enabled = self._normalise_bool(profile.get("Enabled"))

        inbound = self._normalise_action(
            profile.get("DefaultInboundAction")
        )

        outbound = self._normalise_action(
            profile.get("DefaultOutboundAction")
        )

        log_allowed = self._normalise_bool(
            profile.get("LogAllowed")
        )

        log_blocked = self._normalise_bool(
            profile.get("LogBlocked")
        )

        if enabled is False:
            severity = (
                "HIGH" if profile_name == "Public" else "MEDIUM"
            )

            findings.append({
                "finding_type": "FIREWALL_PROFILE_DISABLED",
                "severity": severity,
                "profile": profile_name,
                "description": (
                    f"Windows Defender Firewall is disabled for the "
                    f"{profile_name} profile. Network traffic may not "
                    "receive the expected firewall protection."
                ),
            })

        elif enabled is None:
            findings.append({
                "finding_type": "FIREWALL_PROFILE_STATE_UNKNOWN",
                "severity": "MEDIUM",
                "profile": profile_name,
                "description": (
                    f"Could not determine whether the {profile_name} "
                    "firewall profile is enabled."
                ),
            })

        if inbound == "ALLOW":
            findings.append({
                "finding_type": "FIREWALL_INBOUND_ALLOW",
                "severity": "HIGH",
                "profile": profile_name,
                "description": (
                    f"The {profile_name} firewall profile has its "
                    "default inbound action set to ALLOW. This may "
                    "expose services to unsolicited incoming traffic."
                ),
            })

        elif inbound == "UNKNOWN":
            findings.append({
                "finding_type": "FIREWALL_INBOUND_UNKNOWN",
                "severity": "MEDIUM",
                "profile": profile_name,
                "description": (
                    f"Could not determine the default inbound action "
                    f"for the {profile_name} profile."
                ),
            })

        if outbound == "UNKNOWN":
            findings.append({
                "finding_type": "FIREWALL_OUTBOUND_UNKNOWN",
                "severity": "LOW",
                "profile": profile_name,
                "description": (
                    f"Could not determine the default outbound action "
                    f"for the {profile_name} profile."
                ),
            })

        # Logging disabled is a visibility/auditability weakness,
        # not necessarily a direct firewall protection failure.
        if log_blocked is False:
            findings.append({
                "finding_type": "FIREWALL_BLOCK_LOGGING_DISABLED",
                "severity": "LOW",
                "profile": profile_name,
                "description": (
                    f"Logging of blocked connections is disabled "
                    f"for the {profile_name} profile."
                ),
            })
        elif log_blocked is None:
            findings.append({
                "finding_type": "FIREWALL_BLOCK_LOGGING_UNKNOWN",
                "severity": "LOW",
                "profile": profile_name,
                "description": (
                    f"Could not determine whether blocked-connection "
                    f"logging is enabled for the {profile_name} profile."
                ),
            })

        if log_allowed is False:
            findings.append({
                "finding_type": "FIREWALL_ALLOWED_LOGGING_DISABLED",
                "severity": "LOW",
                "profile": profile_name,
                "description": (
                    f"Logging of allowed connections is disabled "
                    f"for the {profile_name} profile."
                ),
            })
        elif log_allowed is None:
            findings.append({
                "finding_type": "FIREWALL_ALLOWED_LOGGING_UNKNOWN",
                "severity": "LOW",
                "profile": profile_name,
                "description": (
                    f"Could not determine whether allowed-connection "
                    f"logging is enabled for the {profile_name} profile."
                ),
            })

        return findings

    
    def _analyse_service(self, service: dict) -> list:
        """Analyse Windows Defender Firewall service status."""
        findings = []

        status_value = service.get("status", "Unknown")
        status_text = str(status_value).strip().lower()

        # Windows ServiceControllerStatus:
        # 1 = Stopped, 2 = StartPending, 3 = StopPending,
        # 4 = Running, 5 = ContinuePending, 6 = PausePending,
        # 7 = Paused.

        is_running = (
            status_value == 4
            or status_text == "4"
            or status_text == "running"
        )

        if is_running:
            return findings

        if status_value == 1 or status_text in {"1", "stopped"}:
            finding_type = "FIREWALL_SERVICE_NOT_RUNNING"
            severity = "HIGH"
            description = (
                "The Windows Defender Firewall service (mpssvc) "
                "is stopped. The expected firewall service protection "
                "may not be operating."
            )

        elif status_value == 7 or status_text in {"7", "paused"}:
            finding_type = "FIREWALL_SERVICE_PAUSED"
            severity = "HIGH"
            description = (
                "The Windows Defender Firewall service (mpssvc) "
                "is paused. Investigate its current state."
            )

        elif status_text in {
            "2", "3", "5", "6",
            "startpending", "stoppending",
            "continuepending", "pausepending"
        }:
            finding_type = "FIREWALL_SERVICE_TRANSITIONING"
            severity = "MEDIUM"
            description = (
                "The Windows Defender Firewall service is in a "
                "transitional state. Recheck its status."
            )

        else:
            finding_type = "FIREWALL_SERVICE_STATE_UNKNOWN"
            severity = "MEDIUM"
            description = (
                "Could not establish whether the Windows Defender "
                "Firewall service is running. "
                f"Reported status: {status_value}."
            )

        findings.append({
            "finding_type": finding_type,
            "severity": severity,
            "profile": "SYSTEM",
            "description": description,
        })

        return findings


    
    def _save_audit_statuses(self,profiles: list,service: dict) -> int:
        """
        Save firewall profile and service audit results
        into the security_status table.
        """

        saved_count = 0

        try:
            for profile in profiles:

                profile_name = str(
                    profile.get("Name", "Unknown")
                )

                enabled = self._normalise_bool(
                    profile.get("Enabled")
                )

                if enabled is True:
                    status = "Enabled"
                elif enabled is False:
                    status = "Disabled"
                else:
                    status = "Unknown"

                details = {
                    "inbound_action": profile.get(
                        "DefaultInboundAction"
                    ),
                    "outbound_action": profile.get(
                        "DefaultOutboundAction"
                    ),
                    "log_allowed": profile.get("LogAllowed"),
                    "log_blocked": profile.get("LogBlocked"),
                }

                add_security_status(
                    check_name=f"{profile_name} Firewall",
                    status=status,
                    details=json.dumps(details, default=str),
                )

                saved_count += 1

            service_status = service.get(
                "status", "Unknown"
            )

            service_text = str(
                service_status
            ).strip().lower()

            is_running = (
                service_status == 4
                or service_text == "4"
                or service_text == "running"
            )

            add_security_status(
                check_name="Windows Defender Firewall Service",
                status="Running" if is_running else "Stopped",
                details=json.dumps({
                    "service_name": service.get("name", "mpssvc"),
                    "start_type": service.get("start_type", "Unknown"),
                    "actual_status": service_status,
                }, default=str),
            )

            saved_count += 1

        except Exception:
            logger.exception(
                "Failed to save firewall audit statuses."
            )

        return saved_count

    def _save_finding(self, finding: dict) -> bool:
        """
        Save a finding to SQLite.

        Avoid inserting duplicate events for the same finding
        during repeated audits while its state remains unchanged.
        """
        fingerprint = (
            finding.get("finding_type"),
            finding.get("severity"),
            finding.get("description"),
        )

        with self._lock:
            if fingerprint in self._recorded_findings:
                return False

        try:
            event_id = add_security_event(
                event_type=finding["finding_type"],
                severity=finding["severity"],
                description=finding["description"],
                source_ip=None,
                destination_ip=None,
                status="Open",
            )

            finding["event_id"] = event_id

            with self._lock:
                self._recorded_findings.add(fingerprint)
                self._finding_count += 1

            logger.warning(
                "Firewall security finding: %s | %s | %s",
                finding["finding_type"],
                finding["profile"],
                finding["severity"],
            )

            return True

        except Exception:
            logger.exception(
                "Failed to save firewall finding to database."
            )
            return False

    def _load_recorded_findings(self) -> None:
        """
        Load existing open firewall findings from SQLite
        to prevent duplicate event insertion after restarts.
        """

        firewall_event_types = {
            "FIREWALL_PROFILE_DISABLED",
            "FIREWALL_PROFILE_STATE_UNKNOWN",
            "FIREWALL_INBOUND_ALLOW",
            "FIREWALL_INBOUND_UNKNOWN",
            "FIREWALL_OUTBOUND_UNKNOWN",
            "FIREWALL_BLOCK_LOGGING_DISABLED",
            "FIREWALL_ALLOWED_LOGGING_DISABLED",
            "FIREWALL_SERVICE_NOT_RUNNING",
            "FIREWALL_SERVICE_PAUSED",
            "FIREWALL_SERVICE_TRANSITIONING",
            "FIREWALL_SERVICE_STATE_UNKNOWN",
            "FIREWALL_PROFILE_MISSING",
            "FIREWALL_BLOCK_LOGGING_UNKNOWN",
            "FIREWALL_ALLOWED_LOGGING_UNKNOWN",
        }

        try:
            events = get_security_events(
                limit=1000,
                status="Open",
            )

            fingerprints = set()

            for event in events:
                if event.get("event_type") not in firewall_event_types:
                    continue

                fingerprint = (
                    event.get("event_type"),
                    event.get("severity"),
                    event.get("description"),
                )

                fingerprints.add(fingerprint)

            with self._lock:
                self._recorded_findings.update(fingerprints)

            logger.info(
                "Loaded %s existing firewall finding fingerprints.",
                len(fingerprints),
            )

        except Exception:
            logger.exception(
                "Could not load existing firewall finding fingerprints."
            )

    def audit_firewall(self) -> dict:
        """
        Perform a complete firewall security audit.

        Returns the profile configuration, service status,
        findings and overall audit result.
        """
        audit_time = self._timestamp()

        try:
            profiles = self._get_firewall_profiles()
            service = self._get_firewall_service_status()
            antisniff_rules = self._get_antisniff_rules()

            profile_names = {
                str(profile.get("Name", ""))
                for profile in profiles
            }

            missing_profiles = (
                self.REQUIRED_PROFILES - profile_names
            )

            findings = []

            for profile in profiles:
                findings.extend(self._analyse_profile(profile))

            findings.extend(self._analyse_service(service))

            for missing_profile in sorted(missing_profiles):
                findings.append({
                    "finding_type": "FIREWALL_PROFILE_MISSING",
                    "severity": "MEDIUM",
                    "profile": missing_profile,
                    "description": (
                        f"The {missing_profile} firewall profile "
                        "was not returned by Windows Defender Firewall."
                    ),
                })

            new_events = 0

            for finding in findings:
                if self._save_finding(finding):
                    new_events += 1
            saved_statuses = self._save_audit_statuses(
                profiles,
                service,
            )

            high_count = sum(
                1 for item in findings
                if item["severity"] == "HIGH"
            )

            medium_count = sum(
                1 for item in findings
                if item["severity"] == "MEDIUM"
            )

            low_count = sum(
                1 for item in findings
                if item["severity"] == "LOW"
            )

            result = {
                "success": True,
                "audit_time": audit_time,
                "profiles": profiles,
                "service": service,
                "antisniff_rules": antisniff_rules,
                "findings": findings,
                "summary": {
                    "profiles_checked": len(profiles),
                    "missing_profiles": sorted(missing_profiles),
                    "total_findings": len(findings),
                    "high": high_count,
                    "medium": medium_count,
                    "low": low_count,
                    "new_database_events": new_events,
                    "saved_security_statuses": saved_statuses,
                },
                "overall_status": (
                    "ISSUES_FOUND" if findings else "SECURE"
                ),
                "read_only": True,
            }

            with self._lock:
                self._last_audit = result
                self._last_audit_time = audit_time
                self._last_error = None

            logger.info(
                "Firewall audit completed. Findings: %s",
                len(findings),
            )

            return result

        except Exception as exc:
            error_message = str(exc)

            with self._lock:
                self._last_error = error_message

            logger.exception("Firewall audit failed.")

            return {
                "success": False,
                "audit_time": audit_time,
                "profiles": [],
                "service": None,
                "findings": [],
                "summary": {
                    "profiles_checked": 0,
                    "total_findings": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "new_database_events": 0,
                },
                "overall_status": "AUDIT_FAILED",
                "error": error_message,
                "read_only": True,
            }

    def get_last_audit(self) -> Optional[dict]:
        """Return the most recent audit result."""
        with self._lock:
            return self._last_audit

    def get_audit_status(self) -> dict:
        """Return auditor status and latest audit information."""
        with self._lock:
            return {
                "last_audit_time": self._last_audit_time,
                "recorded_finding_count": self._finding_count,
                "last_error": self._last_error,
                "audit_available": self._last_audit is not None,
            }


# Shared instance used by the Flask application.
firewall_auditor = FirewallAuditor()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    print("\nAntiSniff Firewall Auditor")
    print("=" * 45)

    print("\nStarting read-only Windows Firewall audit...")

    result = firewall_auditor.audit_firewall()

    if result["success"]:
        print("\nOverall Status:", result["overall_status"])

        print("\nFirewall Service")
        print("-" * 35)
        print(result["service"])

        print("\nFirewall Profiles")
        print("-" * 35)

        for profile in result["profiles"]:
            print(profile)

        print("\nSecurity Findings")
        print("-" * 35)

        if result["findings"]:
            for finding in result["findings"]:
                print(
                    f"[{finding['severity']}] "
                    f"{finding['profile']}: "
                    f"{finding['description']}"
                )
        else:
            print("No configuration weaknesses detected.")

        print("\nAudit Summary")
        print("-" * 35)
        print(result["summary"])

    else:
        print("\nFirewall audit failed:")
        print(result.get("error"))

    print("\nAuditor Status")
    print("-" * 35)
    print(firewall_auditor.get_audit_status())

    print("\nFirewall audit completed.")
