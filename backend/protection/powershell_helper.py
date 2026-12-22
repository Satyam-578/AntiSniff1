
"""
AntiSniff - PowerShell Helper
-----------------------------
Provides a controlled interface for executing predefined PowerShell
security actions on the local Windows 11 machine.

Security principles:
1. Only predefined actions are allowed.
2. Arbitrary PowerShell commands are never accepted.
3. The PowerShell script is stored inside the AntiSniff project.
4. Commands have execution timeouts.
5. Administrator privileges are checked when required.
6. Results are returned as structured dictionaries.
"""

import ctypes
import logging
import platform
import shutil
import subprocess

from pathlib import Path
from typing import Any, Dict, Optional


logger = logging.getLogger(__name__)


class PowerShellHelper:
    """
    Safely executes predefined AntiSniff PowerShell protection actions.
    """

    # Actions supported by AntiSniff.
    # These names must match the actions implemented later in
    # scripts/apply_protection.ps1.
    ALLOWED_ACTIONS = {
       "enable_firewall_profiles",
        "set_default_inbound_block",
        "enable_firewall_logging",
        "enable_firewall_service",
        "block_outbound_ftp",
        "block_outbound_telnet",
    }

    def __init__(self, timeout: int = 30):

        self.timeout = max(5, min(int(timeout), 120))

        # Project root:
        # AntiSniff/backend/protection/powershell_helper.py
        # -> AntiSniff/
        self.project_root = Path(__file__).resolve().parents[2]

        self.script_path = (
            self.project_root
            / "scripts"
            / "apply_protection.ps1"
        )

        self._powershell_executable = self._find_powershell()

    # ---------------------------------------------------------
    # POWERSHELL DISCOVERY
    # ---------------------------------------------------------

    @staticmethod
    def _find_powershell() -> Optional[str]:
        """
        Locate the PowerShell executable.
        """

        if platform.system() != "Windows":
            return None

        executable = (
            shutil.which("powershell.exe")
            or shutil.which("powershell")
        )

        if executable:
            return executable

        # Standard Windows PowerShell installation path.
        fallback = Path(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        )

        if fallback.exists():
            return str(fallback)

        return None

    # ---------------------------------------------------------
    # ADMINISTRATOR CHECK
    # ---------------------------------------------------------

    @staticmethod
    def is_admin() -> bool:
        """
        Check whether the current Python process has administrator
        privileges.

        This does not request elevation or trigger a UAC prompt.
        """

        if platform.system() != "Windows":
            return False

        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())

        except (AttributeError, OSError):
            logger.exception("Could not determine administrator status.")
            return False

    # ---------------------------------------------------------
    # ENVIRONMENT STATUS
    # ---------------------------------------------------------

    def get_environment_status(self) -> Dict[str, Any]:
        """
        Return the current PowerShell execution environment.
        """

        windows = platform.system() == "Windows"

        return {
            "platform": platform.system(),
            "is_windows": windows,
            "powershell_available": (
                self._powershell_executable is not None
            ),
            "powershell_executable": self._powershell_executable,
            "script_exists": self.script_path.is_file(),
            "script_path": str(self.script_path),
            "is_admin": self.is_admin(),
            "ready": (
                windows
                and self._powershell_executable is not None
                and self.script_path.is_file()
            ),
        }

    # ---------------------------------------------------------
    # ACTION VALIDATION
    # ---------------------------------------------------------

    def validate_action(self, action: str) -> bool:
        """
        Confirm that an action belongs to the predefined allowlist.
        """

        return (
            isinstance(action, str)
            and action in self.ALLOWED_ACTIONS
        )

    # ---------------------------------------------------------
    # POWERSHELL EXECUTION
    # ---------------------------------------------------------

    def execute_action(
        self,
        action: str,
        timeout: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Execute one predefined protection action.

        Args:
            action:
                One of the actions in ALLOWED_ACTIONS.

            timeout:
                Optional execution timeout in seconds.

        Returns:
            Dictionary containing execution status and output.

        Important:
            This method does not accept arbitrary PowerShell commands.
        """

        result = {
            "success": False,
            "action": action,
            "stdout": "",
            "stderr": "",
            "returncode": None,
            "requires_admin": False,
            "error": None,
        }

        # 1. Validate the action.
        if not self.validate_action(action):
            result["error"] = "Action is not permitted."
            logger.warning("Blocked unsupported PowerShell action: %s", action)
            return result

        # 2. Check operating system.
        if platform.system() != "Windows":
            result["error"] = "PowerShell protection is supported only on Windows."
            return result

        # 3. Check PowerShell availability.
        if not self._powershell_executable:
            result["error"] = "PowerShell executable was not found."
            return result

        # 4. Check whether the protection script exists.
        if not self.script_path.is_file():
            result["error"] = (
                "Protection script not found: "
                f"{self.script_path}"
            )
            logger.error(result["error"])
            return result

        # 5. Check administrator privileges.
        # All currently defined protection actions modify system
        # security settings and should be executed elevated.
        if not self.is_admin():
            result["requires_admin"] = True
            result["error"] = (
                "Administrator privileges are required. "
                "Restart AntiSniff with administrator permissions "
                "before applying this protection."
            )
            return result

        # 6. Build a command using only fixed arguments.
        command = [
            self._powershell_executable,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(self.script_path),
            "-Action",
            action,
        ]

        execution_timeout = (
            self.timeout
            if timeout is None
            else max(5, min(int(timeout), 120))
        )

        try:
            logger.info(
                "Executing approved PowerShell action: %s",
                action,
            )

            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=execution_timeout,
                check=False,
                creationflags=getattr(
                    subprocess,
                    "CREATE_NO_WINDOW",
                    0,
                ),
            )

            result["stdout"] = completed.stdout.strip()
            result["stderr"] = completed.stderr.strip()
            result["returncode"] = completed.returncode
            result["success"] = completed.returncode == 0

            if result["success"]:
                logger.info(
                    "PowerShell action completed successfully: %s",
                    action,
                )
            else:
                result["error"] = (
                    result["stderr"]
                    or f"PowerShell exited with code {completed.returncode}."
                )

                logger.error(
                    "PowerShell action failed: %s | %s",
                    action,
                    result["error"],
                )

        except subprocess.TimeoutExpired:
            result["error"] = (
                f"PowerShell action timed out after "
                f"{execution_timeout} seconds."
            )

            logger.error(result["error"])

        except FileNotFoundError:
            result["error"] = "PowerShell executable or script was not found."
            logger.exception(result["error"])

        except OSError as exc:
            result["error"] = str(exc)
            logger.exception(
                "Operating system error during PowerShell execution."
            )

        except Exception as exc:
            result["error"] = str(exc)
            logger.exception(
                "Unexpected error during PowerShell execution."
            )

        return result

    # ---------------------------------------------------------
    # ACTION INFORMATION
    # ---------------------------------------------------------

    def get_available_actions(self) -> list:
        """
        Return the predefined actions supported by AntiSniff.
        """

        return sorted(self.ALLOWED_ACTIONS)


# -------------------------------------------------------------
# SHARED INSTANCE
# -------------------------------------------------------------

powershell_helper = PowerShellHelper()


# -------------------------------------------------------------
# STANDALONE TEST
# -------------------------------------------------------------

if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    helper = PowerShellHelper()

    print("\n========== ANTISNIFF POWERSHELL HELPER ==========\n")

    print("Environment status:")

    environment = helper.get_environment_status()

    for key, value in environment.items():
        print(f"{key}: {value}")

    print("\nAvailable protection actions:")

    for action in helper.get_available_actions():
        print(f"- {action}")

    print("\nNOTE:")
    print("This test only checks the execution environment.")
    print("It does not modify Windows security settings.")
