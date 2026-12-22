
from pathlib import Path


# =========================================================
# PROJECT DIRECTORY CONFIGURATION
# =========================================================

# Root directory of AntiSniff
BASE_DIR = Path(__file__).resolve().parent.parent

# Backend directory
BACKEND_DIR = BASE_DIR / "backend"

# Frontend directories
FRONTEND_DIR = BASE_DIR / "frontend"
TEMPLATE_DIR = FRONTEND_DIR / "templates"
STATIC_DIR = FRONTEND_DIR / "static"

# Monitoring, detection and protection directories
MONITORING_DIR = BACKEND_DIR / "monitoring"
DETECTION_DIR = BACKEND_DIR / "detection"
PROTECTION_DIR = BACKEND_DIR / "protection"
SERVICES_DIR = BACKEND_DIR / "services"

# Other project directories
SCRIPTS_DIR = BASE_DIR / "scripts"
DATABASE_DIR = BASE_DIR / "database"
LOGS_DIR = BASE_DIR / "logs"
TESTS_DIR = BASE_DIR / "tests"


# =========================================================
# DATABASE CONFIGURATION
# =========================================================

DATABASE_NAME = "antisniff.db"

DATABASE_PATH = DATABASE_DIR / DATABASE_NAME


# =========================================================
# LOGGING CONFIGURATION
# =========================================================

LOG_FILE_NAME = "antisniff.log"

LOG_FILE_PATH = LOGS_DIR / LOG_FILE_NAME

LOG_LEVEL = "INFO"

LOG_FORMAT = (
    "%(asctime)s | %(levelname)s | "
    "%(name)s | %(message)s"
)


# =========================================================
# FLASK APPLICATION CONFIGURATION
# =========================================================

APP_NAME = "AntiSniff"

APP_HOST = "127.0.0.1"

APP_PORT = 5000

DEBUG_MODE = True

SECRET_KEY = "change-this-secret-key-before-deployment"


# =========================================================
# NETWORK MONITORING CONFIGURATION
# =========================================================

# Network packet capture settings
PACKET_CAPTURE_TIMEOUT = 1

PACKET_COUNT_LIMIT = 0

NETWORK_MONITOR_INTERVAL = 5

# Network protocols monitored by AntiSniff
MONITORED_PROTOCOLS = [
    "ARP",
    "IP",
    "TCP",
    "UDP",
    "DNS",
    "HTTP",
    "FTP",
    "TELNET"
]


# =========================================================
# ARP MONITORING CONFIGURATION
# =========================================================

# Interval between gateway ARP checks (seconds)
ARP_CHECK_INTERVAL = 10

# Number of observations retained in memory
ARP_HISTORY_LIMIT = 1000

# Maximum number of gateway MAC changes before raising
# an alert is not used as proof of an attack.
# Every unexpected change is treated as an indicator.
ARP_ALERT_ON_CHANGE = True


# =========================================================
# PLAINTEXT PROTOCOL DETECTION CONFIGURATION
# =========================================================

# Common plaintext protocol ports
HTTP_PORTS = [80, 8080, 8000]

FTP_PORTS = [20, 21]

TELNET_PORTS = [23]

# Protocol severity levels
HTTP_SEVERITY = "MEDIUM"

FTP_SEVERITY = "HIGH"

TELNET_SEVERITY = "HIGH"


# =========================================================
# WINDOWS FIREWALL CONFIGURATION
# =========================================================

FIREWALL_PROFILES = [
    "Domain",
    "Private",
    "Public"
]

# Firewall should be enabled for every profile.
EXPECTED_FIREWALL_STATE = True

# Firewall logging settings
FIREWALL_LOGGING_ENABLED = True

# Never automatically disable the Windows Firewall.
ALLOW_FIREWALL_DISABLE = False


# =========================================================
# PORT AUDITING CONFIGURATION
# =========================================================

# Configurable ports that should be reviewed.
# These are indicators for review, not proof of compromise.
RISKY_PORTS = [
    21,     # FTP
    23,     # Telnet
    135,    # RPC
    139,    # NetBIOS
    445,    # SMB
    3389,   # Remote Desktop
    5900    # VNC
]

# Listening ports will be checked using psutil.
PORT_AUDIT_ENABLED = True


# =========================================================
# DETECTION SEVERITY CONFIGURATION
# =========================================================

SEVERITY_LEVELS = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4
}

# Detection rule identifiers
DETECTION_RULES = {
    "ARP-01": {
        "name": "Unexpected IP-to-MAC Mapping",
        "severity": "HIGH"
    },

    "ARP-02": {
        "name": "Gateway MAC Address Change",
        "severity": "HIGH"
    },

    "NET-01": {
        "name": "Observable HTTP Traffic",
        "severity": "MEDIUM"
    },

    "NET-02": {
        "name": "Observable FTP/Telnet Traffic",
        "severity": "HIGH"
    },

    "FW-01": {
        "name": "Windows Firewall Disabled",
        "severity": "CRITICAL"
    },

    "PORT-01": {
        "name": "Risk-Flagged Listening Port",
        "severity": "MEDIUM"
    }
}


# =========================================================
# PROTECTION CONFIGURATION
# =========================================================

PROTECTION_MODE = "AUDIT"

# Supported application modes:
# AUDIT     = Detect and report only.
# PROTECTION = Allow approved protection workflows.

VALID_PROTECTION_MODES = [
    "AUDIT",
    "PROTECTION"
]

# Require explicit approval before applying changes.
REQUIRE_USER_APPROVAL = True

# Restrict actions to predefined operations.
ALLOWED_PROTECTION_ACTIONS = [
    "ENABLE_FIREWALL",
    "ENABLE_FIREWALL_LOGGING"
]

# Never allow arbitrary PowerShell commands.
ALLOW_ARBITRARY_POWERSHELL = False


# =========================================================
# PROTECTION SCRIPT CONFIGURATION
# =========================================================

PROTECTION_SCRIPT_PATH = (
    SCRIPTS_DIR / "apply_protection.ps1"
)

POWERSHELL_TIMEOUT = 30


# =========================================================
# SECURITY CONFIGURATION
# =========================================================

# Flask is intended to run locally on the user's laptop.
LOCAL_ONLY = True

# Maximum request body size: 1 MB.
MAX_REQUEST_SIZE = 1024 * 1024

# Do not expose detailed errors to frontend users.
EXPOSE_INTERNAL_ERRORS = False


# =========================================================
# INITIALIZE REQUIRED DIRECTORIES
# =========================================================

REQUIRED_DIRECTORIES = [
    DATABASE_DIR,
    LOGS_DIR
]


def initialize_directories():
    """
    Create required runtime directories if they do not exist.
    """

    for directory in REQUIRED_DIRECTORIES:
        directory.mkdir(
            parents=True,
            exist_ok=True
        )


# =========================================================
# CONFIGURATION VALIDATION
# =========================================================

def validate_config():
    """
    Validate important AntiSniff configuration values.
    """

    if APP_PORT < 1 or APP_PORT > 65535:
        raise ValueError("Invalid Flask application port.")

    if PROTECTION_MODE not in VALID_PROTECTION_MODES:
        raise ValueError("Invalid protection mode.")

    if PACKET_CAPTURE_TIMEOUT <= 0:
        raise ValueError("Packet capture timeout must be positive.")

    if NETWORK_MONITOR_INTERVAL <= 0:
        raise ValueError("Network monitor interval must be positive.")

    if POWERSHELL_TIMEOUT <= 0:
        raise ValueError("PowerShell timeout must be positive.")

    if ALLOW_ARBITRARY_POWERSHELL:
        raise ValueError(
            "Arbitrary PowerShell execution must remain disabled."
        )

    return True


# =========================================================
# INITIALIZE CONFIGURATION
# =========================================================

initialize_directories()

validate_config()
