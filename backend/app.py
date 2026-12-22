
from pathlib import Path
import logging

from flask import Flask, jsonify, render_template, request

from backend.services.security_service import security_service
from backend.database import get_protection_history


# ---------------------------------------------------------
# LOGGING
# ---------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------
# PROJECT PATHS
# ---------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent

FRONTEND_DIR = BASE_DIR / "frontend"
TEMPLATE_DIR = FRONTEND_DIR / "templates"
STATIC_DIR = FRONTEND_DIR / "static"


# ---------------------------------------------------------
# FLASK APPLICATION
# ---------------------------------------------------------

app = Flask(
    __name__,
    template_folder=str(TEMPLATE_DIR),
    static_folder=str(STATIC_DIR),
    static_url_path="/static",
)

app.config["SECRET_KEY"] = "change-this-to-a-random-secret-before-deployment"
app.config["JSON_SORT_KEYS"] = False


# ---------------------------------------------------------
# BACKEND INITIALIZATION
# ---------------------------------------------------------

initialization_result = security_service.initialize()

if initialization_result.get("success"):
    logger.info("AntiSniff backend initialized successfully.")
else:
    logger.error(
        "AntiSniff initialization failed: %s",
        initialization_result.get("error"),
    )


# ---------------------------------------------------------
# HELPER FUNCTIONS
# ---------------------------------------------------------

def api_response(data, status_code=200):
    """Return a consistent JSON API response."""
    return jsonify(data), status_code


def get_json_body():
    """Safely retrieve a JSON request body."""
    return request.get_json(silent=True) or {}


def parse_limit(default=100, maximum=500):
    """Safely parse and constrain an API limit."""
    try:
        value = int(request.args.get("limit", default))
    except (TypeError, ValueError):
        value = default

    return max(1, min(value, maximum))


# ---------------------------------------------------------
# MAIN DASHBOARD
# ---------------------------------------------------------

@app.route("/", methods=["GET"])
def home():
    """Display the AntiSniff dashboard."""

    return render_template("index.html")


# ---------------------------------------------------------
# SECURITY ALERTS PAGE
# ---------------------------------------------------------

@app.route("/alerts", methods=["GET"])
def alerts_page():
    """Display the AntiSniff security alerts page."""

    return render_template("alerts.html")


# ---------------------------------------------------------
# API: APPLICATION STATUS
# ---------------------------------------------------------

@app.route("/api/status", methods=["GET"])
def get_status():
    """Return actual backend and monitoring status."""

    try:
        system = security_service.get_system_status()
        protection = security_service.get_protection_status()

        return api_response({
            "success": True,
            "application": "AntiSniff",
            "status": "Running",
            "initialized": initialization_result.get("success", False),
            "system": system,
            "protection": protection,
        })

    except Exception as exc:
        logger.exception("Could not retrieve application status.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: COMPLETE DASHBOARD DATA
# ---------------------------------------------------------

@app.route("/api/dashboard", methods=["GET"])
def dashboard_data():
    """Return combined dashboard information."""

    try:
        result = security_service.get_dashboard_data()

        return api_response(result, 200 if result.get("success") else 503)

    except Exception as exc:
        logger.exception("Dashboard data retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: MONITORING START
# ---------------------------------------------------------

@app.route("/api/monitoring/start", methods=["POST"])
def start_monitoring():
    """Start all configured monitoring components."""

    try:
        result = security_service.start_monitoring()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Monitoring startup failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: MONITORING STOP
# ---------------------------------------------------------

@app.route("/api/monitoring/stop", methods=["POST"])
def stop_monitoring():
    """Stop all configured monitoring components."""

    try:
        result = security_service.stop_monitoring()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Monitoring shutdown failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: NETWORK INFORMATION
# ---------------------------------------------------------

@app.route("/api/network", methods=["GET"])
def get_network():
    """Return actual network monitoring information."""

    try:
        result = security_service.get_network_information()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Network information retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: NETWORK TRAFFIC
# ---------------------------------------------------------

@app.route("/api/traffic", methods=["GET"])
def get_traffic():
    """Return actual network traffic information."""

    try:
        result = security_service.get_network_traffic()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Traffic information retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: ARP INFORMATION
# ---------------------------------------------------------

@app.route("/api/arp", methods=["GET"])
def get_arp():
    """Return ARP monitoring information."""

    try:
        result = security_service.get_arp_information()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("ARP information retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: GATEWAY INFORMATION
# ---------------------------------------------------------

@app.route("/api/gateway", methods=["GET"])
def get_gateway():
    """Return gateway monitoring information."""

    try:
        result = security_service.get_gateway_information()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Gateway information retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: PROTOCOL INFORMATION
# ---------------------------------------------------------

@app.route("/api/protocol", methods=["GET"])
def get_protocol():
    """Return protocol monitoring information."""

    try:
        result = security_service.get_protocol_information()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Protocol information retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: SECURITY ALERTS
# ---------------------------------------------------------

@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    """Retrieve security alerts with optional filters."""

    try:
        limit = parse_limit(default=100, maximum=500)

        severity = request.args.get("severity")
        status = request.args.get("status")

        result = security_service.get_alerts(
            limit=limit,
            severity=severity,
            status=status,
        )

        return api_response(
            result,
            200 if result.get("success") else 400,
        )

    except Exception as exc:
        logger.exception("Alert retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: UPDATE ALERT STATUS
# ---------------------------------------------------------

@app.route("/api/alerts/<int:event_id>/status", methods=["PUT"])
def update_alert(event_id):
    """Update the status of a security event."""

    try:
        body = get_json_body()
        status = body.get("status")

        if not status:
            return api_response({
                "success": False,
                "error": "A status value is required.",
            }, 400)

        result = security_service.update_alert_status(
            event_id=event_id,
            status=status,
        )

        return api_response(
            result,
            200 if result.get("success") else 400,
        )

    except Exception as exc:
        logger.exception("Alert status update failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: RUN SECURITY AUDIT
# ---------------------------------------------------------

@app.route("/api/audit", methods=["POST"])
def run_audit():
    """Run the complete security scan."""

    try:
        result = security_service.run_security_scan()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Security audit failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: RISK ASSESSMENT
# ---------------------------------------------------------

@app.route("/api/risk", methods=["GET"])
def get_risk():
    """Return the current risk assessment."""

    try:
        result = security_service.get_risk_assessment()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Risk assessment retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: DETECTION STATUS
# ---------------------------------------------------------

@app.route("/api/detection/status", methods=["GET"])
def detection_status():
    """Return detection component status."""

    try:
        result = security_service.get_detection_status()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Detection status retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: PROTECTION PLAN / PREVIEW
# ---------------------------------------------------------

@app.route("/api/protection/preview", methods=["POST"])
def protection_preview():
    """
    Generate a protection plan.

    This only previews proposed actions.
    It does not modify Windows Firewall settings.
    """

    try:
        result = security_service.generate_protection_plan()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Protection preview failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: APPROVE OR REJECT PROTECTION
# ---------------------------------------------------------

@app.route("/api/protection/approve", methods=["POST"])
def approve_protection():
    """Individually approve or reject a proposed action."""

    try:
        body = get_json_body()

        action = body.get("action")
        approved = body.get("approved")

        if not isinstance(action, str) or not action.strip():
            return api_response({
                "success": False,
                "error": "A valid protection action is required.",
            }, 400)

        if not isinstance(approved, bool):
            return api_response({
                "success": False,
                "error": "The approved field must be true or false.",
            }, 400)

        result = security_service.approve_protection(
            action=action,
            approved=approved,
            approved_by="user",
        )

        return api_response(
            result,
            200 if result.get("success") else 400,
        )

    except Exception as exc:
        logger.exception("Protection approval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: EXECUTE APPROVED PROTECTION
# ---------------------------------------------------------

@app.route("/api/protection/apply", methods=["POST"])
def apply_protection():
    """
    Execute a previously approved protection action.

    ProtectionEngine verifies the approval before execution.
    """

    try:
        body = get_json_body()
        action = body.get("action")

        if not isinstance(action, str) or not action.strip():
            return api_response({
                "success": False,
                "error": "A valid protection action is required.",
            }, 400)

        result = security_service.execute_protection(
            action=action,
            approved_by="user",
        )

        return api_response(
            result,
            200 if result.get("success") else 400,
        )

    except Exception as exc:
        logger.exception("Protection execution failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: EXECUTE ALL INDIVIDUALLY APPROVED ACTIONS
# ---------------------------------------------------------

@app.route("/api/protection/apply-approved", methods=["POST"])
def apply_approved_protection_plan():
    """Execute only actions individually approved by the user."""

    try:
        result = security_service.execute_approved_protection_plan(
            approved_by="user",
        )

        return api_response(
            result,
            200 if result.get("success") else 400,
        )

    except Exception as exc:
        logger.exception("Approved protection plan execution failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: PROTECTION STATUS
# ---------------------------------------------------------

@app.route("/api/protection/status", methods=["GET"])
def protection_status():
    """Return protection engine status and latest plan."""

    try:
        result = security_service.get_protection_status()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Protection status retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)

@app.route("/api/protection/actual-status", methods=["GET"])
def actual_protection_status():
    """Return the actual Windows Firewall AntiSniff rule status."""
    try:
        result = security_service.get_actual_protection_status()
        return api_response(
            result,
            200 if result.get("success") else 503
        )

    except Exception as exc:
        logger.exception(
            "Actual protection status retrieval failed."
        )
        return api_response(
            {
                "success": False,
                "error": str(exc)
            },
            500
        )
# ---------------------------------------------------------
# API: PROTECTION HISTORY
# ---------------------------------------------------------

@app.route("/api/protection/history", methods=["GET"])
def protection_history():
    """Retrieve previously attempted protection actions."""

    try:
        limit = parse_limit(default=100, maximum=1000)

        history = get_protection_history(limit=limit)

        return api_response({
            "success": True,
            "total_actions": len(history),
            "history": history,
        })

    except Exception as exc:
        logger.exception("Protection history retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: DATABASE OVERVIEW
# ---------------------------------------------------------

@app.route("/api/database", methods=["GET"])
def database_overview():
    """Return database statistics."""

    try:
        result = security_service.get_database_overview()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Database overview retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# API: COMPLETE SERVICE STATUS
# ---------------------------------------------------------

@app.route("/api/service", methods=["GET"])
def service_status():
    """Return complete security service information."""

    try:
        result = security_service.get_service_status()

        return api_response(
            result,
            200 if result.get("success") else 503,
        )

    except Exception as exc:
        logger.exception("Service status retrieval failed.")

        return api_response({
            "success": False,
            "error": str(exc),
        }, 500)


# ---------------------------------------------------------
# ERROR HANDLERS
# ---------------------------------------------------------

@app.errorhandler(404)
def page_not_found(error):
    return api_response({
        "success": False,
        "error": "The requested URL was not found.",
    }, 404)


@app.errorhandler(405)
def method_not_allowed(error):
    return api_response({
        "success": False,
        "error": "The requested HTTP method is not allowed.",
    }, 405)


@app.errorhandler(500)
def internal_server_error(error):
    return api_response({
        "success": False,
        "error": "An internal server error occurred.",
    }, 500)


# ---------------------------------------------------------
# APPLICATION ENTRY POINT
# ---------------------------------------------------------

if __name__ == "__main__":

    print("=" * 55)
    print("             ANTISNIFF SECURITY SYSTEM")
    print("=" * 55)

    print("Backend initialization:", initialization_result)

    print("\nFlask server starting...")
    print("Dashboard:   http://127.0.0.1:5000")
    print("API Status:  http://127.0.0.1:5000/api/status")
    print("API Network: http://127.0.0.1:5000/api/network")
    print("API Alerts:  http://127.0.0.1:5000/api/alerts")

    print("=" * 55)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        threaded=True,
    )
