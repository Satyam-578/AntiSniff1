
/* =========================================
   ANTISNIFF - DASHBOARD JAVASCRIPT
========================================= */

document.addEventListener("DOMContentLoaded", () => {
    loadDashboard();

    const refreshButton = document.getElementById("refreshDashboard");

    if (refreshButton) {
        refreshButton.addEventListener("click", loadDashboard);
    }

    // Refresh dashboard data every 10 seconds.
    setInterval(loadDashboard, 10000);
});


/* FETCH JSON DATA */

async function fetchAPI(url) {
    const response = await fetch(url);

    if (!response.ok) {
        throw new Error(`API request failed: ${response.status}`);
    }

    const data = await response.json();

    if (data.success === false) {
        throw new Error(data.error || "API returned an unsuccessful result.");
    }

    return data;
}


/* MAIN DASHBOARD LOADER */

async function loadDashboard() {
    try {
        const [dashboard, protection] = await Promise.all([
            fetchAPI("/api/dashboard"),
            fetchAPI("/api/protection/actual-status")
        ]);

        updateSecurityOverview(dashboard, protection);
        updateProtectionTable(protection);
        updateNetworkInformation(dashboard);
        updateMonitoringStatus(dashboard);
        updateRecentEvents(dashboard);

    } catch (error) {
        console.error("Dashboard loading error:", error);

        setText("securityStatus", "Unavailable");
        setText("securityDescription", "Could not retrieve dashboard data.");
    }
}


/* SECURITY OVERVIEW */

function updateSecurityOverview(dashboard, protection) {
    const database = dashboard.database?.statistics || {};
    const system = dashboard.system || {};

    const openEvents = database.open_events ?? 0;
    const criticalEvents = database.critical_events ?? 0;

    setText("openAlerts", openEvents);

    const active = protection.active_protections ?? 0;
    const total = protection.total_protections ?? 2;

    setText("activeProtections", `${active} / ${total}`);

    const monitoringStatus = system.monitoring_status || "UNKNOWN";

    setText("monitoringStatus", monitoringStatus);

    const securityStatus = document.getElementById("securityStatus");
    const securityDescription = document.getElementById("securityDescription");

    if (securityStatus && securityDescription) {
        if (monitoringStatus === "STOPPED") {
            securityStatus.textContent = "Monitoring Stopped";
            securityDescription.textContent =
                "Start monitoring to observe network activity.";

        } else if (criticalEvents > 0) {
            securityStatus.textContent = "High Risk";
            securityDescription.textContent =
                `${criticalEvents} critical security events recorded.`;

        } else if (openEvents > 0) {
            securityStatus.textContent = "Review Required";
            securityDescription.textContent =
                `${openEvents} open security events recorded.`;

        } else {
            securityStatus.textContent = "No Open Alerts";
            securityDescription.textContent =
                "No unresolved security events recorded.";
        }
    }
}


/* PROTECTION TABLE */

function updateProtectionTable(data) {
    const protections = data.protections || {};

    updateProtectionBadge("ftpStatus", protections.ftp);
    updateProtectionBadge("telnetStatus", protections.telnet);
}


function updateProtectionBadge(elementId, protection) {
    const element = document.getElementById(elementId);

    if (!element) return;

    if (protection?.verified && protection?.enabled) {
        setBadge(element, "ACTIVE", "active");

    } else if (protection?.status === "INACTIVE") {
        setBadge(element, "INACTIVE", "inactive");

    } else {
        setBadge(element, "UNKNOWN", "checking");
    }
}


/* NETWORK INFORMATION */

function updateNetworkInformation(dashboard) {
    const network = dashboard.network?.network || {};

    setText("networkInterface", network.active_interface || "Unavailable");
    setText("localIP", network.local_ip || "Unavailable");
    setText("gatewayIP", network.gateway_ip || "Unavailable");
    setText("connectionStatus", network.status || "Unknown");
}


/* MONITORING COMPONENT STATUS */

function updateMonitoringStatus(dashboard) {
    const components = dashboard.system?.component_status || {};

    const arpRunning =
        components.arp_monitor?.running === true &&
        components.arp_detector?.detector?.running === true;

    const gatewayRunning =
        components.gateway_monitor?.running === true;

    const plaintextRunning =
        components.protocol_monitor?.running === true &&
        components.plaintext_detector?.detector?.running === true;

    const firewallRunning =
        components.firewall_log_monitor?.running === true;

    updateRunningBadge("arpMonitorStatus", arpRunning);
    updateRunningBadge("gatewayMonitorStatus", gatewayRunning);
    updateRunningBadge("plaintextMonitorStatus", plaintextRunning);
    updateRunningBadge("firewallMonitorStatus", firewallRunning);

    // Port auditing is performed on demand, not continuously monitored.
    const portElement = document.getElementById("portMonitorStatus");

    if (portElement) {
        setBadge(portElement, "ON DEMAND", "checking");
    }
}


function updateRunningBadge(elementId, running) {
    const element = document.getElementById(elementId);

    if (!element) return;

    if (running) {
        setBadge(element, "RUNNING", "running");
    } else {
        setBadge(element, "STOPPED", "stopped");
    }
}


/* RECENT SECURITY EVENTS */

function updateRecentEvents(dashboard) {
    const table = document.getElementById("recentEventsTable");

    if (!table) return;

    const alerts = dashboard.recent_alerts?.alerts || [];

    if (alerts.length === 0) {
        table.innerHTML = `
            <tr>
                <td colspan="5" class="empty-state">
                    No recent security events found.
                </td>
            </tr>
        `;
        return;
    }

    table.innerHTML = alerts.map(event => {
        const severity = String(event.severity || "UNKNOWN").toUpperCase();

        let severityClass = "checking";

        if (severity === "HIGH") {
            severityClass = "inactive";
        } else if (severity === "MEDIUM") {
            severityClass = "warning";
        } else if (severity === "LOW") {
            severityClass = "active";
        }

        const description = escapeHTML(event.description || "No description");
        const eventType = escapeHTML(event.event_type || "Unknown event");
        const status = escapeHTML(event.status || "Unknown");

        return `
            <tr>
                <td>${eventType}</td>

                <td>
                    <span class="status-badge ${severityClass}">
                        ${escapeHTML(severity)}
                    </span>
                </td>

                <td>${description}</td>

                <td>${formatTimestamp(event.timestamp)}</td>

                <td>${status}</td>
            </tr>
        `;
    }).join("");
}


/* HELPER FUNCTIONS */

function setText(elementId, value) {
    const element = document.getElementById(elementId);

    if (element) {
        element.textContent = value;
    }
}


function setBadge(element, text, statusClass) {
    element.textContent = text;
    element.className = `status-badge ${statusClass}`;
}


function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, character => {
        const replacements = {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#039;"
        };

        return replacements[character];
    });
}


function formatTimestamp(timestamp) {
    if (!timestamp) return "Unavailable";

    const date = new Date(timestamp);

    if (Number.isNaN(date.getTime())) {
        return "Unavailable";
    }

    return date.toLocaleString();
}
