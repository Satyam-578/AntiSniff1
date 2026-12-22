
document.addEventListener("DOMContentLoaded", () => {
    const alertsTableBody = document.getElementById("alertsTableBody");
    const refreshButton = document.getElementById("refreshAlerts");
    const searchInput = document.getElementById("searchAlerts");
    const severityFilter = document.getElementById("severityFilter");
    const statusFilter = document.getElementById("statusFilter");
    const alertMessage = document.getElementById("alertMessage");

    let alerts = [];

    // Safely escape HTML content.
    function escapeHTML(value) {
        return String(value ?? "").replace(/[&<>"']/g, character => ({
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#039;"
        })[character]);
    }

    // Format timestamps for display.
    function formatTimestamp(timestamp) {
        if (!timestamp) return "N/A";

        const date = new Date(timestamp);

        if (Number.isNaN(date.getTime())) return "N/A";

        return date.toLocaleString();
    }

    // Display messages to the user.
    function showMessage(message, isError = false) {
        alertMessage.textContent = message;
        alertMessage.className = isError
            ? "alert-message error"
            : "alert-message success";
    }

    // Load alerts from the Flask API.
    async function loadAlerts() {
        alertsTableBody.innerHTML = `
            <tr>
                <td colspan="9">Loading security alerts...</td>
            </tr>
        `;

        try {
            const response = await fetch("/api/alerts");

            if (!response.ok) {
                throw new Error(`HTTP error: ${response.status}`);
            }

            const data = await response.json();

            if (!data.success) {
                throw new Error(data.error || "Unable to load alerts.");
            }

            alerts = Array.isArray(data.alerts) ? data.alerts : [];

            updateStatistics();
            renderAlerts();

        } catch (error) {
            console.error("Alert loading failed:", error);

            alertsTableBody.innerHTML = `
                <tr>
                    <td colspan="9">Failed to load security alerts.</td>
                </tr>
            `;

            showMessage(error.message, true);
        }
    }

    // Update severity statistics.
    function updateStatistics() {
        document.getElementById("totalAlerts").textContent = alerts.length;

        document.getElementById("highAlerts").textContent =
            alerts.filter(alert => alert.severity === "HIGH").length;

        document.getElementById("mediumAlerts").textContent =
            alerts.filter(alert => alert.severity === "MEDIUM").length;

        document.getElementById("lowAlerts").textContent =
            alerts.filter(alert => alert.severity === "LOW").length;
    }

    // Generate severity badge.
    function getSeverityBadge(severity) {
        const styles = {
            HIGH: "inactive",
            MEDIUM: "warning",
            LOW: "active"
        };

        const className = styles[severity] || "";

        return `
            <span class="status-badge ${className}">
                ${escapeHTML(severity || "UNKNOWN")}
            </span>
        `;
    }

    // Generate status badge.
    function getStatusBadge(status) {
        const normalized = String(status || "").toLowerCase();

        const className = normalized === "open"
            ? "warning"
            : normalized === "resolved"
                ? "active"
                : "";

        return `
            <span class="status-badge ${className}">
                ${escapeHTML(status || "Unknown")}
            </span>
        `;
    }

    // Display the correct action button.
    function getActionButton(alert) {
        const status = String(alert.status || "").toLowerCase();

        if (status === "open") {
            return `
                <button
                    class="alert-action-button"
                    data-id="${Number(alert.event_id)}"
                    data-status="Resolved">
                    Resolve
                </button>
            `;
        }

        return `
            <button
                class="alert-action-button"
                data-id="${Number(alert.event_id)}"
                data-status="Open">
                Reopen
            </button>
        `;
    }

    // Render alerts in the table.
    function renderAlerts() {
        const searchTerm = searchInput.value.toLowerCase().trim();
        const selectedSeverity = severityFilter.value;
        const selectedStatus = statusFilter.value;

        const filteredAlerts = alerts.filter(alert => {
            const searchableText = [
                alert.event_id,
                alert.event_type,
                alert.description,
                alert.source_ip,
                alert.destination_ip,
                alert.status
            ].join(" ").toLowerCase();

            const matchesSearch = searchableText.includes(searchTerm);

            const matchesSeverity =
                selectedSeverity === "ALL" ||
                alert.severity === selectedSeverity;

            const normalizedStatus =
                String(alert.status || "").toUpperCase();

            const matchesStatus =
                selectedStatus === "ALL" ||
                normalizedStatus === selectedStatus;

            return matchesSearch && matchesSeverity && matchesStatus;
        });

        if (filteredAlerts.length === 0) {
            alertsTableBody.innerHTML = `
                <tr>
                    <td colspan="9">No matching security alerts found.</td>
                </tr>
            `;
            return;
        }

        alertsTableBody.innerHTML = filteredAlerts.map(alert => `
            <tr>
                <td>#${Number(alert.event_id)}</td>

                <td>
                    ${getSeverityBadge(alert.severity)}
                </td>

                <td>${escapeHTML(alert.event_type)}</td>

                <td>${escapeHTML(alert.description)}</td>

                <td>${escapeHTML(alert.source_ip || "N/A")}</td>

                <td>${escapeHTML(alert.destination_ip || "N/A")}</td>

                <td>${escapeHTML(formatTimestamp(alert.timestamp))}</td>

                <td>${getStatusBadge(alert.status)}</td>

                <td>${getActionButton(alert)}</td>
            </tr>
        `).join("");
    }

    // Update alert status through the Flask API.
    async function updateAlertStatus(eventId, newStatus) {
        try {
            const response = await fetch(
                `/api/alerts/${eventId}/status`,
                {
                    method: "PUT",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        status: newStatus
                    })
                }
            );

            const result = await response.json();

            if (!response.ok || !result.success) {
                throw new Error(
                    result.error || "Unable to update alert status."
                );
            }

            showMessage(
                `Alert #${eventId} updated to ${newStatus}.`
            );

            await loadAlerts();

        } catch (error) {
            console.error("Alert update failed:", error);
            showMessage(error.message, true);
        }
    }

    // Handle Resolve and Reopen button clicks.
    alertsTableBody.addEventListener("click", event => {
        const button = event.target.closest(".alert-action-button");

        if (!button) return;

        const eventId = Number(button.dataset.id);
        const newStatus = button.dataset.status;

        if (!Number.isInteger(eventId) || eventId <= 0) return;

        updateAlertStatus(eventId, newStatus);
    });

    // Search and filter events.
    searchInput.addEventListener("input", renderAlerts);
    severityFilter.addEventListener("change", renderAlerts);
    statusFilter.addEventListener("change", renderAlerts);

    // Refresh button.
    refreshButton.addEventListener("click", loadAlerts);

    // Initial loading.
    loadAlerts();
});
