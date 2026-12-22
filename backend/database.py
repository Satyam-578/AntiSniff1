
import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager

from backend.config import DATABASE_PATH, DATABASE_DIR


# =========================================================
# DATABASE CONFIGURATION
# =========================================================

DATABASE_TIMEOUT = 10


# =========================================================
# DATABASE CONNECTION
# =========================================================

@contextmanager
def get_db_connection():
    """
    Creates and manages a SQLite database connection.
    Automatically commits successful operations
    and rolls back failed operations.
    """

    connection = sqlite3.connect(
        str(DATABASE_PATH),
        timeout=DATABASE_TIMEOUT
    )

    connection.row_factory = sqlite3.Row

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        yield connection
        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# =========================================================
# DATABASE INITIALIZATION
# =========================================================

def initialize_database():
    """
    Creates the database directory and all required tables
    if they do not already exist.
    """

    DATABASE_DIR.mkdir(parents=True, exist_ok=True)

    with get_db_connection() as connection:

        # -------------------------------------------------
        # TABLE 1: SECURITY EVENTS
        # -------------------------------------------------

        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (

                event_id INTEGER PRIMARY KEY AUTOINCREMENT,

                event_type TEXT NOT NULL,

                source_ip TEXT,

                destination_ip TEXT,

                severity TEXT NOT NULL
                    CHECK (
                        severity IN (
                            'LOW',
                            'MEDIUM',
                            'HIGH',
                            'CRITICAL'
                        )
                    ),

                description TEXT NOT NULL,

                status TEXT NOT NULL DEFAULT 'Open'
                    CHECK (
                        status IN (
                            'Open',
                            'Under Investigation',
                            'Resolved',
                            'False Positive'
                        )
                    ),

                timestamp TEXT NOT NULL
            )
        """)

        # -------------------------------------------------
        # TABLE 2: SECURITY STATUS
        # -------------------------------------------------

        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_status (

                check_id INTEGER PRIMARY KEY AUTOINCREMENT,

                check_name TEXT NOT NULL,

                status TEXT NOT NULL,

                details TEXT,

                last_checked TEXT NOT NULL
            )
        """)

        # -------------------------------------------------
        # TABLE 3: PROTECTION HISTORY
        # -------------------------------------------------

        connection.execute("""
            CREATE TABLE IF NOT EXISTS protection_history (

                action_id INTEGER PRIMARY KEY AUTOINCREMENT,

                action_name TEXT NOT NULL,

                previous_state TEXT,

                new_state TEXT,

                approved_by TEXT NOT NULL,

                timestamp TEXT NOT NULL,

                result TEXT NOT NULL
                    CHECK (
                        result IN (
                            'Success',
                            'Failed',
                            'Pending',
                            'Rejected'
                        )
                    ),

                details TEXT
            )
        """)

        # -------------------------------------------------
        # DATABASE INDEXES
        # -------------------------------------------------

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_timestamp
            ON security_events(timestamp)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_severity
            ON security_events(severity)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_protection_timestamp
            ON protection_history(timestamp)
        """)


# =========================================================
# TIMESTAMP GENERATOR
# =========================================================

def get_current_timestamp():
    """
    Returns the current UTC timestamp in ISO 8601 format.
    """

    return datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )


# =========================================================
# SECURITY EVENTS OPERATIONS
# =========================================================

def add_security_event(
    event_type,
    severity,
    description,
    source_ip=None,
    destination_ip=None,
    status="Open"
):
    """
    Inserts a new security event into the database.

    Returns:
        ID of the newly inserted event.
    """

    with get_db_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO security_events (
                event_type,
                source_ip,
                destination_ip,
                severity,
                description,
                status,
                timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            event_type,
            source_ip,
            destination_ip,
            severity.upper(),
            description,
            status,
            get_current_timestamp()
        ))

        return cursor.lastrowid


def get_security_events(limit=100, severity=None, status=None):
    """
    Retrieves security events.

    Optional filters:
        severity: LOW, MEDIUM, HIGH, CRITICAL
        status: Open, Resolved, etc.
    """

    query = "SELECT * FROM security_events WHERE 1=1"
    parameters = []

    if severity:
        query += " AND severity = ?"
        parameters.append(severity.upper())

    if status:
        query += " AND status = ?"
        parameters.append(status)

    query += " ORDER BY event_id DESC LIMIT ?"
    parameters.append(max(1, min(int(limit), 1000)))

    with get_db_connection() as connection:

        cursor = connection.execute(query, parameters)

        return [dict(row) for row in cursor.fetchall()]


def update_security_event_status(event_id, status):
    """
    Updates the status of an existing security event.
    """

    allowed_statuses = (
        "Open",
        "Under Investigation",
        "Resolved",
        "False Positive"
    )

    if status not in allowed_statuses:
        raise ValueError("Invalid security event status.")

    with get_db_connection() as connection:

        cursor = connection.execute("""
            UPDATE security_events
            SET status = ?
            WHERE event_id = ?
        """, (status, event_id))

        return cursor.rowcount > 0


# =========================================================
# SECURITY STATUS OPERATIONS
# =========================================================

def add_security_status(check_name, status, details=None):
    """
    Stores a Windows security audit result.

    Examples:
        Windows Firewall
        Network Profile
        Listening Ports
    """

    with get_db_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO security_status (
                check_name,
                status,
                details,
                last_checked
            )
            VALUES (?, ?, ?, ?)
        """, (
            check_name,
            status,
            details,
            get_current_timestamp()
        ))

        return cursor.lastrowid


def get_security_status(limit=100):
    """
    Retrieves the latest security audit results.
    """

    with get_db_connection() as connection:

        cursor = connection.execute("""
            SELECT *
            FROM security_status
            ORDER BY check_id DESC
            LIMIT ?
        """, (max(1, min(int(limit), 1000)),))

        return [dict(row) for row in cursor.fetchall()]


# =========================================================
# PROTECTION HISTORY OPERATIONS
# =========================================================

def add_protection_history(
    action_name,
    approved_by,
    result,
    previous_state=None,
    new_state=None,
    details=None
):
    """
    Records an attempted protection action.

    Examples:
        ENABLE_FIREWALL
        ENABLE_FIREWALL_LOGGING
        BLOCK_APPROVED_INBOUND_RULE
    """

    with get_db_connection() as connection:

        cursor = connection.execute("""
            INSERT INTO protection_history (
                action_name,
                previous_state,
                new_state,
                approved_by,
                timestamp,
                result,
                details
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            action_name,
            previous_state,
            new_state,
            approved_by,
            get_current_timestamp(),
            result,
            details
        ))

        return cursor.lastrowid


def get_protection_history(limit=100):
    """
    Retrieves previously attempted protection actions.
    """

    with get_db_connection() as connection:

        cursor = connection.execute("""
            SELECT *
            FROM protection_history
            ORDER BY action_id DESC
            LIMIT ?
        """, (max(1, min(int(limit), 1000)),))

        return [dict(row) for row in cursor.fetchall()]


# =========================================================
# DATABASE STATISTICS
# =========================================================

def get_database_statistics():
    """
    Returns summary information for the dashboard.
    """

    with get_db_connection() as connection:

        total_events = connection.execute("""
            SELECT COUNT(*)
            FROM security_events
        """).fetchone()[0]

        open_events = connection.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE status = 'Open'
        """).fetchone()[0]

        critical_events = connection.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE severity = 'CRITICAL'
        """).fetchone()[0]

        successful_actions = connection.execute("""
            SELECT COUNT(*)
            FROM protection_history
            WHERE result = 'Success'
        """).fetchone()[0]

        failed_actions = connection.execute("""
            SELECT COUNT(*)
            FROM protection_history
            WHERE result = 'Failed'
        """).fetchone()[0]

        return {
            "total_events": total_events,
            "open_events": open_events,
            "critical_events": critical_events,
            "successful_protections": successful_actions,
            "failed_protections": failed_actions
        }


# =========================================================
# DATABASE HEALTH CHECK
# =========================================================

def check_database_connection():
    """
    Checks whether the database is accessible.
    """

    try:
        with get_db_connection() as connection:

            result = connection.execute(
                "SELECT 1"
            ).fetchone()

            return result[0] == 1

    except sqlite3.Error:
        return False


# =========================================================
# INITIALIZE DATABASE WHEN MODULE IS EXECUTED
# =========================================================

if __name__ == "__main__":

    initialize_database()

    print("=" * 50)
    print("       ANTISNIFF DATABASE INITIALIZED")
    print("=" * 50)

    print("Database:", DATABASE_PATH)

    print(
        "Connection:",
        "Successful" if check_database_connection()
        else "Failed"
    )

    print("Statistics:", get_database_statistics())

    print("=" * 50)
