#!/usr/bin/env python3
import csv
import json
import os
import tempfile
import time
from datetime import datetime, timezone
import boto3
# --------------------------------------------------
# Configuration
# --------------------------------------------------
PROXY_LOG = "/var/log/squid/access.log"
CSV_FILE = "/home/ubuntu/security_incidents.csv"
STATE_FILE = "/home/ubuntu/.squid_analyzer_state.json"
PUBLISHED_STATE_FILE = "/home/ubuntu/.squid_analyzer_published_events.json"
ANALYZER_LOG = "/var/log/squid_analyzer.log"
CLIENT_IP = "172.20.1.126"
WINDOW_SECONDS = 300
AWS_REGION = "us-east-1"
EVENT_BUS_NAME = "default"
EVENT_SOURCE = "squid.security"
EVENT_DETAIL_TYPE = "ProxyThreatDetected"
# Project-specific risk thresholds:
# 1-2 blocked requests = Medium (30)
# 3 or more blocked requests = High (80)
CSV_FIELDS = [
 "timestamp",
 "client_ip",
 "blocked_count",
 "risk_score",
 "risk_level",
]
def log_message(message):
    timestamp = datetime.now(timezone.utc).isoformat()
    message = f"{timestamp} - {message}"
    print(message)
    try:
        with open(ANALYZER_LOG, "a", encoding="utf-8") as log_file:
           log_file.write(message + "\n")
    except OSError:
        pass
def get_blocked_count(start_time, end_time):
    """Count denied requests from the configured client in the window."""
    count = 0
    try:
        with open(PROXY_LOG, "r", encoding="utf-8", errors="replace") as log_file:
            for line in log_file:
                fields = line.split()

                # Standard Squid access-log layout:
                # fields[0] = Unix timestamp
                # fields[2] = client IP
                # fields[3] = result/status
                if len(fields) < 4:
                    continue

                try:
                    request_time = float(fields[0])
                except ValueError:
                    continue

                if not (start_time <= request_time < end_time):
                    continue

                if fields[2] != CLIENT_IP:
                    continue

                if fields[3].startswith("TCP_DENIED/403"):
                    count += 1

    except OSError as exc:
        log_message(f"Could not read Squid access log: {exc}")
        raise

    return count
def update_incident_history(incident_time, blocked_count, risk_score, risk_level):
    """Update the matching client/window row, or append a new row."""
    directory = os.path.dirname(CSV_FILE)
    os.makedirs(directory, exist_ok=True)

    if not os.path.exists(CSV_FILE):
        with open(CSV_FILE, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=CSV_FIELDS)
            writer.writeheader()

    with open(CSV_FILE, "r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        fieldnames = reader.fieldnames or CSV_FIELDS
        rows = list(reader)

    # Keep the existing CSV columns and history.
    for field in CSV_FIELDS:
        if field not in fieldnames:
            fieldnames.append(field)

    matching_row = None
    for row in rows:
        if (
            row.get("timestamp") == incident_time
            and row.get("client_ip") == CLIENT_IP
        ):
            matching_row = row
            break

    new_values = {
        "timestamp": incident_time,
        "client_ip": CLIENT_IP,
        "blocked_count": str(blocked_count),
        "risk_score": str(risk_score),
        "risk_level": risk_level,
    }

    if matching_row is None:
        rows.append(new_values)
        log_message("Added a new incident-history row.")
    else:
        changed = any(
            matching_row.get(field, "") != value
            for field, value in new_values.items()
        )
        matching_row.update(new_values)
        if changed:
            log_message("Updated the existing incident-history row.")
        else:
            log_message("Incident-history row is unchanged.")

    # Write safely to a temporary file before replacing the CSV.
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            newline="",
            encoding="utf-8",
            dir=directory,
            prefix=".security_incidents_",
            suffix=".tmp",
            delete=False,
        ) as temp_file:
            temp_path = temp_file.name
            writer = csv.DictWriter(
                temp_file,
                fieldnames=fieldnames,
                extrasaction="ignore",
            )
            writer.writeheader()
            writer.writerows(rows)

        os.chmod(temp_path, 0o664)
        os.replace(temp_path, CSV_FILE)

        # The cron job runs as root; keep the CSV accessible to ubuntu.
        try:
            import pwd
            ubuntu = pwd.getpwnam("ubuntu")
            os.chown(CSV_FILE, ubuntu.pw_uid, ubuntu.pw_gid)
        except (KeyError, OSError):
            pass

    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)
def publish_event(blocked_count, risk_score, risk_level, window_start):
    """Publish the threat event to EventBridge."""
    event = {
        "client_ip": CLIENT_IP,
        "blocked_count": blocked_count,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "timestamp": datetime.fromtimestamp(
            window_start, timezone.utc
        ).isoformat(),
    }

    events_client = boto3.client("events", region_name=AWS_REGION)
    response = events_client.put_events(
        Entries=[
            {
                "Source": EVENT_SOURCE,
                "DetailType": EVENT_DETAIL_TYPE,
                "EventBusName": EVENT_BUS_NAME,
                "Time": datetime.now(timezone.utc),
                "Detail": json.dumps(event),
            }
        ]
    )

    if response.get("FailedEntryCount", 0) > 0:
        log_message(f"EventBridge publish failed: {response}")
        return False

    log_message(
        f"EventBridge event published: "
        f"risk={risk_level}, score={risk_score}"
    )
    return True


def get_published_levels(window_start):
    try:
        with open(PUBLISHED_STATE_FILE, "r", encoding="utf-8") as file:
            state = json.load(file)
    except FileNotFoundError:
        return set()
    except (json.JSONDecodeError, OSError) as exc:
        log_message(f"Could not read published-event state: {exc}")
        return set()

    if not isinstance(state, dict):
        log_message("Published-event state is not a JSON object; treating as empty.")
        return set()

    levels = state.get(str(window_start), [])
    if not isinstance(levels, list):
        return set()

    return {level for level in levels if isinstance(level, str)}


def save_published_levels(window_start, levels):
    try:
        with open(PUBLISHED_STATE_FILE, "r", encoding="utf-8") as file:
            state = json.load(file)
        if not isinstance(state, dict):
            state = {}
    except FileNotFoundError:
        state = {}
    except (json.JSONDecodeError, OSError) as exc:
        log_message(f"Could not read published-event state before saving: {exc}")
        state = {}

    # Keep recent windows only.
    cutoff = window_start - 3600
    state = {
        key: value for key, value in state.items()
        if key.isdigit() and int(key) >= cutoff
    }

    state[str(window_start)] = sorted(levels)
    directory = os.path.dirname(PUBLISHED_STATE_FILE)
    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=directory,
            prefix=".published_events_",
            suffix=".tmp",
            delete=False,
        ) as temp_file:
            temp_path = temp_file.name
            json.dump(state, temp_file)

        os.chmod(temp_path, 0o600)
        os.replace(temp_path, PUBLISHED_STATE_FILE)

    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


def main():
    now = time.time()

    # Align the window to fixed five-minute boundaries.
    window_start = int(now // WINDOW_SECONDS) * WINDOW_SECONDS
    window_end = window_start + WINDOW_SECONDS

    # Only count requests up to the current time.
    effective_end = min(now, window_end)
    blocked_count = get_blocked_count(window_start, effective_end)

    incident_time = datetime.fromtimestamp(
        window_start, timezone.utc
    ).isoformat()

    if blocked_count == 0:
        log_message("No blocked requests found in the current window.")
        return

    if blocked_count <= 2:
        risk_score = 30
        risk_level = "Medium"
    else:
        risk_score = 80
        risk_level = "High"

    update_incident_history(
        incident_time,
        blocked_count,
        risk_score,
        risk_level,
    )

    published_levels = get_published_levels(window_start)

    if risk_level in published_levels:
        log_message(
            f"Risk level {risk_level} already published for this window."
        )
        return

    if publish_event(
        blocked_count,
        risk_score,
        risk_level,
        window_start,
    ):
        published_levels.add(risk_level)
        save_published_levels(window_start, published_levels)

    log_message(
        f"Analysis completed: blocked={blocked_count}, "
        f"risk={risk_level}, score={risk_score}"
    )

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        log_message(f"Analyzer failed: {exc}")
        raise
