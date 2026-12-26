import re
import ipaddress
from datetime import datetime

# Coordinate log parsing, detection, and reporting.
def analyze_failed_logs(file_path, year, threshold=3, time_window=60):
    try:
        with open(file_path, "r", encoding="utf-8") as log_file:
            # Parse the file line by line without loading all raw logs into memory.
            failed_ips, valid_count, invalid_count, skipped_count = parse_failed_logs(log_file, year)

    except FileNotFoundError:
        print("Error: Log file is not found!")
        return

    except PermissionError:
        print("Error: Permission denied!")
        return

    alerts = detect_brute_force(failed_ips, threshold, time_window)

    print_report(failed_ips, valid_count, invalid_count, skipped_count, alerts)


# Group valid failed login timestamps by normalized source IP.
def parse_failed_logs(logs, year):
    failed_ips = {}
    valid_count = 0
    invalid_count = 0
    skipped_count = 0

    for log in logs:
        # Ignore entries unrelated to failed password authentication.
        if "Failed password" not in log:
            skipped_count += 1
            continue

        # Extract the source address from the SSH log entry.
        match = re.search(r"from (\S+) port", log)

        if match:
            ip = match.group(1)
            raw_time = log[:15]

            try:
                # Validate the IP and normalize its representation.
                address = ipaddress.ip_address(ip)
                ip = str(address)

                # Traditional syslog timestamps do not include a year.
                timestamp = datetime.strptime(
                    f"{year} {raw_time}", "%Y %b %d %H:%M:%S"
                )

                valid_count += 1

            except ValueError:
                # Skip malformed IP addresses or timestamps.
                invalid_count += 1
                continue

            if ip not in failed_ips:
                failed_ips[ip] = []

            failed_ips[ip].append(timestamp)

        else:
            # A failed login without a source address is malformed.
            invalid_count += 1

    return failed_ips, valid_count, invalid_count, skipped_count


# Detect the first qualifying burst of failed logins for each IP.
def detect_brute_force(failed_ips, threshold=3, time_window=60):
    # Reject invalid detection settings before analyzing any IPs.
    if threshold < 1:
        raise ValueError("Threshold must be at least 1.")

    if time_window < 0:
        raise ValueError("Time window cannot be negative.")

    alerts = []

    for ip, timestamps in failed_ips.items():

        # Sort a copy to preserve the original timestamp list.
        timestamps = sorted(timestamps)

        # Skip IPs that have not reached the minimum attempt count.
        if len(timestamps) < threshold:
            continue

        # Slide a window of exactly threshold consecutive attempts.
        for i in range(len(timestamps) - threshold + 1):
            first_attempt = timestamps[i]
            last_attempt = timestamps[i + threshold - 1]

            seconds = (last_attempt - first_attempt).total_seconds()

            # Include attempts that fall exactly on the time boundary.
            if seconds <= time_window:
                alert = {
                    "source_ip": ip,
                    "failed_attempts": threshold,
                    "first_attempt": first_attempt,
                    "last_attempt": last_attempt,
                    "time_difference": seconds
                }

                alerts.append(alert)

                # Report only the first qualifying window per IP.
                break

    return alerts


# Display parsing statistics and potential brute-force alerts.
def print_report(failed_ips, valid_count, invalid_count, skipped_count, alerts):
    print("=== SSH Failed Login Analysis ===\n")

    # Display each source IP and its attempts in chronological order.
    for ip, timestamps in failed_ips.items():
        print("IP:", ip)
        print("Failed attempts:", len(timestamps))
        for timestamp in sorted(timestamps):
            print(timestamp)

        print()

    print("=== Summary ===")
    print("Total log entries:", valid_count + invalid_count + skipped_count)
    print("Valid failed login entries:", valid_count)
    print("Invalid entries:", invalid_count)
    print("Skipped entries:", skipped_count)

    print("\n=== Brute-force Detection ===\n")

    if not alerts:
        print("No potential brute-force attacks detected.")
    else:
        for alert in alerts:
            print("[ALERT] Potential SSH brute-force attack")
            print("Source IP:", alert["source_ip"])
            print("Failed attempts:", alert["failed_attempts"])
            print("First attempt:", alert["first_attempt"])
            print("Last attempt:", alert["last_attempt"])
            print("Time difference:", alert["time_difference"], "seconds")
            print()

    print("Total alerts:", len(alerts))

# Allow standalone execution without running on import.
if __name__ == "__main__":
    analyze_failed_logs(
        file_path="sample_data/auth.log",
        year=2026,
        threshold=3,
        time_window=60
    )
