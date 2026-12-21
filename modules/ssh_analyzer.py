import re

def analyze_failed_logs(file_path, threshold=3):
    failed_count = 0
    failed_ips = {}
    
    with open(file_path, "r", encoding="utf-8") as log_file:
        for line in log_file:
            if "Failed password" in line:
                failed_count += 1
                match = re.search(r"from (\S+) port", line)
                if match:
                    ip = match.group(1)
                    failed_ips[ip] = failed_ips.get(ip, 0) + 1

    print("=== SSH Failed Login Analysis ===\n")
    for ip, count in failed_ips.items():
        print(f"{ip}: {count} failed attempts")
        
    print(f"\nTotal failed login attempts: {failed_count}")

    print("\n=== Potential Brute-Force Attacks ===\n")

    print(f"Detection threshold: {threshold} attempts\n")

    attack_detected = False
    for ip, count in failed_ips.items():
        if count >= threshold:
            print(f"[ALERT] {ip} - {count} failed attempts")
            attack_detected = True

    if not attack_detected:
            print("No potential brute-force attacks detected.")
    
if __name__ == "__main__":
    analyze_failed_logs("samples/auth.log")