import re
import ipaddress

def extract_ipv4(content):
    valid_ips = []
    invalid_ips = []

    ipv4_pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"

    # Extract IPv4 matches
    ipv4_matches = re.findall(ipv4_pattern, content)

    # Validate matches
    for match in ipv4_matches:
        try:
            ipaddress.IPv4Address(match)
            valid_ips.append(match)

        except ValueError:
            invalid_ips.append(match)

    # Remove duplicates
    unique_valid_ips = set(valid_ips)

    # Return the IPv4 results dictionary
    return {
        "indicators": sorted(unique_valid_ips),
        "invalid_indicators": invalid_ips,
        "total_matches": len(ipv4_matches),
        "valid_matches": len(valid_ips),
        "invalid_matches": len(invalid_ips),
        "unique_count": len(unique_valid_ips),
        "duplicate_count": len(valid_ips) - len(unique_valid_ips)
    }


def extract_hashes(content, pattern):
    # Extract matching hashes and normalize to lowercase
    matches = [m.lower() for m in re.findall(pattern, content)]

    # Remove duplicates
    unique_matches = set(matches)

    # Return the results dictionary
    return {
        "indicators": sorted(unique_matches),
        "total_matches": len(matches),
        "unique_count": len(unique_matches),
        "duplicate_count": len(matches) - len(unique_matches)
    }


def print_report(results):
    ipv4_data = results["ipv4"]

    # Print IPv4 results
    print("=== IPv4 Extraction ===\n")
    print("Unique valid IP addresses:")
    for ip in ipv4_data["indicators"]:
        print(ip)

    print("\nInvalid IP addresses:")
    for ip in ipv4_data["invalid_indicators"]:
        print(ip)

    print("\nTotal IP matches:", ipv4_data["total_matches"])
    print("Valid IP matches:", ipv4_data["valid_matches"])
    print("Invalid IP matches:", ipv4_data["invalid_matches"])
    print("Unique valid IPs:", ipv4_data["unique_count"])
    print("Duplicate valid IP matches:", ipv4_data["duplicate_count"])

    labels = {
        "md5": "MD5",
        "sha1": "SHA-1",
        "sha256": "SHA-256"
    }

    # Loop through hash categories
    for category in ["md5", "sha1", "sha256"]:
        data = results[category]
        label = labels[category]

        # Print hash results
        print(f"\n=== {label} Extraction ===\n")

        print(f"Unique {label} hashes:")
        for h in data["indicators"]:
            print(h)

        print(f"\nTotal {label} matches:", data["total_matches"])
        print(f"Unique {label} hashes:", data["unique_count"])
        print(f"Duplicate {label} matches:", data["duplicate_count"])


def analyze_ioc(file_path):
    # Read the file
    with open(file_path, "r", encoding="utf-8") as ioc_file:
        content = ioc_file.read()

    # Define the hash regex patterns
    md5_pattern = r"\b[a-fA-F0-9]{32}\b"
    sha1_pattern = r"\b[a-fA-F0-9]{40}\b"
    sha256_pattern = r"\b[a-fA-F0-9]{64}\b"

    results = {
        "ipv4": extract_ipv4(content),
        "md5": extract_hashes(content, md5_pattern),
        "sha1": extract_hashes(content, sha1_pattern),
        "sha256": extract_hashes(content, sha256_pattern)
    }

    print_report(results)

    return results


if __name__ == "__main__":
    analyze_ioc(
        file_path="sample_data/sample_iocs.txt"
    )