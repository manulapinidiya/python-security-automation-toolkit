import re
import ipaddress
from urllib.parse import urlsplit
import json
import csv

# Lookarounds prevent partial matches inside larger email-like tokens.
EMAIL_PATTERN = (
    r"(?<![A-Za-z0-9._%+@-])"
    r"[A-Za-z0-9._%+-]+"
    r"@"
    r"[A-Za-z0-9._@-]+"
    r"\.[A-Za-z]{2,}"
    r"(?![A-Za-z0-9_%+@-]|\.[A-Za-z0-9_.@-])"
)

URL_PATTERN = r"""https?://[^\s<>"']+"""

# Lookarounds avoid matching fragments of larger domain-like tokens.
DOMAIN_PATTERN = (
    r"(?<![A-Za-z0-9_.@-])"
    r"[A-Za-z0-9_-][A-Za-z0-9_.-]*"
    r"\.[A-Za-z]{2,}"
    r"(?![A-Za-z0-9_@-]|\.[A-Za-z0-9_.-])"
)

def extract_ipv4(content):
    valid_ips = []
    invalid_ips = []

    ipv4_pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"

    ipv4_matches = re.findall(ipv4_pattern, content)

    # The regex also matches invalid addresses, so validate each candidate.
    for match in ipv4_matches:
        try:
            ipaddress.IPv4Address(match)
            valid_ips.append(match)

        except ValueError:
            invalid_ips.append(match)

    unique_valid_ips = set(valid_ips)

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
    # Normalize hex case before deduplication.
    matches = [m.lower() for m in re.findall(pattern, content)]

    unique_matches = set(matches)

    return {
        "indicators": sorted(unique_matches),
        "total_matches": len(matches),
        "unique_count": len(unique_matches),
        "duplicate_count": len(matches) - len(unique_matches)
    }


def print_report(results):
    print("========== IOC EXTRACTION REPORT ==========")

    labels = {
        "ipv4": "IPv4",
        "md5": "MD5",
        "sha1": "SHA-1",
        "sha256": "SHA-256",
        "emails": "Email",
        "urls": "URL",
        "domains": "Domain",
    }

    total_unique = 0

    for category, label in labels.items():
        data = results[category]
        print_category_report(label, data)

        total_unique += data["unique_count"]

    print("\n========== EXTRACTION SUMMARY ==========\n")
    print("IOC categories analyzed:", len(labels))
    print("Total unique indicators across categories:", total_unique)


def analyze_ioc(file_path):
    try:
        with open(file_path, "r", encoding="utf-8") as ioc_file:
            content = ioc_file.read()
    
    except FileNotFoundError:
        print("[!] Analysis failed: IOC input file not found.")
        return None

    except PermissionError:
        print("[!] Analysis failed: Permission denied.")
        return None

    except OSError as error:
        print(f"[!] Analysis failed: {error}")
        return None

    except UnicodeDecodeError:
        print("[!] Analysis failed: Unable to decode input file as UTF-8.")
        return None

    md5_pattern = r"\b[a-fA-F0-9]{32}\b"
    sha1_pattern = r"\b[a-fA-F0-9]{40}\b"
    sha256_pattern = r"\b[a-fA-F0-9]{64}\b"

    results = {
        "ipv4": extract_ipv4(content),
        "md5": extract_hashes(content, md5_pattern),
        "sha1": extract_hashes(content, sha1_pattern),
        "sha256": extract_hashes(content, sha256_pattern),
        "emails": extract_emails(content),
        "urls": extract_urls(content),
        "domains": extract_domains(content)
    }

    print_report(results)

    return results


def extract_emails(content):
    email_matches = re.findall(EMAIL_PATTERN, content)

    valid_emails = []
    invalid_emails = []

    # Preserve local-part case; only the email domain is case-insensitive.
    for email in email_matches:
        if is_valid_email(email):
            local_part, domain = email.split("@")
            normalized_email = f"{local_part}@{domain.lower()}"
            valid_emails.append(normalized_email)
        
        else:
            invalid_emails.append(email)

    unique_emails = set(valid_emails)

    return {
        "indicators": sorted(unique_emails),
        "invalid_indicators": sorted(invalid_emails),
        "total_matches": len(email_matches),
        "unique_count": len(unique_emails),
        "invalid_count": len(invalid_emails),
        "duplicate_count": len(valid_emails) - len(unique_emails)
    }


def extract_urls(content):
    url_matches = re.findall(URL_PATTERN, content, flags=re.IGNORECASE)

    valid_urls = []
    invalid_urls = []

    # Clean punctuation before validation and deduplication.
    for url in url_matches:
        cleaned_url = clean_url(url)

        if is_valid_url(cleaned_url):
            valid_urls.append(cleaned_url)

        else:
            invalid_urls.append(url)

    unique_urls = set(valid_urls)

    return {
        "indicators": sorted(unique_urls),
        "invalid_indicators": sorted(invalid_urls),
        "total_matches": len(url_matches),
        "unique_count": len(unique_urls),
        "invalid_count": len(invalid_urls),
        "duplicate_count": len(valid_urls) - len(unique_urls)
    }


def extract_domains(content):
    # Mask URLs and emails so their domains are not counted twice.
    masked_content = mask_urls_and_emails(content)

    standalone_domains = []
    filtered_domains = []

    for match in re.finditer(DOMAIN_PATTERN, masked_content):
        candidate = match.group()

        # Use the current line to identify filename-related context.
        line_start = masked_content.rfind("\n", 0, match.start()) + 1

        context = masked_content[line_start:match.start()]

        if is_likely_filename(candidate, context):
            filtered_domains.append(candidate)

        else:
            standalone_domains.append(candidate)

    # Recover domains from valid URLs and emails after masking.
    recovered_matches = recover_domains(content)

    all_matches = recovered_matches + standalone_domains

    valid_domains = []
    invalid_domains = []

    for domain in all_matches:
        if is_valid_domain(domain):
            normalized = domain.lower()
            valid_domains.append(normalized)
        
        else:
            invalid_domains.append(domain)

    unique_domains = set(valid_domains)

    return {
        "indicators": sorted(unique_domains),
        "invalid_indicators": sorted(invalid_domains),
        "filtered_indicators": sorted(filtered_domains),
        "total_matches": len(all_matches) + len(filtered_domains),
        "unique_count": len(unique_domains),
        "invalid_count": len(invalid_domains),
        "filtered_count": len(filtered_domains),
        "duplicate_count": len(valid_domains) - len(unique_domains)
    }


def is_valid_domain(domain):
    if not domain or len(domain) > 253:
        return False

    labels = domain.split(".")

    if len(labels) < 2:
        return False

    pattern = r"[A-Za-z0-9-]+"
    
    for label in labels:
        if not (1 <= len(label) <= 63):
            return False

        if not re.fullmatch(pattern, label):
            return False

        if label.startswith("-") or label.endswith("-"):
            return False

    # This extractor only supports alphabetic TLDs of at least two characters.
    tld = labels[-1]

    if not re.fullmatch(r"[A-Za-z]{2,}", tld):
        return False

    return True


def is_valid_email(email):
    if not email or len(email) > 254:
        return False

    if email.count("@") != 1:
        return False

    local_part, domain = email.split("@")

    if not 1 <= len(local_part) <= 64:
        return False

    pattern = r"[A-Za-z0-9._%+-]+"

    if not re.fullmatch(pattern, local_part):
        return False

    if local_part.startswith(".") or local_part.endswith("."):
        return False

    if ".." in local_part:
        return False

    if not is_valid_domain(domain):
        return False

    return True


def is_valid_url(url):
    if not url:
        return False

    if re.search(r"\s", url):
        return False

    try:
        parsed = urlsplit(url)

        if parsed.scheme not in ("http", "https"):
            return False

        if not parsed.hostname:
            return False

        if parsed.port is not None and not (1 <= parsed.port <= 65535):
            return False

        # Allow IP-based URLs as well as domain-based URLs.
        try:
            ipaddress.ip_address(parsed.hostname)

        except ValueError:
            if not is_valid_domain(parsed.hostname):
                return False

    except ValueError:
        return False

    return True


def clean_url(url):
    brackets = {
        ")": "(",
        "]": "[",
        "}": "{"
    }

    # Strip trailing punctuation but keep balanced brackets, including IPv6 brackets.
    while url:
        last_char = url[-1]

        if last_char in ".,;":
            url = url[:-1]

        elif last_char in brackets:
            opening = brackets[last_char]

            if url.count(last_char) > url.count(opening):
                url = url[:-1]
            
            else:
                break

        else:
            break

    return url


def mask_urls_and_emails(content):
    # Mask URLs first to avoid matching email-like text inside them.
    masked_url = re.sub(URL_PATTERN, " ", content, flags=re.IGNORECASE)

    masked_email = re.sub(EMAIL_PATTERN, " ", masked_url)

    return masked_email


def recover_domains(content):
    recovered_domains = []

    url_matches = re.findall(URL_PATTERN, content, flags=re.IGNORECASE)

    for url in url_matches:
        cleaned_url = clean_url(url)

        if is_valid_url(cleaned_url):
            hostname = urlsplit(cleaned_url).hostname

            if is_valid_domain(hostname):
                recovered_domains.append(hostname.lower())

    # Ignore email-like text inside URLs when recovering domains.
    masked_url = re.sub(URL_PATTERN, " ", content, flags=re.IGNORECASE)

    email_matches = re.findall(EMAIL_PATTERN, masked_url)

    for email in email_matches:

        if is_valid_email(email):
            _, domain = email.split("@")

            recovered_domains.append(domain.lower())

    return recovered_domains


def is_likely_filename(candidate, context):
    file_extensions = {
        "exe", "dll", "pdf", "docx", "xlsx",
        "zip", "rar", "txt", "png", "jpg",
        "ps1", "bat", "sh", "py", "msi"
    }

    extension = candidate.rsplit(".", 1)[-1].lower()

    if extension not in file_extensions:
        return False

    # An extension alone is not enough: archive.zip could be a real domain.
    context_pattern = r"\b(?:filename|file|attachment)[ \t]*:[ \t]*$"

    return bool(re.search(context_pattern, context, re.IGNORECASE))


def print_category_report(label, data):
    print(f"\n=== {label} Extraction ===\n")

    print("Valid indicators:")

    if data["indicators"]:
        for indicator in data["indicators"]:
            print(indicator)
    else:
        print("None")

    if "invalid_indicators" in data:
        print("\nInvalid indicators:")

        if data["invalid_indicators"]:
            for invalid_indicator in data["invalid_indicators"]:
                print(invalid_indicator)
        else:
            print("None")

    if "filtered_indicators" in data:
        print("\nFiltered indicators:")

        if data["filtered_indicators"]:
            for filtered_indicator in data["filtered_indicators"]:
                print(filtered_indicator)
        else:
            print("None")

    valid_count = data["unique_count"] + data["duplicate_count"]

    # IPv4 uses invalid_matches; other categories may omit invalid counts.
    invalid_count = data.get(
        "invalid_count", data.get("invalid_matches", 0)
    )

    filtered_count = data.get("filtered_count", 0)

    print("\nTotal matches:", data["total_matches"])
    print("Valid matches:", valid_count)
    print("Unique indicators:", data["unique_count"])
    print("Duplicate matches:", data["duplicate_count"])

    if "invalid_indicators" in data:
        print("Invalid matches:", invalid_count)

    if "filtered_indicators" in data:
        print("Filtered matches:", filtered_count)


def export_json(results, output_path):
    try:
        with open(output_path, "w", encoding="utf-8") as file:
            json.dump(results, file, indent=4)

        print(f"[+] IOC results exported to {output_path}")
        return True

    except FileNotFoundError:
        print("[!] Export failed: Destination directory does not exist.")
    
    except PermissionError:
        print("[!] Export failed: Insufficient write permissions.")

    except OSError as error:
        print(f"[!] Export failed: {error}")

    except (TypeError, ValueError) as error:
        print(f"[!] Export failed: {error}")

    return False


def export_csv(results, output_path):
    try:
        with open(output_path, "w", encoding="utf-8", newline="") as file:
            writer = csv.writer(file)

            writer.writerow(["ioc_type", "indicator"])

            for ioc_type, data in results.items():
                for indicator in data["indicators"]:
                    writer.writerow([ioc_type, indicator])

        print(f"[+] IOC results exported to {output_path}")
        return True

    except FileNotFoundError:
        print("[!] Export failed: Destination directory does not exist.")

    except PermissionError:
        print("[!] Export failed: Insufficient write permissions.")

    except OSError as error:
        print(f"[!] Export failed: {error}")

    return False


if __name__ == "__main__":
    analyze_ioc(
        file_path="sample_data/sample_iocs.txt"
    )