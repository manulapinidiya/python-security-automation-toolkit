import re
import ipaddress
from urllib.parse import urlsplit

# Match email candidates without capturing parts of larger tokens.
EMAIL_PATTERN = (
    r"(?<![A-Za-z0-9._%+@-])"
    r"[A-Za-z0-9._%+-]+"
    r"@"
    r"[A-Za-z0-9._@-]+"
    r"\.[A-Za-z]{2,}"
    r"(?![A-Za-z0-9_%+@-]|\.[A-Za-z0-9_.@-])"
)

# Match HTTP and HTTPS URL candidates.
URL_PATTERN = r"""https?://[^\s<>"']+"""

# Match domain candidates while avoiding partial matches.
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

    # Run all extractors and combine their results.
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
    # Extract email candidates.
    email_matches = re.findall(EMAIL_PATTERN, content)

    valid_emails = []
    invalid_emails = []

    # Validate emails and lowercase only the domain part.
    for email in email_matches:
        if is_valid_email(email):
            local_part, domain = email.split("@")
            normalized_email = f"{local_part}@{domain.lower()}"
            valid_emails.append(normalized_email)
        
        else:
            invalid_emails.append(email)

    # Remove duplicate valid emails.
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
    # Extract URL candidates regardless of scheme case.
    url_matches = re.findall(URL_PATTERN, content, flags=re.IGNORECASE)

    valid_urls = []
    invalid_urls = []

    # Clean trailing punctuation before validating each URL.
    for url in url_matches:
        cleaned_url = clean_url(url)

        if is_valid_url(cleaned_url):
            valid_urls.append(cleaned_url)

        else:
            invalid_urls.append(url)

    # Remove duplicate valid URLs.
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
    # Mask URLs and emails to avoid extracting overlapping domain matches.
    masked_content = mask_urls_and_emails(content)

    standalone_domains = []
    filtered_domains = []

    # Find standalone domain candidates.
    for match in re.finditer(DOMAIN_PATTERN, masked_content):
        candidate = match.group()

        # Get the text before the candidate on the same line.
        line_start = masked_content.rfind("\n", 0, match.start()) + 1

        context = masked_content[line_start:match.start()]

        # Filter likely filenames using their extension and context.
        if is_likely_filename(candidate, context):
            filtered_domains.append(candidate)

        else:
            standalone_domains.append(candidate)

    # Recover domains from valid URLs and emails.
    recovered_matches = recover_domains(content)

    all_matches = recovered_matches + standalone_domains

    valid_domains = []
    invalid_domains = []

    # Validate and normalize standalone and recovered domains.
    for domain in all_matches:
        if is_valid_domain(domain):
            normalized = domain.lower()
            valid_domains.append(normalized)
        
        else:
            invalid_domains.append(domain)

    # Remove duplicate valid domains.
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
    # Check the overall domain length.
    if not domain or len(domain) > 253:
        return False

    labels = domain.split(".")

    if len(labels) < 2:
        return False

    pattern = r"[A-Za-z0-9-]+"
    
    # Check each label for length, allowed characters and hyphen placement.
    for label in labels:
        if not (1 <= len(label) <= 63):
            return False

        if not re.fullmatch(pattern, label):
            return False

        if label.startswith("-") or label.endswith("-"):
            return False

    # Require an alphabetic top-level domain of at least two characters.
    tld = labels[-1]

    if not re.fullmatch(r"[A-Za-z]{2,}", tld):
        return False

    return True


def is_valid_email(email):
    # Check the email length and number of @ symbols.
    if not email or len(email) > 254:
        return False

    if email.count("@") != 1:
        return False

    local_part, domain = email.split("@")

    # Validate the local part length, characters and dot placement.
    if not 1 <= len(local_part) <= 64:
        return False

    pattern = r"[A-Za-z0-9._%+-]+"

    if not re.fullmatch(pattern, local_part):
        return False

    if local_part.startswith(".") or local_part.endswith("."):
        return False

    if ".." in local_part:
        return False

    # Reuse the domain validator for the email domain.
    if not is_valid_domain(domain):
        return False

    return True


def is_valid_url(url):
    if not url:
        return False

    if re.search(r"\s", url):
        return False

    try:
        # Parse the URL to check its scheme, hostname and port.
        parsed = urlsplit(url)

        if parsed.scheme not in ("http", "https"):
            return False

        if not parsed.hostname:
            return False

        if parsed.port is not None and not (1 <= parsed.port <= 65535):
            return False

        # Accept a valid IP address or domain as the hostname.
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

    # Remove trailing punctuation and unmatched closing brackets.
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
    # Mask URLs first, then emails, to avoid matching their internal parts.
    masked_url = re.sub(URL_PATTERN, " ", content, flags=re.IGNORECASE)

    masked_email = re.sub(EMAIL_PATTERN, " ", masked_url)

    return masked_email


def recover_domains(content):
    recovered_domains = []

    # Recover valid domain names from URL hostnames.
    url_matches = re.findall(URL_PATTERN, content, flags=re.IGNORECASE)

    for url in url_matches:
        cleaned_url = clean_url(url)

        if is_valid_url(cleaned_url):
            hostname = urlsplit(cleaned_url).hostname

            if is_valid_domain(hostname):
                recovered_domains.append(hostname.lower())

    # Ignore emails embedded in URL candidates when recovering domains.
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

    # Check whether the candidate ends with a known file extension.
    extension = candidate.rsplit(".", 1)[-1].lower()

    if extension not in file_extensions:
        return False

    # Require filename-related context before filtering the candidate.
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

    # Show invalid indicators only when the category tracks them.
    if "invalid_indicators" in data:
        print("\nInvalid indicators:")

        if data["invalid_indicators"]:
            for invalid_indicator in data["invalid_indicators"]:
                print(invalid_indicator)
        else:
            print("None")

    # Show filtered indicators only when the category tracks them.
    if "filtered_indicators" in data:
        print("\nFiltered indicators:")

        if data["filtered_indicators"]:
            for filtered_indicator in data["filtered_indicators"]:
                print(filtered_indicator)
        else:
            print("None")

    # Include duplicate occurrences in the total valid count.
    valid_count = data["unique_count"] + data["duplicate_count"]

    # Support different count keys and categories without invalid matches.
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


if __name__ == "__main__":
    analyze_ioc(
        file_path="sample_data/sample_iocs.txt"
    )