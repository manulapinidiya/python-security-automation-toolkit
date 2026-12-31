import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from io import StringIO
from contextlib import redirect_stdout

from modules.ioc_extractor import (
    extract_ipv4,
    extract_hashes,
    extract_emails,
    extract_urls,
    clean_url,
    extract_domains,
    is_valid_domain,
    is_valid_email,
    is_valid_url,
    mask_urls_and_emails,
    recover_domains,
    is_likely_filename,
    analyze_ioc,
    print_category_report
)


# Unit tests for IOC Extractor.
class TestIOCExtractor(unittest.TestCase):
    # ─────────────────────────────────────────────────────
    # Email Extraction test cases
    # ─────────────────────────────────────────────────────
    def test_valid_email_extraction(self):
        content = "Suspicious sender: admin@example.com"

        result = extract_emails(content)

        self.assertEqual(
            result["indicators"],
            ["admin@example.com"]
        )

        self.assertEqual(result["total_matches"], 1)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])


    def test_multiple_emails(self):
        content = """
        admin@example.com
        analyst@example.org
        security@example.net
        """

        result = extract_emails(content)

        self.assertEqual(
            result["indicators"],
            [
                "admin@example.com",
                "analyst@example.org",
                "security@example.net"
            ]
        )

        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["unique_count"], 3)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])


    def test_duplicate_emails(self):
        # Repeated occurrences should count as duplicates, not unique indicators.
        content = """
        admin@example.com
        admin@example.com
        admin@example.com
        """

        result = extract_emails(content)
        
        self.assertEqual(
            result["indicators"],
            ["admin@example.com"]
        )

        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 2)
        self.assertEqual(result["invalid_indicators"], [])


    def test_email_domain_normalization(self):
        # Normalize the domain before removing duplicates.
        content = """
            Admin@EXAMPLE.COM
            Admin@Example.Com
            Admin@example.com
            """

        result = extract_emails(content)

        self.assertEqual(
            result["indicators"],
            ["Admin@example.com"]
        )

        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 2)
        self.assertEqual(result["invalid_indicators"], [])


    def test_email_local_part_case(self):
        # Preserve local-part capitalization when removing duplicates.
        content = """
        Admin@EXAMPLE.COM
        Admin@example.com
        admin@example.com
        """

        result = extract_emails(content)

        self.assertEqual(
            result["indicators"],
            [
                "Admin@example.com",
                "admin@example.com"
            ]
        )

        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["unique_count"], 2)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 1)
        self.assertEqual(result["invalid_indicators"], [])


    def test_invalid_emails(self):
        # Reject malformed candidates without extracting valid-looking substrings.
        content = """
        admin@@example.com
        admin@other@example.com
        admin@bad_domain.com
        john..doe@example.com
        """

        result = extract_emails(content)
        
        self.assertEqual(
            result["indicators"], [])

        self.assertEqual(result["total_matches"], 4)
        self.assertEqual(result["unique_count"], 0)
        self.assertEqual(result["invalid_count"], 4)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], 
                        [
                            "admin@@example.com",
                            "admin@bad_domain.com",
                            "admin@other@example.com",
                            "john..doe@example.com"
                        ])


    def test_email_regex_boundaries(self):
        # Ignore trailing punctuation and avoid partial matches in malformed tokens.
        content = """
        Contact: analyst@example.net.
        Invalid: admin@example.com123
        """

        result = extract_emails(content)
                
        self.assertEqual(
            result["indicators"],
            ["analyst@example.net"]
        )

        self.assertEqual(result["total_matches"], 1)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])


    def test_empty_email_input(self):
        content = ""

        result = extract_emails(content)
                        
        self.assertEqual(
            result["indicators"], [])

        self.assertEqual(result["total_matches"], 0)
        self.assertEqual(result["unique_count"], 0)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])


    # ─────────────────────────────────────────────────────
    # URL extraction test cases
    # ─────────────────────────────────────────────────────
    def test_valid_url_extraction(self):
        content = "Visit https://example.com/login"

        result = extract_urls(content)

        self.assertEqual(
            result["indicators"],
            ["https://example.com/login"]
        )

        self.assertEqual(result["total_matches"], 1)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])


    def test_multiple_urls(self):
        # Match HTTP and HTTPS schemes regardless of capitalization.
        content = """
        http://example.org/file
        https://example.com/login
        HTTPS://EXAMPLE.NET
        """

        result = extract_urls(content)
        
        self.assertEqual(
            result["indicators"],
            [
                "HTTPS://EXAMPLE.NET",
                "http://example.org/file",
                "https://example.com/login"
            ]
        )

        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["unique_count"], 3)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])


    def test_duplicate_urls(self):
        # Remove trailing punctuation before checking for duplicates.
        content = """
        https://example.com/login
        https://example.com/login.
        (https://example.com/login),
        """

        result = extract_urls(content)
        
        self.assertEqual(
            result["indicators"],
            ["https://example.com/login"]
        )

        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 2)
        self.assertEqual(result["invalid_indicators"], [])


    def test_url_case_preservation(self):
        # Preserve capitalization in URL paths and query values.
        content = """
        https://example.com/Login
        https://example.com/login
        https://example.com/?user=Admin
        https://example.com/?user=admin
        """

        result = extract_urls(content)
        
        self.assertEqual(
            result["indicators"],
            [
                "https://example.com/?user=Admin",
                "https://example.com/?user=admin",
                "https://example.com/Login",
                "https://example.com/login"
            ]
        )

        self.assertEqual(result["total_matches"], 4)
        self.assertEqual(result["unique_count"], 4)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])


    def test_ip_based_urls(self):
        # Accept IP-based hosts and preserve required IPv6 brackets.
        content = """
        http://192.168.56.20:8080/login
        http://[2001:db8::1]
        (http://[2001:db8::1])
        """

        result = extract_urls(content)
        
        self.assertEqual(
            result["indicators"],
            [
                "http://192.168.56.20:8080/login",
                "http://[2001:db8::1]"
            ]
        )

        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["unique_count"], 2)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 1)
        self.assertEqual(result["invalid_indicators"], [])


    def test_invalid_urls(self):
        # Reject malformed hosts and invalid port values.
        content = """
        https://!!!
        https://-example.com
        https://example.com:99999
        https://example.com:abc
        https://example.com:0
        """

        result = extract_urls(content)
        
        self.assertEqual(result["indicators"], [])

        self.assertEqual(result["total_matches"], 5)
        self.assertEqual(result["unique_count"], 0)
        self.assertEqual(result["invalid_count"], 5)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], 
                        [
                            "https://!!!",
                            "https://-example.com",
                            "https://example.com:0",
                            "https://example.com:99999",
                            "https://example.com:abc"
                        ])

    
    def test_unsupported_url_schemes(self):
        # Unsupported schemes are ignored rather than counted as invalid matches.
        content = """
        ftp://example.com/file
        example.com
        """

        result = extract_urls(content)
        
        self.assertEqual(result["indicators"], [])

        self.assertEqual(result["total_matches"], 0)
        self.assertEqual(result["unique_count"], 0)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])


    def test_empty_url_input(self):
        content = ""

        result = extract_urls(content)
                
        self.assertEqual(result["indicators"], [])

        self.assertEqual(result["total_matches"], 0)
        self.assertEqual(result["unique_count"], 0)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])


    def test_clean_url(self):
        # Check punctuation removal while preserving meaningful URL characters.
        test_cases = [
            ("https://example.com/login).", "https://example.com/login"),
            ("http://[2001:db8::1]", "http://[2001:db8::1]"),
            ("http://[2001:db8::1]]", "http://[2001:db8::1]"),
            ("https://example.com/file(1)", "https://example.com/file(1)"),
            ("https://example.com/?q=admin!", "https://example.com/?q=admin!"),
            ("https://example.com/search?", "https://example.com/search?"),
            ("", "")
        ]

        # Run each cleaning case as a separate subtest.
        for original, expected in test_cases:
            with self.subTest(original=original):
                self.assertEqual(clean_url(original), expected)


    # ─────────────────────────────────────────────────────
    # Domain extraction test cases
    # ─────────────────────────────────────────────────────
    def test_valid_domain_extraction(self):
        content = "C2 domain: malware.example"

        result = extract_domains(content)

        self.assertEqual(
            result["indicators"],
            ["malware.example"]
        )

        self.assertEqual(result["total_matches"], 1)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(result["filtered_indicators"], [])
        self.assertEqual(result["filtered_count"], 0)


    def test_multiple_domains(self):
        content = """
        example.com
        login.example.org
        c2.server.example
        """

        result = extract_domains(content)

        self.assertEqual(
            result["indicators"],
            [
                "c2.server.example",
                "example.com",
                "login.example.org"
            ]
        )

        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["unique_count"], 3)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(result["filtered_indicators"], [])
        self.assertEqual(result["filtered_count"], 0)


    def test_duplicate_domains(self):
        content = """
        malware.example
        malware.example
        malware.example
        """

        result = extract_domains(content)

        self.assertEqual(
            result["indicators"],
            ["malware.example"]
        )

        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 2)
        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(result["filtered_indicators"], [])
        self.assertEqual(result["filtered_count"], 0)


    def test_domain_normalization(self):
        # Normalize domain capitalization before removing duplicates.
        content = """
        malware.example
        MALWARE.EXAMPLE
        Malware.Example
        """

        result = extract_domains(content)

        self.assertEqual(
            result["indicators"],
            ["malware.example"]
        )

        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 2)
        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(result["filtered_indicators"], [])
        self.assertEqual(result["filtered_count"], 0)


    def test_invalid_domains(self):
        # Reject invalid label characters, empty labels and misplaced hyphens.
        content = """
        -bad.example
        bad..example
        bad_example.com
        server-.example
        """

        result = extract_domains(content)

        self.assertEqual(
            result["indicators"], [])

        self.assertEqual(result["total_matches"], 4)
        self.assertEqual(result["unique_count"], 0)
        self.assertEqual(result["invalid_count"], 4)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], 
                        [
                            "-bad.example",
                            "bad..example",
                            "bad_example.com",
                            "server-.example"
                        ])
        self.assertEqual(result["filtered_indicators"], [])
        self.assertEqual(result["filtered_count"], 0)


    def test_domain_regex_boundaries(self):
        # Avoid partial domain matches and exclude numeric IP addresses.
        content = """
        Contact: example.com.
        Invalid: example.com123
        IP: 192.168.56.20
        """

        result = extract_domains(content)

        self.assertEqual(
            result["indicators"],
            ["example.com"]
        )

        self.assertEqual(result["total_matches"], 1)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(result["filtered_indicators"], [])
        self.assertEqual(result["filtered_count"], 0)


    def test_mixed_domain_candidates(self):
        # Count invalid candidates separately from duplicate valid domains.
        content = """
        example.com
        -bad.example
        EXAMPLE.COM
        """

        result = extract_domains(content)

        self.assertEqual(
            result["indicators"],
            ["example.com"]
        )

        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["invalid_count"], 1)
        self.assertEqual(result["duplicate_count"], 1)
        self.assertEqual(result["invalid_indicators"], ["-bad.example"])
        self.assertEqual(result["filtered_indicators"], [])
        self.assertEqual(result["filtered_count"], 0)


    def test_ip_address_exclusion(self):
        # Do not treat valid or invalid IPv4 addresses as domains.
        content = """
        192.168.56.20
        999.999.999.999
        """

        result = extract_domains(content)

        self.assertEqual(
            result["indicators"], [])

        self.assertEqual(result["total_matches"], 0)
        self.assertEqual(result["unique_count"], 0)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(result["filtered_indicators"], [])
        self.assertEqual(result["filtered_count"], 0)


    def test_empty_domain_input(self):
        content = ""

        result = extract_domains(content)

        self.assertEqual(
            result["indicators"], [])

        self.assertEqual(result["total_matches"], 0)
        self.assertEqual(result["unique_count"], 0)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(result["filtered_indicators"], [])
        self.assertEqual(result["filtered_count"], 0)


    # ─────────────────────────────────────────────────────
    # IPv4 extraction test cases
    # ─────────────────────────────────────────────────────
    def test_valid_ipv4_extraction(self):
        content = "192.168.56.20 203.0.113.45"

        result = extract_ipv4(content)

        self.assertEqual(
            result["indicators"],
            ["192.168.56.20", "203.0.113.45"]
        )

        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(result["total_matches"], 2)
        self.assertEqual(result["valid_matches"], 2)
        self.assertEqual(result["invalid_matches"], 0)
        self.assertEqual(result["unique_count"], 2)
        self.assertEqual(result["duplicate_count"], 0)


    def test_mixed_ipv4_candidates(self):
        # Count invalid addresses separately from duplicate valid addresses.
        content = """
        192.168.56.20
        203.0.113.45
        192.168.56.20
        999.168.1.20
        192.168.300.1
        """

        result = extract_ipv4(content)

        self.assertEqual(
            result["indicators"],
            ["192.168.56.20", "203.0.113.45"]
        )

        self.assertEqual(result["invalid_indicators"], ["999.168.1.20", "192.168.300.1"])
        self.assertEqual(result["total_matches"], 5)
        self.assertEqual(result["valid_matches"], 3)
        self.assertEqual(result["invalid_matches"], 2)
        self.assertEqual(result["unique_count"], 2)
        self.assertEqual(result["duplicate_count"], 1)


    def test_empty_ipv4_input(self):
        content = ""

        result = extract_ipv4(content)

        self.assertEqual(
            result["indicators"], [])

        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(result["total_matches"], 0)
        self.assertEqual(result["valid_matches"], 0)
        self.assertEqual(result["invalid_matches"], 0)
        self.assertEqual(result["unique_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)


    # ─────────────────────────────────────────────────────
    # Hash extraction test cases
    # ─────────────────────────────────────────────────────
    def test_md5_extraction(self):
        # Normalize uppercase and lowercase MD5 hashes before deduplication.
        content = """
        d41d8cd98f00b204e9800998ecf8427e
        D41D8CD98F00B204E9800998ECF8427E
        """

        pattern = r"\b[a-fA-F0-9]{32}\b"

        result = extract_hashes(content, pattern)

        self.assertEqual(
            result["indicators"],
            ["d41d8cd98f00b204e9800998ecf8427e"]
        )

        self.assertEqual(result["total_matches"], 2)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["duplicate_count"], 1)


    def test_sha1_extraction(self):
        # Check SHA-1 extraction and case-insensitive deduplication.
        content = """
        da39a3ee5e6b4b0d3255bfef95601890afd80709
        DA39A3EE5E6B4B0D3255BFEF95601890AFD80709
        """

        pattern = r"\b[a-fA-F0-9]{40}\b"

        result = extract_hashes(content, pattern)

        self.assertEqual(
            result["indicators"],
            ["da39a3ee5e6b4b0d3255bfef95601890afd80709"]
        )

        self.assertEqual(result["total_matches"], 2)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["duplicate_count"], 1)


    def test_sha256_extraction(self):
        # Check SHA-256 extraction and case-insensitive deduplication.
        content = """
        e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855
        """

        pattern = r"\b[a-fA-F0-9]{64}\b"

        result = extract_hashes(content, pattern)

        self.assertEqual(
            result["indicators"],
            ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]
        )

        self.assertEqual(result["total_matches"], 2)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["duplicate_count"], 1)


    def test_invalid_hash_candidates(self):
        # Test invalid candidates for all three supported hash lengths.
        test_cases = [
            (32, r"\b[a-fA-F0-9]{32}\b"),
            (40, r"\b[a-fA-F0-9]{40}\b"),
            (64, r"\b[a-fA-F0-9]{64}\b")
        ]

        for length, pattern in test_cases:
            with self.subTest(length=length):

                # Generate candidates with incorrect lengths or non-hex characters.
                too_short = "a" * (length - 1)
                too_long = "a" * (length + 1)
                invalid_chars = "g" * length

                content = f"{too_short} {too_long} {invalid_chars}"

                result = extract_hashes(content, pattern)

                self.assertEqual(result["indicators"], [])
                self.assertEqual(result["total_matches"], 0)
                self.assertEqual(result["unique_count"], 0)
                self.assertEqual(result["duplicate_count"], 0)


    def test_empty_hash_input(self):
        # Verify that empty input returns no matches for every hash type.
        test_cases = [
            (32, r"\b[a-fA-F0-9]{32}\b"),
            (40, r"\b[a-fA-F0-9]{40}\b"),
            (64, r"\b[a-fA-F0-9]{64}\b")
        ]

        content = ""

        for length, pattern in test_cases:
            with self.subTest(length=length):

                result = extract_hashes(content, pattern)

                self.assertEqual(result["indicators"], [])
                self.assertEqual(result["total_matches"], 0)
                self.assertEqual(result["unique_count"], 0)
                self.assertEqual(result["duplicate_count"], 0)


    # ─────────────────────────────────────────────────────
    # Validation helper test cases
    # ─────────────────────────────────────────────────────
    def test_domain_validation(self):
        # Check domain syntax and the 63-character label and 253-character total limits.
        valid_long_domain = ".".join(
            ["a" * 63, "b" * 63, "c" * 63, "d" * 61]
        )

        invalid_long_domain = ".".join(
            ["a" * 63, "b" * 63, "c" * 63, "d" * 62]
        )

        test_cases = [
            ("example.com", True),
            ("C2.SERVER.EXAMPLE", True),
            ("my-server.example", True),
            ("", False),
            ("localhost", False),
            ("-bad.example", False),
            ("server-.example", False),
            ("bad..example", False),
            ("bad_example.com", False),
            ("example.c", False),
            ("example.123", False),
            ("a" * 63 + ".com", True),
            ("a" * 64 + ".com", False),
            (valid_long_domain, True),
            (invalid_long_domain, False),
        ]

        for domain, expected in test_cases:
            with self.subTest(domain=domain):
                result = is_valid_domain(domain)
                self.assertEqual(result, expected)


    def test_email_validation(self):
        # Check email syntax and the 64-character local-part and 254-character total limits.
        valid_long_email = "a" * 64 + "@" + ".".join(
            ["b" * 63, "c" * 63, "d" * 61]
        )

        invalid_long_email = "a" * 64 + "@" + ".".join(
            ["b" * 63, "c" * 63, "d" * 62]
        )

        test_cases = [
            ("Admin+alerts@example.com", True),
            ("john.doe@example.org", True),
            ("", False),
            ("adminexample.com", False),
            ("admin@@example.com", False),
            ("@example.com", False),
            (".admin@example.com", False),
            ("admin.@example.com", False),
            ("john..doe@example.com", False),
            ("john doe@example.com", False),
            ("admin@bad_domain.com", False),
            ("a" * 64 + "@example.com", True),
            ("a" * 65 + "@example.com", False),
            (valid_long_email, True),
            (invalid_long_email, False),
        ]

        for email, expected in test_cases:
            with self.subTest(email=email):
                result = is_valid_email(email)
                self.assertEqual(result, expected)


    def test_url_validation(self):
        # Check schemes, hosts, whitespace and port boundaries.
        test_cases = [
            ("https://example.com/login", True),
            ("HTTP://EXAMPLE.COM", True),
            ("http://192.168.56.20:8080", True),
            ("http://[2001:db8::1]", True),
            ("", False),
            ("ftp://example.com/file", False),
            ("example.com", False),
            ("https:///login", False),
            ("https://example.com/my file", False),
            ("https://-bad.example", False),
            ("http://999.999.999.999", False),
            ("http://[2001:db8::1", False),
            ("https://example.com:0", False),
            ("https://example.com:1", True),
            ("https://example.com:65535", True),
            ("https://example.com:65536", False),
            ("https://example.com:abc", False),
        ]

        for url, expected in test_cases:
            with self.subTest(url=url):
                result = is_valid_url(url)
                self.assertEqual(result, expected)


    # ─────────────────────────────────────────────────────
    # Overlap handling test cases
    # ─────────────────────────────────────────────────────
    def test_mask_urls_and_emails(self):
        # Replace URLs and emails with spaces while preserving standalone domains.
        content = (
            "URL: https://malware.example/payload.exe\n"
            "Email: analyst@example.org\n"
            "Domain: backup.example.net"
        )

        result = mask_urls_and_emails(content)

        expected = (
            "URL:  \n"
            "Email:  \n"
            "Domain: backup.example.net"
        )

        self.assertEqual(result, expected)


    def test_recover_domains(self):
        # Recover URL hosts before email domains, preserving repeated occurrences.
        content = """
        HTTPS://MALWARE.EXAMPLE/download.exe
        Admin@EXAMPLE.ORG
        https://malware.example/login
        admin@example.org
        """

        result = recover_domains(content)

        expected = [
            "malware.example",
            "malware.example",
            "example.org",
            "example.org"
        ]

        self.assertEqual(result, expected)


    def test_recover_domains_exclusions(self):
        # Exclude invalid URLs, invalid emails and IP-based hosts.
        content = """
        https://bad.example:99999
        admin@@example.org
        http://192.168.56.20
        http://[2001:db8::1]
        """

        result = recover_domains(content)
        
        expected = []

        self.assertEqual(result, expected)


    def test_embedded_email_in_url(self):
        # Recover only the hostname, not email-like text in the URL path.
        content = "https://example.com/path/analyst@other.example"

        result = recover_domains(content)
                
        expected = ["example.com"]

        self.assertEqual(result, expected)


    def test_combined_domain_extraction(self):
        # Combine standalone and recovered domains without double-counting matches.
        content = """
        Domain: malware.example
        URL: https://malware.example/payload.exe
        Email: analyst@malware.example
        URL: https://backup.example.org/file.zip
        Email: Admin@EXAMPLE.NET
        """

        result = extract_domains(content)

        self.assertEqual(result["total_matches"], 5)
        self.assertEqual(result["unique_count"], 3)
        self.assertEqual(result["duplicate_count"], 2)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["filtered_count"], 0)
        self.assertEqual(
            result["indicators"], 
            [
                "backup.example.org",
                "example.net",
                "malware.example"
            ]
        )
        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(result["filtered_indicators"], [])


    # ─────────────────────────────────────────────────────
    # Filename filtering test cases
    # ─────────────────────────────────────────────────────
    def test_is_likely_filename(self):
        # Require both a known extension and filename-related context.
        test_cases = [
            ("payload.exe", "Filename: ", True),
            ("invoice.PDF", "ATTACHMENT:\t", True),
            ("archive.zip", "File : ", True),
            ("archive.zip", "Domain: ", False),
            ("payload.exe", "", False),
            ("server.example", "File: ", False),
            ("payload.exe", "Profile: ", False),
            ("payload.exe", "File: unrelated ", False),
        ]

        for candidate, context, expected in test_cases:
            with self.subTest(candidate=candidate, context=context):

                result = is_likely_filename(candidate, context)
                self.assertEqual(result, expected)


    def test_filename_filtering(self):
        # Classify filenames as filtered rather than valid or invalid domains.
        content = """
        Filename: payload.exe
        Attachment: invoice.pdf
        File: archive.zip
        """

        result = extract_domains(content)

        self.assertEqual(result["total_matches"], 3)
        self.assertEqual(result["unique_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["filtered_count"], 3)
        self.assertEqual(result["indicators"], [])
        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(
            result["filtered_indicators"], 
            [
                "archive.zip",
                "invoice.pdf",
                "payload.exe"
            ]
        )


    def test_preserve_filename_like_domains(self):
        # Filter individual filename occurrences without blacklisting legitimate domains.
        content = """
        File: archive.zip
        Domain: archive.zip
        URL: https://archive.zip/download.exe
        Email: analyst@archive.zip
        """

        result = extract_domains(content)
        
        self.assertEqual(result["total_matches"], 4)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["duplicate_count"], 2)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["filtered_count"], 1)
        self.assertEqual(
            result["indicators"], 
            ["archive.zip"]
        )
        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(
            result["filtered_indicators"], 
            ["archive.zip"]
        )


    def test_mixed_domain_classification(self):
        # Check valid, invalid, duplicate and filtered occurrences together.
        content = """
        URL: https://malware.example/payload.exe
        Filename: payload.exe
        Domain: -bad.example
        Domain: malware.example
        """

        result = extract_domains(content)
                
        self.assertEqual(result["total_matches"], 4)
        self.assertEqual(result["unique_count"], 1)
        self.assertEqual(result["duplicate_count"], 1)
        self.assertEqual(result["invalid_count"], 1)
        self.assertEqual(result["filtered_count"], 1)
        self.assertEqual(
            result["indicators"], 
            ["malware.example"]
        )
        self.assertEqual(
            result["invalid_indicators"], 
            ["-bad.example"]
        )
        self.assertEqual(
            result["filtered_indicators"], 
            ["payload.exe"]
        )


    def test_repeated_filtered_filenames(self):
        # Count repeated filtered filenames separately from valid duplicates.
        content = """
        Filename: payload.exe
        Filename: payload.exe
        """

        result = extract_domains(content)
        
        self.assertEqual(result["total_matches"], 2)
        self.assertEqual(result["unique_count"], 0)
        self.assertEqual(result["duplicate_count"], 0)
        self.assertEqual(result["invalid_count"], 0)
        self.assertEqual(result["filtered_count"], 2)
        self.assertEqual(result["indicators"], [])
        self.assertEqual(result["invalid_indicators"], [])
        self.assertEqual(
            result["filtered_indicators"], 
            [
                "payload.exe",
                "payload.exe"
            ]
        )


    # ─────────────────────────────────────────────────────
    # Integration and reporting test cases
    # ─────────────────────────────────────────────────────
    def test_analyze_ioc_integration(self):
        content = """
        IP: 192.168.56.20
        MD5: d41d8cd98f00b204e9800998ecf8427e
        SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709
        SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        Email: analyst@malware.example
        URL: https://malware.example/login
        Domain: malware.example
        """

        # Use an isolated input file without changing the repository.
        with TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "test_iocs.txt"
            file_path.write_text(content, encoding="utf-8")

            output = StringIO()

            # Capture the printed report while running the analysis.
            with redirect_stdout(output):
                result = analyze_ioc(file_path)

            report = output.getvalue()

        self.assertEqual(
            set(result.keys()),
            {"ipv4", "md5", "sha1", "sha256",
            "emails", "urls", "domains"}
        )
        self.assertEqual(
            result["ipv4"]["indicators"],
            ["192.168.56.20"]
        )
        self.assertEqual(
            result["md5"]["indicators"],
            ["d41d8cd98f00b204e9800998ecf8427e"]
        )
        self.assertEqual(
            result["sha1"]["indicators"],
            ["da39a3ee5e6b4b0d3255bfef95601890afd80709"]
        )
        self.assertEqual(
            result["sha256"]["indicators"],
            ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]
        )
        self.assertEqual(
            result["emails"]["indicators"],
            ["analyst@malware.example"]
        )
        self.assertEqual(
            result["urls"]["indicators"],
            ["https://malware.example/login"]
        )
        self.assertEqual(
            result["domains"]["indicators"],
            ["malware.example"]
        )

        # Check total, unique and duplicate counts for each category.
        expected_stats = {
            "ipv4": (1, 1, 0),
            "md5": (1, 1, 0),
            "sha1": (1, 1, 0),
            "sha256": (1, 1, 0),
            "emails": (1, 1, 0),
            "urls": (1, 1, 0),
            "domains": (3, 1, 2),
        }

        for category, (total, unique, duplicate) in expected_stats.items():
            with self.subTest(category=category):
                self.assertEqual(result[category]["total_matches"], total)
                self.assertEqual(result[category]["unique_count"], unique)
                self.assertEqual(result[category]["duplicate_count"], duplicate)

        expected_lines = [
            "========== IOC EXTRACTION REPORT ==========",
            "=== IPv4 Extraction ===",
            "=== MD5 Extraction ===",
            "=== SHA-1 Extraction ===",
            "=== SHA-256 Extraction ===",
            "=== Email Extraction ===",
            "=== URL Extraction ===",
            "=== Domain Extraction ===",
            "========== EXTRACTION SUMMARY ==========",
            "IOC categories analyzed: 7",
            "Total unique indicators across categories: 7",
        ]

        for line in expected_lines:
            with self.subTest(line=line):
                self.assertIn(line, report)


    def test_analyze_empty_file(self):
        # Use an isolated input file without changing the repository.
        with TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "test_iocs.txt"
            file_path.write_text("", encoding="utf-8")

            output = StringIO()

            # Capture the printed report while running the analysis.
            with redirect_stdout(output):
                result = analyze_ioc(file_path)

            report = output.getvalue()

        self.assertEqual(
            set(result.keys()),
            {"ipv4", "md5", "sha1", "sha256",
            "emails", "urls", "domains"}
        )

        for category, data in result.items():
            with self.subTest(category=category):
                self.assertEqual(data["indicators"], [])
                self.assertEqual(data["total_matches"], 0)
                self.assertEqual(data["unique_count"], 0)
                self.assertEqual(data["duplicate_count"], 0)

                # Check optional fields only for categories that support them.
                if "invalid_indicators" in data:
                    self.assertEqual(data["invalid_indicators"], [])

                if "filtered_indicators" in data:
                    self.assertEqual(data["filtered_indicators"], [])

                for key in ("valid_matches", "invalid_matches",
                            "invalid_count", "filtered_count"):
                    if key in data:
                        self.assertEqual(data[key], 0)

        # Check empty sections once across the full report.
        self.assertEqual(report.count("Valid indicators:\nNone"), 7)
        self.assertEqual(report.count("Invalid indicators:\nNone"), 4)
        self.assertEqual(report.count("Filtered indicators:\nNone"), 1)

        expected_lines = [
            "========== IOC EXTRACTION REPORT ==========",
            "=== IPv4 Extraction ===",
            "=== MD5 Extraction ===",
            "=== SHA-1 Extraction ===",
            "=== SHA-256 Extraction ===",
            "=== Email Extraction ===",
            "=== URL Extraction ===",
            "=== Domain Extraction ===",
            "========== EXTRACTION SUMMARY ==========",
            "IOC categories analyzed: 7",
            "Total unique indicators across categories: 0",
        ]

        for line in expected_lines:
            with self.subTest(line=line):
                self.assertIn(line, report)


    def test_hash_category_report(self):
        content = "d41d8cd98f00b204e9800998ecf8427e"
        pattern = r"\b[a-fA-F0-9]{32}\b"

        data = extract_hashes(content, pattern)

        output = StringIO()

        with redirect_stdout(output):
            print_category_report("MD5", data)

        report = output.getvalue()

        self.assertIn("=== MD5 Extraction ===", report)
        self.assertIn(
            "Valid indicators:\nd41d8cd98f00b204e9800998ecf8427e", 
            report)
        self.assertIn("Total matches: 1", report)
        self.assertIn("Valid matches: 1", report)
        self.assertIn("Unique indicators: 1", report)
        self.assertIn("Duplicate matches: 0", report)

        # Hash reports should omit unsupported sections and statistics.
        self.assertNotIn("Invalid indicators:", report)
        self.assertNotIn("Filtered indicators:", report)
        self.assertNotIn("Invalid matches:", report)
        self.assertNotIn("Filtered matches:", report)


    def test_domain_category_report(self):
        # Verify all three indicator sections and duplicate counting.
        content = """
        Domain: malware.example
        Domain: -bad.example
        Filename: payload.exe
        Domain: MALWARE.EXAMPLE
        """

        data = extract_domains(content)

        output = StringIO()

        with redirect_stdout(output):
            print_category_report("Domain", data)

        report = output.getvalue()

        self.assertIn("=== Domain Extraction ===", report)
        self.assertIn(
            "Valid indicators:\nmalware.example",
            report
        )
        self.assertIn(
            "Invalid indicators:\n-bad.example",
            report
        )
        self.assertIn(
            "Filtered indicators:\npayload.exe",
            report
        )
        self.assertIn("Total matches: 4", report)
        self.assertIn("Valid matches: 2", report)
        self.assertIn("Unique indicators: 1", report)
        self.assertIn("Duplicate matches: 1", report)
        self.assertIn("Invalid matches: 1", report)
        self.assertIn("Filtered matches: 1", report)


    def test_ipv4_category_report(self):
        # Verify the invalid_matches fallback used by IPv4 results.
        content = "192.168.56.20 999.999.999.999"

        data = extract_ipv4(content)

        output = StringIO()

        with redirect_stdout(output):
            print_category_report("IPv4", data)

        report = output.getvalue()

        self.assertIn("=== IPv4 Extraction ===", report)
        self.assertIn(
            "Valid indicators:\n192.168.56.20",
            report
        )
        self.assertIn(
            "Invalid indicators:\n999.999.999.999",
            report
        )
        self.assertIn("Total matches: 2", report)
        self.assertIn("Valid matches: 1", report)
        self.assertIn("Unique indicators: 1", report)
        self.assertIn("Duplicate matches: 0", report)
        self.assertIn("Invalid matches: 1", report)
        self.assertNotIn("Filtered indicators:", report)
        self.assertNotIn("Filtered matches:", report)


# Run the tests when this file is executed directly.
if __name__ == "__main__":
    unittest.main()