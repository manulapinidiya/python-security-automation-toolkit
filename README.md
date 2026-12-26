# Python Security Automation Toolkit

A modular Python toolkit designed to automate common cybersecurity
analysis and security monitoring tasks.

This project focuses on developing practical security automation
skills relevant to SOC operations, log analysis, threat detection,
and incident response.

## Implemented Modules

| Module | Description | Status |
|--------|-------------|--------|
| SSH Log Analyzer | Detects potential SSH brute-force attacks through authentication log analysis | Completed |

## SSH Log Analyzer

Analyzes SSH authentication logs to identify failed login attempts
and detect potential brute-force activity using configurable
time-window-based detection.

### Features

- SSH authentication log parsing
- Failed login attempt tracking by source IP
- Sliding window brute-force detection
- Configurable detection threshold and time window
- IPv4 and IPv6 validation and normalization
- Malformed log entry handling
- File-reading exception handling
- Structured security alerts
- Detailed console reporting
- 15 automated unit tests

### Detection Logic

The analyzer groups failed login attempts by source IP address,
sorts their timestamps, and examines consecutive groups of attempts
within a configurable time window.

Default detection configuration:

- Threshold: 3 failed login attempts
- Time window: 60 seconds

An alert is generated when the detection threshold is reached
within the specified time window.

These values are intended for demonstration and can be adjusted
to suit different environments.

### MITRE ATT&CK Mapping

| Technique ID | Technique |
|--------------|-----------|
| T1110 | Brute Force |
| T1110.001 | Password Guessing |

## Project Structure

```text
python-security-automation-toolkit/
├── modules/
│   └── ssh_analyzer.py
├── sample_data/
│   └── auth.log
├── tests/
│   └── test_ssh_analyzer.py
├── main.py
├── .gitignore
└── README.md
```

## Technologies Used

- Python 3
- Regular Expressions (re)
- datetime
- ipaddress
- pathlib
- unittest

No third-party Python packages are required.

## Usage

Run the toolkit from the project directory:

```bash
python main.py
```

The toolkit analyzes the sample authentication log located
at `sample_data/auth.log`.

Detection parameters can be modified in `main.py`.

## Example Alert

```text
[ALERT] Potential SSH brute-force attack
Source IP: 192.168.56.20
Failed attempts: 3
First attempt: 2026-12-21 08:10:01
Last attempt: 2026-12-21 08:10:09
Time difference: 8.0 seconds
```

## Testing

The SSH Analyzer includes 15 automated unit tests covering:

- Valid and malformed log parsing
- Invalid IP addresses and timestamps
- IPv6 normalization
- Brute-force detection
- Detection window boundaries
- Multiple suspicious IP addresses
- Unsorted timestamps
- Empty log input
- Invalid detection parameters
- Preservation of original input data

Run the test suite:

```bash
python -m unittest discover -s tests -v
```

## Current Limitations

- Supports traditional syslog-style SSH timestamps.
- Assumes log entries belong to a specified calendar year.
- Generates one alert per suspicious source IP.
- Reports the first qualifying group of failed attempts.
- Performs offline log analysis rather than real-time monitoring.
- Alerts indicate potential suspicious activity, not confirmed attacks.

## Future Improvements

- Additional security analysis modules
- Command-line arguments
- JSON and CSV report exporting
- Threat intelligence integration
- Support for additional log formats

## Disclaimer

This toolkit is intended for educational, defensive cybersecurity,
and authorized security analysis purposes.

## Author

Manula Pinidiya