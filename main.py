from pathlib import Path
from modules.ssh_analyzer import analyze_failed_logs


# Entry point for the security automation toolkit.
def main():
    print("=== Python Security Automation Toolkit ===\n")

    # Resolve the sample log relative to this script, not the terminal directory.
    log_path = Path(__file__).resolve().parent / "sample_data" / "auth.log"

    # Run the SSH analyzer with the default detection settings.
    analyze_failed_logs(
        file_path=log_path,
        year=2026,
        threshold=3,
        time_window=60
    )


# Run the toolkit only when this script is executed directly.
if __name__ == "__main__":
    main()