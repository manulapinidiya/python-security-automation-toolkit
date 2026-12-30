from pathlib import Path
from modules.ssh_analyzer import analyze_failed_logs
from modules.ioc_extractor import analyze_ioc


# Entry point for the security automation toolkit.
def main():
    print("=== Python Security Automation Toolkit ===")

    # Resolve sample file paths relative to the script's directory.
    base_dir = Path(__file__).resolve().parent
    sample_dir = base_dir / "sample_data"

    log_path = sample_dir / "auth.log"
    ioc_path = sample_dir / "sample_iocs.txt"

    while True:
        print("\n[1] SSH Log Analyzer")
        print("[2] IOC Extractor")
        print("[0] Exit")
    
        option = input("\nSelect an option: ").strip()

        if option == "1":
            print("Running SSH Log Analyzer...\n")

            # Run the SSH analyzer with the default detection settings.
            analyze_failed_logs(
                file_path=log_path,
                year=2026,
                threshold=3,
                time_window=60
            )

        elif option == "2":
            print("Running IOC Extractor...\n")

            # Run IOC Extractor
            analyze_ioc(ioc_path)

        elif option == "0":
            print("Exiting toolkit...\n")
            break

        else:
            print("Invalid selection! Please enter 1, 2, or 0.")


# Run the toolkit only when this script is executed directly.
if __name__ == "__main__":
    main()