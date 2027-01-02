from pathlib import Path
from modules.ssh_analyzer import analyze_failed_logs
from modules.ioc_extractor import analyze_ioc, export_json, export_csv


def export_menu(results, reports_dir):
    while True:
        print("\n=== Export IOC Results ===\n")
        print("[1] Export as JSON")
        print("[2] Export as CSV")
        print("[3] Export both formats")
        print("[0] Skip export")

        selection = input("\nSelect an option: ").strip()

        valid_selections = {"1", "2", "3", "0"}

        if selection == "0":
            print("Export skipped.")
            return

        if selection not in valid_selections:
            print("Invalid selection! Please enter 1, 2, 3, or 0.")
            continue

        try:
            reports_dir.mkdir(parents=True, exist_ok=True)

            json_path = reports_dir / "extracted_iocs.json"
            csv_path = reports_dir / "extracted_iocs.csv"

        except OSError as error:
            print(f"[!] Export failed: {error}")
            return

        if selection == "1":
            export_json(results, json_path)

        elif selection == "2":
            export_csv(results, csv_path)

        elif selection == "3":
            export_json(results, json_path)
            export_csv(results, csv_path)

        return


def main():
    print("=== Python Security Automation Toolkit ===")

    # Resolve sample paths relative to this script, not the working directory.
    base_dir = Path(__file__).resolve().parent
    sample_dir = base_dir / "sample_data"

    log_path = sample_dir / "auth.log"
    ioc_path = sample_dir / "sample_iocs.txt"

    reports_dir = base_dir / "reports"

    while True:
        print("\n[1] SSH Log Analyzer")
        print("[2] IOC Extractor")
        print("[0] Exit")
    
        option = input("\nSelect an option: ").strip()

        if option == "1":
            print("Running SSH Log Analyzer...\n")

            analyze_failed_logs(
                file_path=log_path,
                year=2026,
                threshold=3,
                time_window=60
            )

        elif option == "2":
            print("Running IOC Extractor...\n")

            results = analyze_ioc(ioc_path)

            if results is not None:
                export_menu(results, reports_dir)

        elif option == "0":
            print("Exiting toolkit...\n")
            break

        else:
            print("Invalid selection! Please enter 1, 2, or 0.")


if __name__ == "__main__":
    main()