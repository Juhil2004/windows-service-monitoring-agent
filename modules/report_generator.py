import os
from datetime import datetime

def generate_report(processes, services, alerts):
    os.makedirs("reports", exist_ok=True)

    report_path = "reports/final_report.txt"

    high_count = sum(1 for a in alerts if a.get("severity") == "HIGH")
    medium_count = sum(1 for a in alerts if a.get("severity") == "MEDIUM")
    low_count = sum(1 for a in alerts if a.get("severity") == "LOW")

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("Windows Service & Process Monitoring Agent - Final Report\n")
        f.write("=" * 65 + "\n\n")
        f.write(f"Generated On: {datetime.now()}\n\n")

        f.write("1. SUMMARY\n")
        f.write("-" * 20 + "\n")
        f.write(f"Total Processes Scanned: {len(processes)}\n")
        f.write(f"Total Services Scanned: {len(services)}\n")
        f.write(f"Total Alerts Generated: {len(alerts)}\n")
        f.write(f"HIGH Severity Alerts: {high_count}\n")
        f.write(f"MEDIUM Severity Alerts: {medium_count}\n")
        f.write(f"LOW Severity Alerts: {low_count}\n\n")

        f.write("2. ALERT DETAILS\n")
        f.write("-" * 20 + "\n")
        if alerts:
            for idx, alert in enumerate(alerts, start=1):
                f.write(f"Alert #{idx}\n")
                for key, value in alert.items():
                    f.write(f"{key}: {value}\n")
                f.write("\n")
        else:
            f.write("No suspicious activity detected.\n\n")

        f.write("3. RECOMMENDATIONS\n")
        f.write("-" * 20 + "\n")
        f.write("- Investigate HIGH severity alerts immediately.\n")
        f.write("- Review unknown processes and verify their legitimacy.\n")
        f.write("- Check services running from user-writable directories.\n")
        f.write("- Validate suspicious Office-to-shell or Office-to-PowerShell process chains.\n")

    return report_path