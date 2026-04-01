from modules.process_monitor import get_running_processes, get_parent_child_relations
from modules.service_audit import get_windows_services
from modules.detection_engine import (
    load_list_from_file,
    load_suspicious_relations,
    detect_suspicious_parent_child,
    detect_unauthorized_processes,
    detect_suspicious_services
)
from modules.logger_module import setup_logger
from modules.report_generator import generate_report


def main():
    logger = setup_logger()

    print("Starting Windows Service & Process Monitoring Agent...\n")
    logger.info("Monitoring agent started")

    # Step 1: Load rules
    whitelist = load_list_from_file("config/whitelist.txt")
    blacklist = load_list_from_file("config/blacklist.txt")
    suspicious_pairs = load_suspicious_relations("config/suspicious_relations.json")

    # Step 2: Enumerate processes
    print("[+] Enumerating running processes...")
    processes = get_running_processes()
    logger.info(f"Total processes enumerated: {len(processes)}")

    # Step 3: Build parent-child relations
    print("[+] Building parent-child process tree...")
    relations = get_parent_child_relations(processes)
    logger.info(f"Total parent-child relations built: {len(relations)}")

    # Step 4: Enumerate services
    print("[+] Auditing Windows services...")
    services = get_windows_services()
    logger.info(f"Total services audited: {len(services)}")

    # Step 5: Run detections
    print("[+] Running detection engine...")
    alerts = []

    alerts.extend(detect_suspicious_parent_child(relations, suspicious_pairs))
    alerts.extend(detect_unauthorized_processes(processes, whitelist, blacklist))
    alerts.extend(detect_suspicious_services(services))

    # Step 6: Log alerts
    for alert in alerts:
        logger.warning(str(alert))

    # Step 7: Generate final report
    print("[+] Generating final report...")
    report_path = generate_report(processes, services, alerts)
    logger.info(f"Final report generated: {report_path}")

    # Step 8: Print summary
    print("\n===== SCAN COMPLETE =====")
    print(f"Processes Scanned : {len(processes)}")
    print(f"Services Scanned  : {len(services)}")
    print(f"Alerts Generated  : {len(alerts)}")
    print(f"Report Saved To   : {report_path}")
    print("Log Saved To      : logs/monitor.log")

    logger.info("Monitoring agent finished successfully")


if __name__ == "__main__":
    main()