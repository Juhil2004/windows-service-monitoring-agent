import json
import os

TEMP_KEYWORDS = [
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\downloads\\"
]

SUSPICIOUS_SERVICE_PATH_KEYWORDS = [
    "\\users\\",
    "\\temp\\",
    "\\appdata\\"
]

TRUSTED_PATH_KEYWORDS = [
    "\\windows\\system32\\",
    "\\windows\\",
    "\\program files\\",
    "\\program files (x86)\\"
]


def load_list_from_file(file_path):
    if not os.path.exists(file_path):
        return set()

    with open(file_path, "r", encoding="utf-8") as f:
        return set(line.strip().lower() for line in f if line.strip())


def load_suspicious_relations(file_path):
    if not os.path.exists(file_path):
        return []

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read().strip()

            if not content:
                print(f"[WARNING] {file_path} is empty. No suspicious relations loaded.")
                return []

            data = json.loads(content)
            return [(parent.lower(), child.lower()) for parent, child in data]

    except json.JSONDecodeError as e:
        print(f"[ERROR] Invalid JSON in {file_path}: {e}")
        return []

def detect_suspicious_parent_child(relations, suspicious_pairs):
    alerts = []

    for relation in relations:
        parent_name = (relation.get("parent_name") or "").lower()
        child_name = (relation.get("child_name") or "").lower()

        if (parent_name, child_name) in suspicious_pairs:
            alerts.append({
                "type": "Suspicious Parent-Child Relationship",
                "severity": "HIGH",
                "details": f"{parent_name} spawned {child_name}",
                "pid": relation.get("child_pid"),
                "ppid": relation.get("parent_pid"),
                "path": relation.get("child_path")
            })

    return alerts


def detect_unauthorized_processes(processes, whitelist, blacklist):
    alerts = []

    for proc in processes:
        name = (proc.get("name") or "").lower()
        exe_path = (proc.get("exe") or "").lower()

        # Blacklist detection
        if name in blacklist:
            alerts.append({
                "type": "Blacklisted Process Detected",
                "severity": "HIGH",
                "details": f"Blacklisted process found: {name}",
                "pid": proc.get("pid"),
                "ppid": proc.get("ppid"),
                "path": proc.get("exe")
            })
            continue

        # Suspicious path detection
        suspicious_path = False
        for keyword in TEMP_KEYWORDS:
            if keyword in exe_path:
                suspicious_path = True
                alerts.append({
                    "type": "Suspicious Process Path",
                    "severity": "MEDIUM",
                    "details": f"Process running from suspicious location: {name}",
                    "pid": proc.get("pid"),
                    "ppid": proc.get("ppid"),
                    "path": proc.get("exe")
                })
                break

        # Check trusted path
        trusted_path = False
        for trusted in TRUSTED_PATH_KEYWORDS:
            if trusted in exe_path:
                trusted_path = True
                break

        # Unknown process only if not trusted and no clear safe location
        if name and name not in whitelist and not trusted_path and not suspicious_path:
            alerts.append({
                "type": "Unknown Untrusted Process",
                "severity": "LOW",
                "details": f"Unknown process outside trusted paths: {name}",
                "pid": proc.get("pid"),
                "ppid": proc.get("ppid"),
                "path": proc.get("exe")
            })

    return alerts

def detect_suspicious_services(services):
    alerts = []

    for service in services:
        path_name = (service.get("path_name") or "").lower()
        name = service.get("name") or ""
        start_mode = (service.get("start_mode") or "").lower()

        for keyword in SUSPICIOUS_SERVICE_PATH_KEYWORDS:
            if keyword in path_name:
                alerts.append({
                    "type": "Suspicious Service Path",
                    "severity": "HIGH" if start_mode == "auto" else "MEDIUM",
                    "details": f"Service {name} uses unusual path",
                    "path": service.get("path_name")
                })
                break

    return alerts