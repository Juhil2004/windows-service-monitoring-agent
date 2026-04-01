import psutil

def get_running_processes():
    processes = []

    for proc in psutil.process_iter(
        ['pid', 'ppid', 'name', 'exe', 'username', 'status', 'create_time']
    ):
        try:
            process_info = proc.info
            processes.append(process_info)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return processes


def build_process_lookup(processes):
    """
    Create a dictionary with PID as key for quick parent lookup.
    """
    process_lookup = {}
    for proc in processes:
        process_lookup[proc['pid']] = proc
    return process_lookup


def get_parent_child_relations(processes):
    """
    Returns a list of parent-child relationships.
    """
    relations = []
    process_lookup = build_process_lookup(processes)

    for child in processes:
        ppid = child.get("ppid")
        if ppid in process_lookup:
            parent = process_lookup[ppid]
            relations.append({
                "parent_pid": parent.get("pid"),
                "parent_name": parent.get("name"),
                "child_pid": child.get("pid"),
                "child_name": child.get("name"),
                "child_path": child.get("exe")
            })

    return relations