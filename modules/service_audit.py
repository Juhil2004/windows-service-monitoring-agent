import wmi

def get_windows_services():
    services = []
    c = wmi.WMI()

    for service in c.Win32_Service():
        services.append({
            "name": service.Name,
            "display_name": service.DisplayName,
            "state": service.State,
            "start_mode": service.StartMode,
            "path_name": service.PathName,
            "start_name": service.StartName
        })

    return services