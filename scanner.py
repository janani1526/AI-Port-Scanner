import socket
import threading
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 
    53: "DNS", 80: "HTTP", 443: "HTTPS", 3306: "MySQL", 
    3389: "RDP", 8080: "HTTP-PROXY", 445: "MICROSOFT-DS",
    1433: "MSSQL", 5432: "PostgreSQL", 6379: "Redis",
    27017: "MongoDB", 1521: "Oracle"
}

def check_host(target):
    try:
        import subprocess
        # Increased timeout to 1000ms and improved Windows response parsing
        process = subprocess.Popen(["ping", "-n", "1", "-w", "1000", target], stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=True)
        out, _ = process.communicate()
        out_decoded = out.decode(errors='ignore').lower()
        # "ttl=" is a more reliable indicator that a host actually replied
        return "reply from" in out_decoded and "ttl=" in out_decoded
    except:
        return False

def get_service(port):
    try:
        return socket.getservbyport(port)
    except:
        return COMMON_PORTS.get(port, "Unknown")

def grab_banner(target, port):
    try:
        s = socket.socket()
        s.settimeout(1.5) # Per-socket timeout
        s.connect((target, port))
        banner = s.recv(1024).decode(errors='ignore').strip()
        s.close()
        return banner
    except:
        return "No banner"

def scan_port(target, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5) # Per-socket timeout
        result = s.connect_ex((target, port))
        if result == 0:
            service = get_service(port)
            banner = grab_banner(target, port)
            s.close()
            return {"port": port, "status": "open", "service": service, "banner": banner}
        s.close()
    except:
        pass
    return None

def start_scan(target, start_port, end_port, callback=None):
    open_ports = []
    # Clear any previous global socket settings if they exist
    socket.setdefaulttimeout(None) 
    with ThreadPoolExecutor(max_workers=100) as executor:
        futures = {executor.submit(scan_port, target, port): port for port in range(start_port, end_port + 1)}
        for future in futures:
            try:
                res = future.result()
                if res:
                    open_ports.append(res)
                    if callback:
                        callback(res)
            except:
                continue
    return open_ports

# Simple OS fingerprinting using TTL (approximate)
def detect_os(target):
    try:
        import subprocess
        process = subprocess.Popen(["ping", "-n", "1", "-w", "1000", target], stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=True)
        out, _ = process.communicate()
        out = out.decode(errors='ignore')
        if "TTL=" in out:
            ttl = int(out.split("TTL=")[1].split()[0])
            if ttl <= 64: return "Linux / Mac"
            elif ttl <= 128: return "Windows"
            else: return "Network Device / IoT"
    except:
        pass
    return "Stealth Mode / Firewall Active"
