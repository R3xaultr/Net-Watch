import socket
from concurrent.futures import ThreadPoolExecutor

BANNER = r"""
  _   _      _ __        __    _       _     

 | \ | | ___| |\ \      / /_ _| |_ ___| |__  
 |  \| |/ _ \ __\ \ /\ / / _` | __/ __| '_ \ 
 | |\  |  __/ |_ \ V  V / (_| | || (__| | | |
 |_| \_|\___|\__| \_/\_/ \__,_|\__\___|_| |_|

       Local Network & Port Scanner | by R3xaul
=====================================================
"""

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
    8080: "HTTP-Proxy"
}

def get_local_prefix():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    except Exception:
        local_ip = "192.168.1.1"
    finally:
        s.close()
    return ".".join(local_ip.split(".")[:-1])

def check_host(ip):
    for port in (80, 443, 22, 445, 135):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            if s.connect_ex((ip, port)) == 0:
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except Exception:
                    hostname = "Bilinmeyen Cihaz"
                return ip, hostname
    return None

def scan_ports(ip):
    open_ports = []
    for port, service in COMMON_PORTS.items():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.4)
            if s.connect_ex((ip, port)) == 0:
                open_ports.append(f"{port} ({service})")
    return open_ports

def main():
    print(BANNER)
    prefix = get_local_prefix()
    print(f"[*] Taranan Ağ Bloğu: {prefix}.1 - {prefix}.254\n")

    ips = tuple(f"{prefix}.{i}" for i in range(1, 255))
    active_hosts = []

    with ThreadPoolExecutor(max_workers=100) as executor:
        results = executor.map(check_host, ips)
        for res in results:
            if res:
                active_hosts.append(res)

    if not active_hosts:
        print("[!] Ağda açık portlu aktif cihaz bulunamadı.")
        return

    print(f"[+] Bulunan Aktif Cihaz Sayısı: {len(active_hosts)}\n")
    for ip, hostname in active_hosts:
        ports = scan_ports(ip)
        port_str = ", ".join(ports) if ports else "Kritik port kapalı"
        print(f" -> IP: {ip:<15} | Ad: {hostname:<20} | Açık Portlar: {port_str}")

if __name__ == "__main__":
    main()
