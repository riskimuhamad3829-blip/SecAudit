"""
modules/port_checker.py - TCP Port Scanner
=============================================
Memeriksa port TCP yang terbuka pada host target.
Metode: Mencoba koneksi TCP socket ke port tertentu
dan melaporkan port yang merespons.

PENTING: Modul ini hanya memeriksa apakah port terbuka,
TIDAK melakukan koneksi ke layanan atau mengirim data apa pun.
"""

import os
import sys
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Colors, COMMON_PORTS, DEFAULT_THREADS
from logger import (
    setup_logger, save_report, print_section,
    print_result, print_table
)

log = setup_logger("secaudit.port_checker")

# Nama layanan umum berdasarkan port
SERVICE_NAMES = {
    20: "FTP Data",       21: "FTP",         22: "SSH",
    23: "Telnet",         25: "SMTP",        53: "DNS",
    80: "HTTP",           110: "POP3",       111: "RPCBind",
    135: "MS RPC",        139: "NetBIOS",    143: "IMAP",
    443: "HTTPS",         445: "SMB",        993: "IMAPS",
    995: "POP3S",         1723: "PPTP",      3306: "MySQL",
    3389: "RDP",          5432: "PostgreSQL", 5900: "VNC",
    8080: "HTTP Proxy",   8443: "HTTPS Alt", 8888: "HTTP Alt",
    27017: "MongoDB",     6379: "Redis",     11211: "Memcached",
    9200: "Elasticsearch",
}

# Port yang mungkin berisiko jika terbuka ke publik
RISKY_PORTS = {
    21: "FTP sering memiliki autentikasi lemah",
    23: "Telnet mengirim data tanpa enkripsi",
    25: "SMTP bisa disalahgunakan untuk spam relay",
    135: "MS RPC sering menjadi target serangan",
    139: "NetBIOS mengekspos informasi jaringan",
    445: "SMB memiliki banyak kerentanan historis",
    1723: "PPTP memiliki kelemahan enkripsi",
    3306: "MySQL tidak boleh terekspos ke publik",
    3389: "RDP sering menjadi target brute force",
    5432: "PostgreSQL tidak boleh terekspos ke publik",
    5900: "VNC sering memiliki autentikasi lemah",
    6379: "Redis defaultnya tanpa autentikasi",
    11211: "Memcached bisa digunakan untuk DDoS amplification",
    27017: "MongoDB defaultnya tanpa autentikasi",
}


def _resolve_host(target: str) -> str | None:
    """
    Resolve hostname ke IP address.

    Args:
        target: Hostname atau IP address

    Returns:
        IP address atau None jika gagal
    """
    # Bersihkan prefix URL jika ada
    target = target.replace("https://", "").replace("http://", "")
    target = target.split("/")[0]  # Ambil hostname saja
    target = target.split(":")[0]  # Hapus port jika ada

    try:
        ip = socket.gethostbyname(target)
        log.info(f"Resolved {target} → {ip}")
        return ip
    except socket.gaierror as e:
        log.error(f"Gagal resolve {target}: {e}")
        return None


def _scan_port(ip: str, port: int, timeout: float = 2.0) -> dict | None:
    """
    Memeriksa apakah satu port TCP terbuka.

    Args:
        ip: IP address target
        port: Nomor port
        timeout: Timeout koneksi dalam detik

    Returns:
        Dict berisi info port jika terbuka, None jika tertutup
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()

        if result == 0:
            service = SERVICE_NAMES.get(port, "Unknown")
            risk = RISKY_PORTS.get(port)
            return {
                "port": port,
                "service": service,
                "status": "OPEN",
                "risk": risk,
            }
    except socket.error as e:
        log.debug(f"Socket error pada port {port}: {e}")
    except Exception as e:
        log.debug(f"Error pada port {port}: {e}")

    return None


def _parse_ports(port_input: str) -> list[int]:
    """
    Parse input port dari pengguna.

    Mendukung format:
        - "80"          → [80]
        - "80,443,8080" → [80, 443, 8080]
        - "1-1024"      → [1, 2, ..., 1024]
        - "common"      → COMMON_PORTS

    Args:
        port_input: String input port

    Returns:
        List nomor port
    """
    port_input = port_input.strip().lower()

    if port_input in ("common", "umum", "default", ""):
        return COMMON_PORTS

    ports = []

    for part in port_input.split(","):
        part = part.strip()
        if "-" in part:
            try:
                start, end = part.split("-", 1)
                start, end = int(start), int(end)
                if 1 <= start <= end <= 65535:
                    ports.extend(range(start, end + 1))
                else:
                    log.warning(f"Range port tidak valid: {part}")
            except ValueError:
                log.warning(f"Format port tidak valid: {part}")
        else:
            try:
                port = int(part)
                if 1 <= port <= 65535:
                    ports.append(port)
                else:
                    log.warning(f"Port di luar jangkauan: {port}")
            except ValueError:
                log.warning(f"Port bukan angka: {part}")

    return sorted(set(ports)) if ports else COMMON_PORTS


def run(target: str, port_input: str = "common") -> list[dict]:
    """
    Menjalankan pemeriksaan port TCP pada target.

    Args:
        target: Hostname atau IP address target
        port_input: String port (lihat _parse_ports untuk format)

    Returns:
        List dict berisi port yang terbuka
    """
    print_section("TCP Port Scanner")

    # Resolve hostname
    clean_target = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    print(f"  {Colors.DIM}Target: {clean_target}{Colors.RESET}")

    ip = _resolve_host(target)
    if not ip:
        print_result("danger", f"Gagal melakukan DNS resolve untuk: {clean_target}")
        return []

    print(f"  {Colors.INFO}IP Address: {ip}{Colors.RESET}")

    # Parse daftar port
    ports = _parse_ports(port_input)
    print(f"  {Colors.INFO}Port yang diperiksa: {len(ports)}{Colors.RESET}")
    print(f"\n  {Colors.DIM}Memulai scanning...{Colors.RESET}\n")

    results = []
    open_ports = []
    scanned = 0
    total = len(ports)

    # Scanning paralel
    with ThreadPoolExecutor(max_workers=DEFAULT_THREADS * 2) as executor:
        futures = {
            executor.submit(_scan_port, ip, port): port
            for port in ports
        }

        for future in as_completed(futures):
            scanned += 1
            result = future.result()

            if result:
                open_ports.append(result)

                if result["risk"]:
                    print_result("warning",
                        f"Port {result['port']:<5} OPEN  → {result['service']:<15} "
                        f"⚠ {result['risk']}")
                else:
                    print_result("ok",
                        f"Port {result['port']:<5} OPEN  → {result['service']}")

            # Progress
            if scanned % 20 == 0 or scanned == total:
                pct = int((scanned / total) * 100)
                print(f"\r  {Colors.DIM}Progress: {scanned}/{total} ({pct}%){Colors.RESET}", end="")

    print(f"\r  {Colors.DIM}Progress: {total}/{total} (100%){Colors.RESET}")

    # Ringkasan
    print_section("Ringkasan Port Scan")

    if open_ports:
        open_ports.sort(key=lambda x: x["port"])

        table_rows = []
        for p in open_ports:
            risk_indicator = (
                f"{Colors.YELLOW}⚠ Ya{Colors.RESET}" if p["risk"]
                else f"{Colors.GREEN}✔ Tidak{Colors.RESET}"
            )
            table_rows.append([
                str(p["port"]),
                p["service"],
                f"{Colors.GREEN}OPEN{Colors.RESET}",
                risk_indicator
            ])

            results.append({
                "title": f"Port {p['port']} ({p['service']}) terbuka",
                "status": "PERHATIAN" if p["risk"] else "INFO",
                "detail": f"Port {p['port']}/{p['service']} terdeteksi terbuka pada {ip}",
                "recommendation": p["risk"] if p["risk"] else None,
            })

        print_table(["Port", "Service", "Status", "Risiko"], table_rows)

        # Statistik
        risky_count = sum(1 for p in open_ports if p["risk"])
        print(f"\n  {Colors.BOLD}Total port terbuka : {len(open_ports)}{Colors.RESET}")
        if risky_count:
            print(f"  {Colors.YELLOW}Port berisiko      : {risky_count}{Colors.RESET}")
    else:
        print_result("info", "Tidak ada port terbuka yang terdeteksi.")
        print(f"  {Colors.DIM}(Port mungkin difilter oleh firewall){Colors.RESET}")

    # Simpan laporan
    if results:
        report_path = save_report("port_scanner", clean_target, results)
        print(f"\n  {Colors.INFO}📄 Laporan disimpan: {report_path}{Colors.RESET}")

    return results
