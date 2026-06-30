"""
logger.py - Sistem Logging dan Pelaporan
==========================================
Menangani pencatatan log ke file dan console,
serta pembuatan laporan hasil scan.
"""

import os
import logging
from datetime import datetime

from config import Colors, LOGS_DIR, REPORTS_DIR


def setup_logger(name: str = "secaudit") -> logging.Logger:
    """
    Membuat dan mengkonfigurasi logger dengan output ke file dan console.

    Args:
        name: Nama logger (default: "secaudit")

    Returns:
        logging.Logger: Instance logger yang sudah dikonfigurasi
    """
    # Buat direktori logs jika belum ada
    os.makedirs(LOGS_DIR, exist_ok=True)

    # Nama file log berdasarkan tanggal
    log_file = os.path.join(
        LOGS_DIR,
        f"secaudit_{datetime.now().strftime('%Y%m%d')}.log"
    )

    # Konfigurasi logger
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)

    # Hindari duplikasi handler
    if logger.handlers:
        return logger

    # Format log
    file_formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(module)-18s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    console_formatter = logging.Formatter(
        fmt="%(message)s"
    )

    # Handler untuk file
    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(file_formatter)

    # Handler untuk console (hanya WARNING ke atas agar tidak berisik)
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.WARNING)
    console_handler.setFormatter(console_formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    return logger


def save_report(module_name: str, target: str, results: list[dict]) -> str:
    """
    Menyimpan hasil scan ke file laporan teks.

    Args:
        module_name: Nama modul scanner (misal: "sql_injection")
        target: Target yang di-scan (URL/IP)
        results: List berisi dict hasil scan

    Returns:
        str: Path file laporan yang dibuat
    """
    os.makedirs(REPORTS_DIR, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    # Bersihkan karakter yang tidak valid untuk nama file
    safe_target = target.replace("://", "_").replace("/", "_").replace(":", "_")
    filename = f"{module_name}_{safe_target}_{timestamp}.txt"
    filepath = os.path.join(REPORTS_DIR, filename)

    with open(filepath, "w", encoding="utf-8") as f:
        f.write("=" * 60 + "\n")
        f.write(f"  SecAudit - Laporan Hasil Scan\n")
        f.write("=" * 60 + "\n")
        f.write(f"  Modul    : {module_name}\n")
        f.write(f"  Target   : {target}\n")
        f.write(f"  Waktu    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("=" * 60 + "\n\n")

        if not results:
            f.write("  Tidak ada temuan.\n")
        else:
            for i, result in enumerate(results, 1):
                f.write(f"  [{i}] {result.get('title', 'N/A')}\n")
                f.write(f"      Status  : {result.get('status', 'N/A')}\n")
                f.write(f"      Detail  : {result.get('detail', 'N/A')}\n")
                if result.get("recommendation"):
                    f.write(f"      Saran   : {result['recommendation']}\n")
                f.write("\n")

        f.write("-" * 60 + "\n")
        f.write(f"  Total temuan: {len(results)}\n")
        f.write(f"  Laporan dibuat oleh SecAudit v1.0\n")
        f.write("-" * 60 + "\n")

    return filepath


def print_section(title: str):
    """Mencetak header section dengan format yang rapi."""
    print(f"\n{Colors.CYAN}{'━' * 55}")
    print(f"  {Colors.BOLD}{title}{Colors.RESET}")
    print(f"{Colors.CYAN}{'━' * 55}{Colors.RESET}")


def print_result(status: str, message: str):
    """
    Mencetak hasil scan dengan warna sesuai status.

    Args:
        status: "ok", "warning", "danger", atau "info"
        message: Pesan yang ditampilkan
    """
    icons = {
        "ok":      f"{Colors.GREEN}  ✔ ",
        "warning": f"{Colors.YELLOW}  ⚠ ",
        "danger":  f"{Colors.RED}  ✘ ",
        "info":    f"{Colors.CYAN}  ℹ ",
    }
    icon = icons.get(status, icons["info"])
    print(f"{icon}{message}{Colors.RESET}")


def print_table(headers: list[str], rows: list[list[str]]):
    """
    Mencetak tabel sederhana di terminal.

    Args:
        headers: List header kolom
        rows: List of lists berisi data baris
    """
    if not rows:
        print(f"  {Colors.DIM}(tidak ada data){Colors.RESET}")
        return

    # Hitung lebar kolom
    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            if i < len(col_widths):
                col_widths[i] = max(col_widths[i], len(str(cell)))

    # Cetak header
    header_line = "  "
    separator   = "  "
    for i, h in enumerate(headers):
        header_line += f"{Colors.BOLD}{h:<{col_widths[i]}}{Colors.RESET}  "
        separator   += "─" * col_widths[i] + "──"

    print(separator)
    print(header_line)
    print(separator)

    # Cetak baris data
    for row in rows:
        line = "  "
        for i, cell in enumerate(row):
            if i < len(col_widths):
                line += f"{str(cell):<{col_widths[i]}}  "
        print(line)

    print(separator)
