#!/bin/bash
# ──────────────────────────────────────────────────────
#  install.sh - SecAudit Installer untuk Termux
# ──────────────────────────────────────────────────────
#  Script ini menginstal semua dependensi yang diperlukan
#  untuk menjalankan SecAudit di Termux.
#
#  Penggunaan:
#    chmod +x install.sh
#    ./install.sh
# ──────────────────────────────────────────────────────

set -e  # Berhenti jika ada error

# Warna
RED='\033[91m'
GREEN='\033[92m'
YELLOW='\033[93m'
CYAN='\033[96m'
BOLD='\033[1m'
RESET='\033[0m'

# Banner
echo -e "${CYAN}${BOLD}"
echo "  ╔══════════════════════════════════════════╗"
echo "  ║     SecAudit Installer for Termux        ║"
echo "  ╚══════════════════════════════════════════╝"
echo -e "${RESET}"

# Deteksi environment
echo -e "${CYAN}[*] Mendeteksi environment...${RESET}"

IS_TERMUX=false
if [ -d "/data/data/com.termux" ]; then
    IS_TERMUX=true
    echo -e "${GREEN}  ✔ Terdeteksi: Termux${RESET}"
else
    echo -e "${YELLOW}  ⚠ Bukan Termux, menggunakan mode Linux standar${RESET}"
fi

# Update paket
echo -e "\n${CYAN}[1/4] Mengupdate paket...${RESET}"
if [ "$IS_TERMUX" = true ]; then
    pkg update -y && pkg upgrade -y
else
    echo -e "${YELLOW}  ⚠ Melewati update paket (bukan Termux)${RESET}"
fi

# Install Python
echo -e "\n${CYAN}[2/4] Memeriksa Python...${RESET}"
if command -v python3 &>/dev/null; then
    PYTHON_VERSION=$(python3 --version 2>&1)
    echo -e "${GREEN}  ✔ Python sudah terinstal: ${PYTHON_VERSION}${RESET}"
else
    echo -e "${YELLOW}  ⚠ Python3 tidak ditemukan, menginstal...${RESET}"
    if [ "$IS_TERMUX" = true ]; then
        pkg install python -y
    else
        echo -e "${RED}  ✘ Silakan instal Python3 secara manual${RESET}"
        exit 1
    fi
fi

# Install pip dependencies
echo -e "\n${CYAN}[3/4] Menginstal dependensi Python...${RESET}"
if [ -f "requirements.txt" ]; then
    pip install -r requirements.txt
    echo -e "${GREEN}  ✔ Dependensi Python terinstal${RESET}"
else
    echo -e "${RED}  ✘ requirements.txt tidak ditemukan${RESET}"
    exit 1
fi

# Buat direktori yang diperlukan
echo -e "\n${CYAN}[4/4] Membuat direktori...${RESET}"
mkdir -p reports logs
echo -e "${GREEN}  ✔ Direktori 'reports/' dibuat${RESET}"
echo -e "${GREEN}  ✔ Direktori 'logs/' dibuat${RESET}"

# Buat executable
chmod +x main.py

# Selesai
echo -e "\n${GREEN}${BOLD}"
echo "  ╔══════════════════════════════════════════╗"
echo "  ║       ✔ Instalasi Berhasil!              ║"
echo "  ╠══════════════════════════════════════════╣"
echo "  ║                                          ║"
echo "  ║   Jalankan SecAudit:                     ║"
echo "  ║   $ python3 main.py                      ║"
echo "  ║                                          ║"
echo "  ╚══════════════════════════════════════════╝"
echo -e "${RESET}"
