#!/bin/bash
# Universal Installer for Mutation Engine
echo "[*] Detecting package manager..."

if command -v apt-get &> /dev/null; then
    sudo apt-get update && sudo apt-get install -y python3-venv python3-dev build-essential cmake
elif command -v dnf &> /dev/null; then
    sudo dnf install -y python3-devel gcc-c++ cmake make
elif command -v pacman &> /dev/null; then
    sudo pacman -S --noconfirm python gcc cmake make
fi

echo "[*] Creating virtual environment..."
python3 -m venv venv
source venv/bin/activate

echo "[*] Installing dependencies..."
pip install --upgrade pip
pip install -r requirements.txt

echo "[+] Setup complete. Run with: source venv/bin/activate && python3 semantic_swap.py --help"