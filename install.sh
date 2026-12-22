#!/bin/bash
set -euo pipefail

echo "========================================="
echo "   FuzzPickle Installer"
echo "========================================="

# Disk space sanity check (need ~1.5 GB for Rust build + deps)
AVAIL_MB=$(df -Pm . | awk 'NR==2 {print $4}')
if [ "${AVAIL_MB:-0}" -lt 1500 ]; then
    echo "[!] Only ${AVAIL_MB} MB free. Need ~1500 MB for Rust build + Python deps."
    echo "[!] Free up space and re-run." 
    exit 1
fi

# 1. Rust
if ! command -v cargo >/dev/null 2>&1; then
    echo "[*] Installing Rust..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    # shellcheck disable=SC1091
    source "$HOME/.cargo/env"
else
    echo "[+] Rust already installed."
fi

# 2. Python venv
echo "[*] Setting up Python virtual environment..."
python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate

# 3. Python deps
echo "[*] Installing Python dependencies..."
pip install --upgrade pip || { echo "[!] pip upgrade failed"; exit 1; }
pip install -r requirements.txt || { echo "[!] pip install failed"; exit 1; }

# 4. Rust fuzzer
if [ ! -f "pickle-fuzzer/target/release/pickle-fuzzer" ]; then
    if [ ! -d "pickle-fuzzer" ]; then
        echo "[*] Cloning pickle-fuzzer..."
        git clone https://github.com/cisco-ai-defense/pickle-fuzzer.git || { echo "[!] clone failed"; exit 1; }
    fi
    echo "[*] Building pickle-fuzzer (this takes a few minutes)..."
    ( cd pickle-fuzzer && cargo build --release ) || { echo "[!] cargo build failed — see errors above"; exit 1; }
else
    echo "[+] Fuzzer binary already built."
fi

# 5. Smoke test
echo "[*] Smoke test..."
source .venv/bin/activate
python3 fuzzpickle.py --help >/dev/null || { echo "[!] CLI smoke test failed"; exit 1; }

echo "========================================="
echo "   INSTALLATION COMPLETE!"
echo "   Activate: source .venv/bin/activate"
echo "========================================="
