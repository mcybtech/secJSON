#!/bin/bash
# ==============================================================================
# SecJSON Linux Build & Packaging Script
# Produces a self-contained, air-gapped Linux standalone desktop executable.
# ==============================================================================

set -e

# Resolve script directory so script safely runs from any working directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "=== SecJSON Linux Build Script ==="
echo "[*] Working directory: $SCRIPT_DIR"

# Check Python 3
if ! command -v python3 &> /dev/null; then
    echo "[!] Error: python3 is required. Please install Python 3.9+."
    exit 1
fi

echo "[*] Python version: $(python3 --version)"

# Check or install python3-tk on Debian/Ubuntu/Fedora/Arch if needed
if python3 -c "import tkinter" &> /dev/null; then
    echo "[+] Tkinter is available."
else
    echo "[!] Tkinter not found. Attempting to install (requires sudo)..."
    if command -v apt-get &> /dev/null; then
        sudo apt-get update && sudo apt-get install -y python3-tk
    elif command -v dnf &> /dev/null; then
        sudo dnf install -y python3-tkinter
    elif command -v pacman &> /dev/null; then
        sudo pacman -S --noconfirm tk
    else
        echo "[!] Please install python3-tk manually for your distribution."
        exit 1
    fi
fi

# Ensure PyInstaller is installed (handles modern PEP 668 externally-managed environments)
if ! command -v pyinstaller &> /dev/null; then
    echo "[*] Installing PyInstaller..."
    python3 -m pip install --upgrade pyinstaller --break-system-packages 2>/dev/null || \
    python3 -m pip install --upgrade pyinstaller 2>/dev/null || \
    python3 -m pip install --user --upgrade pyinstaller
fi

# Clean previous build artifacts strictly inside project folder
echo "[*] Cleaning old build artifacts..."
rm -rf "$SCRIPT_DIR/build" "$SCRIPT_DIR/dist" "$SCRIPT_DIR/SecJSON.spec"

# Collect data assets that actually exist
DATA_ARGS=()
for f in "brand_logo.png" "brand_logo_36.png" "brand_logo_24.png"; do
    if [ -f "$SCRIPT_DIR/$f" ]; then
        DATA_ARGS+=(--add-data "$SCRIPT_DIR/$f:.")
    fi
done

# Build single-file Linux binary
echo "[*] Building standalone Linux binary with PyInstaller..."
pyinstaller \
    --onefile \
    --windowed \
    --name SecJSON \
    --clean \
    "${DATA_ARGS[@]}" \
    "$SCRIPT_DIR/secjson.py"

# Set executable permissions
chmod +x "$SCRIPT_DIR/dist/SecJSON"

echo "=============================================================================="
echo "[SUCCESS] Standalone Linux executable built: $SCRIPT_DIR/dist/SecJSON"
echo "Binary size: $(du -h "$SCRIPT_DIR/dist/SecJSON" | cut -f1)"
echo "Run it with: $SCRIPT_DIR/dist/SecJSON"
echo "=============================================================================="
