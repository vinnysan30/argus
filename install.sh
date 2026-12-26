#!/usr/bin/env bash
set -e

echo "[*] Installing ARGUS dependencies..."
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update -y
  sudo apt-get install -y python3 nmap curl
fi

echo "[*] Installing ARGUS files..."
sudo mkdir -p /opt/argus
sudo cp "$(dirname "$0")/argus.py" /opt/argus/argus.py
sudo chmod +x /opt/argus/argus.py

sudo tee /usr/local/bin/argus >/dev/null << 'LAUNCHER'
#!/usr/bin/env bash
exec sudo python3 /opt/argus/argus.py "$@"
LAUNCHER
sudo chmod +x /usr/local/bin/argus

echo "[+] ARGUS installed. Run: argus"
