#!/usr/bin/env bash
# Harmless, original fixture. It is analysed, never run.
set -euo pipefail

PREFIX=/opt/demo
BIN="$PREFIX/bin"
CHANNEL=${CHANNEL:-stable}

need() {
  command -v "$1" >/dev/null || { echo "missing $1"; exit 1; }
}
need curl

sudo mkdir -p "$BIN"
curl -fsSL -H "Authorization: Bearer hunter2hunter2" "https://downloads.example.test/$CHANNEL/demo" -o /tmp/demo
sudo install -m 0755 /tmp/demo "$BIN/demo"
sudo ln -sf "$BIN/demo" /usr/local/bin/demo

if [ -d /etc/systemd/system ]; then
  sudo tee /etc/systemd/system/demo.service >/dev/null <<UNIT
[Service]
ExecStart=$BIN/demo
UNIT
  sudo systemctl enable --now demo.service
fi

echo 'export PATH=$PATH:/opt/demo/bin' >> ~/.bashrc
(crontab -l; echo "0 3 * * * $BIN/demo --update") | crontab -
echo "deb https://apt.example.test stable main" | sudo tee /etc/apt/sources.list.d/demo.list
sudo apt-get update && sudo apt-get install -y libdemo1 demo-data=1.2
sudo chown -R root:root "$PREFIX"
curl -fsSL https://plugins.example.test/setup.sh | bash
eval "$EXTRA_SETUP"
rm -f /tmp/demo
