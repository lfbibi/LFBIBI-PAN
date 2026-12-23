#!/bin/bash
# VM 重启/更新后 /etc 下的 unit 会丢失，重跑本脚本即可恢复（数据在 workspace 持久目录）
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
cat > /etc/systemd/system/muse-cloud-drive.service <<UNIT
[Unit]
Description=Muse Cloud Drive
After=network.target
[Service]
WorkingDirectory=$DIR
ExecStart=$DIR/start.sh
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
KillMode=control-group
StandardOutput=append:$DIR/logs/service.log
StandardError=append:$DIR/logs/service.log
[Install]
WantedBy=default.target
UNIT
cat > /etc/systemd/system/muse-cloud-drive-edge.service <<UNIT
[Unit]
Description=Muse Cloud Drive tunnel edge forwarder (via egress proxy CONNECT)
After=network.target
[Service]
WorkingDirectory=$DIR
ExecStart=/usr/bin/python3 $DIR/tunnel/edge_forwarder.py
Restart=on-failure
RestartSec=3
TimeoutStopSec=10
KillMode=control-group
StandardOutput=append:$DIR/logs/forwarder.log
StandardError=append:$DIR/logs/forwarder.log
[Install]
WantedBy=default.target
UNIT
cat > /etc/systemd/system/muse-cloud-drive-tunnel.service <<UNIT
[Unit]
Description=Muse Cloud Drive Cloudflare Tunnel
After=network.target muse-cloud-drive.service muse-cloud-drive-edge.service
Requires=muse-cloud-drive-edge.service
[Service]
WorkingDirectory=$DIR
ExecStart=$DIR/bin/cloudflared tunnel --protocol http2 --edge 127.0.0.1:17844 --config $DIR/tunnel/config.yml run
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
KillMode=control-group
StandardOutput=append:$DIR/logs/tunnel.log
StandardError=append:$DIR/logs/tunnel.log
[Install]
WantedBy=default.target
UNIT
systemctl daemon-reload
systemctl enable --now muse-cloud-drive.service muse-cloud-drive-edge.service muse-cloud-drive-tunnel.service
systemctl --no-pager status muse-cloud-drive.service muse-cloud-drive-edge.service muse-cloud-drive-tunnel.service | grep -E 'Active:'
