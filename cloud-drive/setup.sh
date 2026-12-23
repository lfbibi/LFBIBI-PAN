#!/bin/bash
# 一键初始化：venv + 依赖 + 随机密钥/密码 + 数据目录
set -e
cd "$(dirname "$0")"
python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt
mkdir -p data/files data/trash data/tmp data/backups data/thumbs logs bin tunnel
if [ ! -f .env ]; then
.venv/bin/python - <<'PY'
import secrets, hashlib, pathlib
pw = secrets.token_urlsafe(12)
salt = secrets.token_bytes(16)
h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600000)
env = f"""SECRET_KEY={secrets.token_hex(32)}
ADMIN_USERNAME=admin
ADMIN_PASSWORD_HASH=pbkdf2_sha256$600000${salt.hex()}${h.hex()}
SESSION_TTL_SECONDS=86400
MAX_UPLOAD_BYTES=21474836480
HOST=127.0.0.1
PORT=8770
"""
pathlib.Path(".env").write_text(env)
pathlib.Path("LOGIN.txt").write_text(f"用户名: admin\n密码: {pw}\n")
print("已生成 .env 与 LOGIN.txt（密码见 LOGIN.txt，勿外传）")
PY
chmod 600 .env LOGIN.txt
fi
echo "初始化完成。启动: bash install-service.sh（需 systemd）或 bash start.sh"
