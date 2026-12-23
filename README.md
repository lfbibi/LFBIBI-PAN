# LFBIBI-PAN — 灵风AI云盘 Muse Skill

在 Muse 虚拟机一键部署私人云盘（V3.5），与原版功能一致。

- 技能说明与部署全流程：[SKILL.md](SKILL.md)
- 云盘代码：`cloud-drive/`（FastAPI + SQLite + 单文件前端 + Cloudflare Tunnel）
- 快速开始：复制 `cloud-drive/` 到 `~/workspace/muse-cloud-drive/`，运行 `bash setup.sh`，再按 SKILL.md 配置 systemd 与隧道。

⚠️ Muse 虚拟机会被系统替换导致公网 Error 1033，巡检建议每 5 分钟一次自动自愈，详见 SKILL.md。

本仓库已脱敏：不含任何密码、隧道凭据、直链与文件数据。
