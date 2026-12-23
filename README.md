# LFBIBI-PAN — 灵风AI云盘 Muse Skill

在 Muse 虚拟机一键部署私人云盘（V3.5），与原版功能一致。

## 在其他 Muse 上安装

把这句话发给你的 Muse：

> 安装这个 skill：https://github.com/lfbibi/LFBIBI-PAN ，克隆到 ~/workspace/custom-skills/lingfeng-cloud-drive/，然后按 SKILL.md 部署云盘

它会自己克隆仓库、读 SKILL.md、运行 setup.sh 完成部署。

手动安装（Muse 执行）：

```bash
git clone https://github.com/lfbibi/LFBIBI-PAN.git ~/workspace/custom-skills/lingfeng-cloud-drive
cp -r ~/workspace/custom-skills/lingfeng-cloud-drive/cloud-drive ~/workspace/muse-cloud-drive
cd ~/workspace/muse-cloud-drive && bash setup.sh
```

然后按 [SKILL.md](SKILL.md) 配置 systemd 与 Cloudflare Tunnel。

## 前提

- 公网入口需要你本人的 Cloudflare 账号和域名，隧道授权那步须本人完成；没有的话只能本机访问。
- ⚠️ Muse 虚拟机会被系统替换导致公网 Error 1033，巡检建议每 5 分钟一次自动自愈，详见 SKILL.md。

## 内容

- 技能说明与部署全流程：[SKILL.md](SKILL.md)（功能清单、工具、部署步骤、1033 巡检、已知坑）
- 云盘代码：`cloud-drive/`（FastAPI + SQLite + 单文件前端 + Cloudflare Tunnel）

本仓库已脱敏：不含任何密码、隧道凭据、直链与文件数据，setup.sh 现场生成随机密钥密码。
