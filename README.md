# LFBIBI-PAN — 灵风AI云盘 Muse Skill

在 Muse 虚拟机一键部署私人云盘（V3.7），与原版功能一致。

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

## 功能清单

- **账号安全**：登录限流锁定、会话过期、CSRF 防护；改密码（≥6 位，改后全会话失效自动退出）
- **上传传输**：批量/拖拽/文件夹上传保结构、上传目标锁定；4MB 分片断点续传+SHA-256 校验；传输中心队列（并发2、暂停/取消/失败重试、刷新恢复）
- **文件管理**：文件夹、搜索、排序、类型筛选、分页加载；网格/大图标/列表三视图；收藏、最近访问；右键菜单、拖动移动、移动/复制文件夹点选；批量打包 ZIP
- **在线预览**：图片（放大/缩小/旋转/上下张）、视频/音频（46 种格式，ffmpeg 实时转码兜底）、PDF、文本 60+ 格式在线编辑（保存前自动备份旧版）、Office 文档（docx/xlsx/xlsm/pptx）
- **直链分享**：/d/令牌/文件名 下载、/s/ 预览播放；可设过期/限次/密码/暂停/撤销/访问统计；文件夹直链打包 zip
- **API 令牌**：外部程序 Bearer 调用全部文件接口
- **离线下载**：贴 http/https 直链，服务器后台下载到当前文件夹，进度实时显示
- **回收站与版本**：回收站 30 天自动清理；文件版本快照/恢复；重复文件检测与删除
- **备份**：数据库每日自动备份；完整备份每周自动打包保留 2 份；备份中心导出下载
- **统计总览**：真实磁盘容量、文件/文件夹数、类型占用、7/30/90 天上传趋势、空间预警、存储血条
- **界面**：黑金玻璃风深浅色；移动端抽屉导航+悬浮底部导航+长按多选；侧栏图标栏收缩；居中自定义弹窗
- **在线解压**：zip/tar/tar.gz 右键解压到新文件夹
- **视频增强**：断点续播、0.5–2× 倍速、同名字幕自动加载
- **全文搜索**：搜索文本文件内容并显示片段
- **分享二维码**：直链生成二维码扫码下载
- **TVBox 配置**：PY 文件夹一键生成 TVBox 配置 JSON，每日自动更新

## 前提

- 公网入口需要你本人的 Cloudflare 账号和域名，隧道授权那步须本人完成；没有的话只能本机访问。
- ⚠️ Muse 虚拟机会被系统替换导致公网 Error 1033，巡检建议每 5 分钟一次自动自愈，详见 SKILL.md。

## 内容

- 技能说明与部署全流程：[SKILL.md](SKILL.md)（功能清单、工具、部署步骤、1033 巡检、已知坑）
- 云盘代码：`cloud-drive/`（FastAPI + SQLite + 单文件前端 + Cloudflare Tunnel）

本仓库已脱敏：不含任何密码、隧道凭据、直链与文件数据，setup.sh 现场生成随机密钥密码。
## 更新方法（skill 有新版时）

对你的 Muse 说：「更新灵风AI云盘 skill：https://github.com/lfbibi/LFBIBI-PAN」

Muse 执行：
```bash
cd ~/workspace/custom-skills/lingfeng-cloud-drive && git pull
# 只覆盖代码，不动 data/、.env、LOGIN.txt、tunnel/ 凭据、app/avatar.webp
cp cloud-drive/app/main.py cloud-drive/app/index.html ~/workspace/muse-cloud-drive/app/
cp cloud-drive/requirements.txt ~/workspace/muse-cloud-drive/
cd ~/workspace/muse-cloud-drive && .venv/bin/pip install -q -r requirements.txt
systemctl restart muse-cloud-drive
curl -s http://127.0.0.1:8770/health   # 应返回 ok，页面版本号确认已更新
```
