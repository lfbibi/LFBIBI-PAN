---
name: lingfeng-cloud-drive
description: 在 Muse 虚拟机部署「灵风AI云盘」私人网盘（FastAPI+SQLite+Cloudflare Tunnel），含完整功能、1033 自愈巡检与全部已知坑。用户要求部署私人云盘/网盘、修复 1033、或迭代云盘功能时使用。
---

# 灵风AI云盘部署技能

把 `cloud-drive/` 原封不动部署到 `~/workspace/muse-cloud-drive/`，即可得到与原版一致的私人云盘（V3.5）。

## 功能清单（原版全部功能）

- 登录/限流锁定/会话过期/CSRF；改密码（≥6 位，改后全会话失效自动退出）
- 上传/批量/拖拽/文件夹上传保结构/上传目标锁定；4MB 分片断点续传+SHA-256 校验；传输中心队列（并发2、暂停/取消/重试3次、刷新恢复）
- 文件夹/搜索/排序/类型筛选/分页200；网格/大图标/列表三视图；收藏/最近访问；右键菜单；拖动移动；移动/复制文件夹点选
- 预览：图片（放大/缩小/旋转/上下张）、视频/音频（22+24 种，ffmpeg 实时转码兜底）、PDF、文本 60+ 格式在线编辑（≤5MB，保存前自动备份旧版）、Office（docx/xlsx/xlsm/pptx 文字表格提取）
- 直链分享：/d/令牌/文件名 下载、/s/ 预览，可设过期/限次/密码/暂停/撤销/访问统计；文件夹直链打包 zip
- API 令牌（Bearer 调全部文件接口，不能改密码/不能生成新令牌）
- 离线下载（http/https 直链后台下载到当前文件夹，20GB 上限，内网拦截；磁力/BT 在 Muse VM 网络下不可用，不要加）
- 回收站（30 天自动彻底删除）；版本快照/恢复；重复文件检测+删除；批量打包 ZIP
- 备份：数据库每日自动备份保留7份；完整备份每周自动打包保留2份；备份中心导出下载
- 总览统计（真实磁盘 shutil.disk_usage，三类占用分开不重复计）、类型占用、7/30/90 天趋势、空间预警
- 黑金玻璃风深浅色；移动端抽屉导航+悬浮底部导航+长按多选；侧栏 72px 图标栏收缩；居中黑金自定义弹窗；存储血条
- PY 文件夹转 TVBox 配置 JSON（tools/regen_py_json.py，每日自动更新，DRIVE_DOMAIN 环境变量设域名）

## 用到的工具

- Python 3.12 + FastAPI + uvicorn + SQLite（独立 venv）
- 依赖见 cloud-drive/requirements.txt（fastapi/uvicorn/python-multipart/httpx/python-docx/openpyxl/python-pptx 等）
- ffmpeg（系统自带，转码预览用）
- cloudflared（Cloudflare Tunnel，公网入口）
- systemd（guest systemd 托管三服务）
- 前端零框架单文件 app/index.html；改前端后必须 node --check 验 JS 语法

## 部署步骤

1. 查环境：系统/Python/CPU/内存、`df -h`、`df -i`、端口占用。不要假设磁盘容量，不要清理 Muse 原有文件。
2. 复制 cloud-drive/ 到 ~/workspace/muse-cloud-drive/
3. 头像：把你自己的 Muse 头像复制为 cloud-drive/app/avatar.webp（谁安装显示谁的；不放则显示默认 👤）
4. `bash setup.sh`（建 venv、装依赖、生成随机 SECRET_KEY 与登录密码到 LOGIN.txt 权限600、建 data 目录）
5. 本机启动验证：`bash start.sh` 后 curl http://127.0.0.1:8770/health 应返回 ok；跑 tests/test_all.py 应 39/39（注意：cleanup.py 会删全部节点，正式数据上不要跑）
6. systemd 托管：`bash install-service.sh`（三服务 muse-cloud-drive 8770 / -edge 17844 / -tunnel，只绑 127.0.0.1，禁止直接公开管理端口）
7. 公网入口 Cloudflare Tunnel（需用户本人 Cloudflare 账号+域名，登录授权须用户完成）：
   ```bash
   # 下载 cloudflared 到 bin/
   curl -L -o bin/cloudflared https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64
   chmod +x bin/cloudflared
   # 登录授权（打开链接，用户本人选域名授权）
   ./bin/cloudflared tunnel login
   # 建隧道（生成 tunnel/<隧道ID>.json 凭据，权限600，勿外传）
   ./bin/cloudflared tunnel create muse-cloud-drive
   # 绑定域名（drive 换成你的子域名，example.com 换成你的域名）
   ./bin/cloudflared tunnel route dns muse-cloud-drive drive.example.com
   ```
   tunnel/config.yml（隧道ID/域名换成自己的）：
   ```yaml
   tunnel: <隧道ID>
   credentials-file: /home/hatch/workspace/muse-cloud-drive/tunnel/<隧道ID>.json
   ingress:
     - hostname: drive.example.com
       service: http://127.0.0.1:8770
     - service: http_status:404
   ```
   运行（install-service.sh 已含此命令）：
   ```bash
   ./bin/cloudflared tunnel --protocol http2 --edge 127.0.0.1:17844 --config tunnel/config.yml run
   ```
   ⚠️ Muse VM 出网经 egress HTTP 代理、UDP 被拦、直连 TLS 被拦截：QUIC 连不上、http2 直连 EOF，必须 `--protocol http2 --edge 127.0.0.1:17844`，由 tunnel/edge_forwarder.py 经代理 CONNECT 到 region1/region2.v2.argotunnel.com:7844（代理地址从环境变量 https_proxy 读，勿把带凭据代理地址写进文件/聊天）。已有 Worker 不要动。
8. 交付：访问地址、登录方式（密码在 LOGIN.txt）、实际磁盘容量、数据路径、服务状态、测试结果、备份恢复方式、未实现功能。无法验证的明确标注，不得假装成功。

## ⚠️ 1033 与巡检（必读）

- Muse 虚拟机会被系统替换（更新频繁，可能每小时，无固定周期；实测一天三次，间隔约 1–2 小时）。替换后 /etc 下三服务 unit 全部丢失，公网报 **Error 1033**，数据在 workspace 不丢。
- 恢复：重跑 `bash install-service.sh`，约 15 秒公网恢复。
- **巡检建议每 5 分钟一次**（cron）：查本机 8770 与公网 /health，都 ok 安静；异常 restart；unit 不存在跑 install-service.sh 重装。30 分钟巡检最长断半小时，10 分钟仍偏长，5 分钟是实测最划算的平衡。
- 巡检红线：不改 data、不公开端口、不外传 tunnel/.env 凭据。

## 已知坑

- 本地 httpx 调本机/公网需 trust_env=False 或清空 NO_PROXY，否则走代理失败
- 存储名是 UUID 无扩展名：openpyxl/docx/pptx 须传文件对象 open(path,"rb") 不能传路径
- 路由装饰器不要叠错（曾把 /avatar.webp 叠在 / 上致首页变图片）
- 页面 Cache-Control no-cache，更新后刷新即新版
- 数据库备份只备库；完整备份 tar.gz 含文件，恢复需手动解包
- 转码预览不支持拖进度；Office 预览不还原图片排版，老 .doc/.xls/.ppt 不支持
- 直链无密码时靠长随机 token，拿到链接即可下载，提醒用户
- 凭据不进聊天/记忆/普通文档，只记存放位置

## 脱敏说明

本包只含代码与流程：无密码、无隧道凭据、无直链、无文件数据。setup.sh 现场生成随机密钥密码；域名用 DRIVE_DOMAIN 环境变量注入。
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
