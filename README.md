# F31 Pro 极简独立短信转发机

把十几二十块钱的中兴微 4G 随身 WiFi 改造成 **插充电头即用的独立短信转发器**：
**零流量卡**也能靠连家里 WiFi 把验证码秒推到手机，278 KB 单文件、约 1 W 待机、无云控、无广告。

> 实测设备：中兴 **F31 Pro**（`ZX297520V3` / ARMv7 软浮点 / Linux 3.4 / 22 MB RAM / 24 MiB userdata）
> 实测卡：**HahaSIM**（3HK 境外卡，漫游中国联通，无流量套餐）

---

## 为什么做这个

市面上同类方案大多假设「卡自带流量走 4G 推」或「插在软路由上由宿主机联网」。而境外保号卡、纯收码卡通常**没有流量套餐**，只能借家里 WiFi 出网。

中兴微这类棒子出厂被阉割了 WiFi 客户端能力（只留 `hostapd` 开热点，没有 `wpa_supplicant`，后台也删了中继入口），所以需要自己补齐：

1. 驱动层其实保留了 `wlan0-vxd` 这个 **managed(STA) 虚拟接口**，且支持 `AP + STA` 并发；
2. 交叉编译一份 **ARMv7 软浮点静态 `wpa_supplicant`**（仅 nl80211，413 KB）即可连上级 WiFi；
3. 关掉自身热点消除同射频分时切换，延迟从 50~170 ms 降到 **1~2 ms**；
4. 禁掉 4G 数据拨号，避免 `wan1` 抢走默认网关。

---

## 功能

### 短信
- **AT 直读 SIM 卡**（`AT+CMGR`），绕开原厂后台短信库容量 0/0 的问题
- 完整 **PDU 解码**：GSM-7 / UCS-2 / 8-bit、UDH 长短信自动拼接（最多 8 段）、字母数字发件人
- **验证码智能提取**（中英关键词 + 长度校验，避免误抓年份/订单号）
- 收到即落盘归档（原子写入），再清 SIM 卡槽，防 40 条满卡拒收
- 坏 PDU 也不会卡死卡槽：归档原始 HEX 后照样清理
- 网页查看/搜索/**仅看验证码**/复制/删除/**手动重推**，以及**网页发短信**

### 推送渠道（可同时启用，互不影响）
| 渠道 | 说明 |
| --- | --- |
| **QQ 官方机器人** | 手机 QQ **一键扫码绑定**，自动解密填入 AppID/Secret/openid，自带防 `40054005` 链接拦截 |
| **SMTP 邮箱直发** | 原生 SMTPS(465)/STARTTLS(587)，QQ/163/Gmail 预设，配合微信「QQ邮箱提醒」免费无限量 |
| **Bark** | iOS 强提醒 + 验证码自动复制 |
| **ntfy** | 免注册，可一键生成随机私密主题，支持自建 |
| **钉钉 / 企业微信 / 飞书** | 群机器人，支持加签 |
| **Telegram Bot** | 支持自定义反代 API |
| **PushPlus** | 微信服务号 |
| **自定义 Webhook** | 模板变量 `{{sender}} {{content}} {{code}} {{time}} {{phone}}`，可接 NapCat/OneBot/Server酱 |

- **断网补推队列**：推送失败先落盘不丢，网络恢复后按 30s→60s→120s→240s→480s 退避**只重推失败渠道**，最多 5 次
- **PDU 去重环**（128 条）：关闭「自动清卡槽」时也不会重复推送

### 网页后台（8080）
- 响应式 + 自动深色模式，全站预 Gzip（传输约 17 KB）
- **4 并发 HTTP**：测试推送/扫描 WiFi 时页面不卡
- 顶部实时状态：本机号、运营商、信号强度条、WiFi 连接、运行时长、待补推数量
- **可选访问密码**（HttpOnly 随机令牌 Cookie，默认关闭）
- **AT 调试终端** + 运行日志（自动刷新 / 复制 / 清空）

### 系统精简与省电
- 关原厂云控 `tw_cloudc`、关自身 AP 热点、禁 4G 数据拨号
- 固化全频段解锁 + `VOICE_SUPPORT=1` + 锁运营商，避免盲搜耗电
- 灭指示灯、关无线口 IPv6（连公网 IPv6 路由器也不暴露、不响应 Ping）
- 基带看门狗：掉网自动重锁 PLMN；WiFi 掉线自动重连 + 自动 DHCP + 自动校时

---

## 运营商与 VoLTE / IMS 兼容性

### 结论速查

| 运营商 | 收短信是否需要 VoLTE | 本方案支持情况 |
| --- | --- | --- |
| **中国联通** | **不需要**（LTE + SGs 回落即可） | ✅ 已实测（境外卡漫游联通 `46001`） |
| **中国移动** | 多数地区不需要（SGs），偏远 2G 退网区可能需 | ✅ 理论支持，未实卡验证 |
| **中国电信** | **通常需要**（CDMA 已退网，短信走 IMS） | ⚠️ 需外挂 `zxct-ims`，见下文 |
| **中国广电** | **需要**（纯 VoLTE 网络，无 2G/3G 兜底） | ⚠️ 需外挂 `zxct-ims`，未验证 |

### 原厂固件被关掉了什么

这台 F31 Pro 的 NV 出厂配置里，VoLTE 相关开关是**全部关闭**的：

```text
volte_switch=no      # VoLTE 总开关关闭
NET_IMS_CAP=0        # 基带不上报 IMS 能力
IMS_APN=             # IMS APN 为空
SMS_OVER_IP=1        # 短信走 IP（但因上面两项关闭而实际不生效）
```

程序启动时会尝试 `AT+ZSET="VOICE_SUPPORT",1` 打开语音/短信域支持，这足以让**联通/移动走 CS/SGs 短信域**正常收发；但它**不会**让基带自己去注册 IMS。

另外这版固件（`F31_Pro_DVY_1C030X_T3_58006`）里**没有打包 `ccapp`**（原厂 VoLTE 语音进程），所以靠改 NV 是打不开 VoLTE 的。

### 电信卡 / 纯 VoLTE 卡怎么办

需要用社区的开源**用户态 IMS 实现** `zxct-ims`，在设备上自己完成 AKA 鉴权 + SIP REGISTER，然后通过 IMS 收发短信。参考项目：

**[a8ec29b/zxic-chnct-ims](https://github.com/a8ec29b/zxic-chnct-ims)**（GPL-3.0）是目前的参考实现：

- 默认启用 `telecom` / `unicom` / `mobile` / `broadnet` 四家，可用 `operators=telecom` 收窄
- SIM 命令先试 **ZSIM** 再试 **CSIM**，每种格式依次尝试设备内部 AT 与原厂 Web AT，成功后固定通路
- 鉴权挑战与候选状态存于 `/mnt/userdata/zxct-ims-start/aka.state`（权限 0600）
- 发送支持 GSM7 / UCS2 / 最多 5 段，每段收到 `RP-ACK` 才标记成功
- 自带原厂后台**页面注入**（显示 IMS 状态按钮）与 HTTP API：`GET /status`、`POST /send`、`GET /send/<id>`、`POST /reregister`（端口 `18765`~`18772` 自选，需 `X-Auth-Token`）
- 配置在 `/mnt/userdata/smsims/smsims.conf`，关键项：`operators`、`smsc`、`sms_db`、`api_port`、`api_token`、`webinject`

> 作者自述测试范围：友猫 / 讯优 / 新讯 4G 棒子、格行快充充电宝、纽曼电池机；**不保证中兴微方案通杀**。项目声明大量代码由 AI 生成、未经完整人工 Review，请自行评估风险。其 IMS 实现参考了 [damonto/ims-go](https://github.com/damonto/ims-go)。

另有一个打包版工具链（V2.1，含 `zxct-ims-slim` **仅 101 KB** 与 `supervisor.sh`），思路与本项目一致：走 NV `path_sh` 钩子自启、不修改只读根分区。其精简版**动态链接设备自带的 `/lib/libsqlite.so`**（273644 字节，已核对与打包版逐字节一致），因此占用极小。

集成要点（供以后换电信卡时参考）：

1. 精简版 `zxct-ims-slim` 依赖设备自带的 `/lib/libsqlite.so`（273644 字节，与打包版逐字节一致，可直接动态链接）；
2. 配置写在 `/mnt/userdata/smsims/smsims.conf`，用 `operators=telecom` 收窄启用的运营商；
3. 它自己会读 SIM 身份、完成 AKA 鉴权与 SIP REGISTER，短信按原厂格式写入 `/etc_rw/sms.db`；
4. 与本项目**不冲突**：本方案走 `AT+CMGR` 直读卡槽，IMS 方案走数据库，两者可共存也可二选一；
5. 它需要默认路由存在才会启动，本方案的 `wpa_supplicant` + `dhcp.sh` 恰好提供了这个前提；
6. 它要求 SIM 在启动时已就绪，否则进程可能直接退出；若与本方案同时开机，建议配 `supervisor.sh` 做延迟重试。

> **为什么本方案默认不内置 IMS**：IMS 会额外占用约 100 KB 闪存和数 MB 内存，并常驻一个 SIP 状态机；对联通/移动这类走 SGs 就能收短信的卡属于纯粹浪费。**按卡选配**才符合“一机一做”的定位。

### 自己验证当前卡的短信域状态

网页「调试与日志」页执行：

```text
AT+CEREG?      → 返回 ,1 或 ,5 表示 LTE 已注网
AT+CREG?       → 返回 ,1 或 ,5 表示 CS（短信）域已注网 ← 关键
AT^SYSCONFIG?  → 应含 ,1,2（允许漫游）
AT+CNUM        → 读本机号码
AT+CSCA?       → 读短信中心号码
```

**`AT+CREG?` 是 `,5`（漫游已注册）或 `,1`（本地已注册）就说明短信域通了**，此时不开 VoLTE 也能正常收短信。如果一直是 `,2`（正在搜网）或 `,0`（未注册），先检查：

- `AT+ZLTEBAND?` 是否返回含 `149,0,0,0,226,1`（FDD 频段已解锁）
- 漫游开关：`AT^SYSCONFIG=2,0,1,2`
- 运营商锁定是否正确（境外卡漫游国内建议锁 `46001`，或留空自动）

---

## 目录结构

```
bin/
  f31_smsd          278 KB  主程序（静态，内嵌精简 mbedTLS + Gzip 网页 + 二维码编码）
  wpa_supplicant    413 KB  nl80211 极简静态版 WiFi STA 客户端
scripts/
  global.sh         开机钩子：借 NV path_sh 自启，零修改只读根分区
  start.sh          关 IPv6 / 灭灯 / 单实例启动
  stop.sh           停止服务
  dhcp.sh           udhcpc 回调：设 IP、补默认路由、写 DNS
  uninstall.sh      完全还原出厂
src/
  *.c *.h           全部源码
  web_ui.html       前端源码（含 /*__QR_MATRIX_JS__*/ 占位符）
  qr-matrix.mjs     零依赖 QR 编码器
  slim_config.h     精简 mbedTLS 配置（TLS1.2 client + AES-GCM + SHA256/HMAC）
  gen_webui.py      web_ui.html + qr-matrix → gzip 内嵌 web_ui.h
  build.sh          一键交叉编译
deploy.ps1          Windows 一键部署/恢复（保留设备已有配置与短信归档）
```

---

## 部署

### 前置
- 设备已开启 ADB（F31 Pro 的 `debug` 模式开机自带 ADB）
- Windows 装有 `adb`（脚本会自动探测 PATH 或常见路径）

### 一键部署
```powershell
powershell -ExecutionPolicy Bypass -File .\deploy.ps1
```
多设备时可加 `-Serial <序列号>`；只想推文件不启动可加 `-NoStart`。

脚本会：校验是 ARMv7 设备 → 停旧服务 → 推送二进制与脚本 → 设权限 → 精简原厂 NV → 写入自启钩子 → 启动。

> 部署**不会**覆盖设备上已有的 `config.json` 和 `sms_archive.jsonl`，升级安全。

### 首次使用
1. 浏览器打开 `http://<设备局域网IP>:8080/`
2. 「网络与系统」填家里 WiFi 的 SSID / 密码 → 保存并生效（约 10 秒连上）
3. 「推送渠道」选一个（推荐先扫码绑定 QQ 机器人或配 SMTP）→ 点「测试」确认收到
4. 拔掉 USB，插 5V 充电头即可独立长期运行

### 建议
在路由器里按设备 `wlan0-vxd` 的 MAC 绑定静态 IP，方便固定访问 `:8080`。

---

## 卸载还原出厂

```powershell
adb shell /mnt/userdata/smsfwd/uninstall.sh
adb shell /sbin/reboot
```

会恢复 `path_sh=/sbin`、重新开启原厂云控与自动拨号、重启原厂热点，并删除 `/mnt/userdata/smsfwd`。
**整个过程从未修改只读根分区 `/`，也不会破坏原厂 80 后台。**

---

## 重新编译

需要：`arm-linux-musleabi` 交叉工具链、mbedTLS 源码（用 `src/slim_config.h` 编译出 `libmbedcrypto.a / libmbedx509.a / libmbedtls.a`）、Python 3。

```bash
TOOLCHAIN=/path/to/arm-linux-musleabi-cross/bin \
MBEDTLS=/path/to/mbedtls \
bash src/build.sh
```

产物输出到 `bin/f31_smsd`，然后跑 `deploy.ps1` 热更新。

---

## 设备备忘

| 项 | 值 |
| --- | --- |
| 平台 | 中兴微 `ZX297520V3`（单核 Cortex-A53 32-bit，624 MHz 固定频率） |
| 内核 | `Linux 3.4.110-rt140` / uClibc 0.9.33.2 |
| WiFi | 爱科微 `AIC8800`（`aicwf_sdio`），`wlan0`=AP、`wlan0-vxd`=STA |
| 内存/存储 | 22 MB RAM / `/mnt/userdata` 3.7 MB（本方案占约 0.6 MB） |
| 实测占用 | `f31_smsd` ≈ 212 KB RSS，`wpa_supplicant` ≈ 412 KB RSS |
| 固件版本 | `F31_Pro_DVY_1C030X_T3_58006` |

基带初始化（程序启动时自动执行，幂等）：

```text
AT+ZLTEBAND=149,0,0,0,226,1,0,0,0   # 解锁 B1/3/5/8/34/38/39/40/41（出厂只留 TDD，境外卡收不到）
AT+ZSET="VOICE_SUPPORT",1           # 打开语音/短信域支持
AT^SYSCONFIG=2,0,1,2                # 允许漫游注网
AT+CSMS=1 / AT+CNMI=3,1,0,1,0       # 短信存卡槽并上报
AT+COPS=1,2,"46001",7               # 锁定运营商（可在网页改或留空自动）
```

---

## 常见问题

**Q：连不上 WiFi？**
检查密码、确认是 2.4 GHz 频段（AIC8800 不支持 5 GHz），以及 SSID 不含特殊字符。

**Q：收不到短信？**
「调试与日志」页执行 `AT+CEREG?`，返回 `,1` 或 `,5` 才算注网成功；再看 `AT+CPMS?` 卡槽计数是否增长。

**Q：境外卡注不了网？**
先在网页把「锁定运营商」留空（自动选网），确认 `AT+ZLTEBAND?` 返回包含 `149,0,0,0,226,1`（FDD 频段已解锁）。

**Q：能看功耗吗？**
系统层看不到（无电量计/hwmon），只能用 USB 电流表实测，纯 STA 待机约 5V 0.15~0.25A。

**Q：能降频省电吗？**
不建议也不需要：内核未编 `cpufreq` 且无源码，且 CPU 99% 时间在空闲休眠，实测 3.5 小时只占 4 秒 CPU。功耗大头在射频，已通过关热点/禁数据/锁网优化。

---

## 免责声明

本项目仅供个人学习与自有设备维护使用。请遵守所在地法律法规与运营商服务条款。
转发内容可能涉及他人隐私，请自行确认你有权处理。因使用本项目产生的费用、封号或法律风险由使用者自行承担。

## 第三方组件

- [mbedTLS](https://github.com/Mbed-TLS/mbedtls) 2.28.9（Apache-2.0）— 精简配置静态编译
- [hostap/wpa_supplicant](https://w1.fi/wpa_supplicant/) 2.10（BSD）— 精简静态编译
- [libnl-tiny](https://github.com/openwrt/libnl-tiny)（LGPL-2.1）— 静态链接
- `qr-matrix.mjs` QR 编码器来自 [x1BF52/magpie-notify-qqbot](https://github.com/x1BF52/magpie-notify-qqbot)
