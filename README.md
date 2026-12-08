# F31 Pro + HahaSIM 极简独立 8080 短信转发机

专为中兴微 **F31 Pro**（ARMv7 软浮点 / Linux 3.4 / 22 MB RAM）+ **HahaSIM** 定制的零依赖纯 C 短信转发固件。

## 目录结构

- `bin/`
  - `f31_smsd`（278 KB）：静态编译主程序（精简 mbedTLS + 预 Gzip 网页后台 + QQ 扫码绑定 + 10 渠道推送 + 断网补推队列 + 并发 HTTP + 可选登录密码）
  - `wpa_supplicant`（413 KB）：nl80211 极简静态版 WiFi STA 客户端
- `scripts/`：设备端纯 LF 脚本（`global.sh` 利用 NV `path_sh` 零修改根分区自启，`start.sh` / `stop.sh` / `dhcp.sh` / `uninstall.sh`）
- `src/`：全部 C 源码、前端 `web_ui.html`、`qr-matrix.mjs`、精简 mbedTLS 配置 `slim_config.h`、`gen_webui.py` 与 `build.sh`
- `deploy.ps1`：Windows 一键部署 / 恢复脚本（保留设备已有 `config.json` 与短信归档）

## 一键部署 / 恢复

插上 F31 Pro USB 并确认 ADB 在线后执行：

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy.ps1
```

若电脑连了多台 ADB 设备，可加 `-Serial <设备序列号>`。

## 卸载还原出厂

```powershell
adb shell /mnt/userdata/smsfwd/uninstall.sh
adb shell /sbin/reboot
```

## 重新编译（WSL / Linux）

```bash
TOOLCHAIN=/path/to/arm-linux-musleabi-cross/bin MBEDTLS=/path/to/mbedtls bash src/build.sh
```

## 关键设备参数（备忘）

- 建议在家里路由器按设备 `wlan0-vxd` 的 MAC 绑定静态 IP，便于固定访问 `:8080`
- 管理地址：`http://<设备局域网IP>:8080/`（USB 应急地址 `http://192.168.0.1:8080/`，原厂 80 后台保留）
- 基带锁网：HahaSIM 漫游中国联通 `46001`（`AT+ZLTEBAND=149,0,0,0,226,1,0,0,0` + `AT+ZSET="VOICE_SUPPORT",1` + `AT^SYSCONFIG=2,0,1,2`）

