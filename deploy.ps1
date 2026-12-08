param(
  [string]$Adb = "",
  [string]$Serial = "",
  [switch]$NoStart
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not $Adb) {
  $candidates = @(
    "adb.exe",
    (Get-Command adb -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
  ) | Where-Object { $_ -and (Test-Path $_) }
  if (-not $candidates) { throw "未找到 adb.exe，请通过 -Adb 指定路径" }
  $Adb = $candidates[0]
}

$adbArgs = @()
if ($Serial) { $adbArgs += @("-s", $Serial) }
function Run-Adb([string[]]$a) { & $Adb @adbArgs @a }

Write-Host "[1/4] 检查设备连接..." -ForegroundColor Cyan
$uname = (Run-Adb @("shell", "uname -a") | Out-String).Trim()
Write-Host "  Device: $uname"
if ($uname -notmatch "armv7l") { throw "当前 ADB 设备不是 ARMv7 F31 Pro，已中止！" }

Write-Host "[2/4] 停止旧服务并推送二进制与脚本..." -ForegroundColor Cyan
Run-Adb @("shell", "mkdir -p /mnt/userdata/smsfwd; [ -x /mnt/userdata/smsfwd/stop.sh ] && /mnt/userdata/smsfwd/stop.sh || true") | Out-Null
Run-Adb @("push", (Join-Path $Root "bin\f31_smsd"), "/mnt/userdata/smsfwd/f31_smsd")
Run-Adb @("push", (Join-Path $Root "bin\wpa_supplicant"), "/mnt/userdata/smsfwd/wpa_supplicant")
foreach ($sh in @("start.sh", "stop.sh", "global.sh", "dhcp.sh", "uninstall.sh")) {
  Run-Adb @("push", (Join-Path $Root "scripts\$sh"), "/mnt/userdata/smsfwd/$sh")
}

Write-Host "[3/4] 设置权限、精简原厂 NV 并启用零改根分区自启钩子..." -ForegroundColor Cyan
Run-Adb @("shell", '
  chmod 755 /mnt/userdata/smsfwd/f31_smsd /mnt/userdata/smsfwd/wpa_supplicant /mnt/userdata/smsfwd/*.sh
  killall tw_cloudc hostapd dnsmasq 2>/dev/null
  ifconfig wlan0 down 2>/dev/null
  nv set twcloud_enable=0
  nv set tw_fota_dm=0
  nv set dial_mode=manual_dial
  nv set roam_setting_option=on
  nv set path_sh=/mnt/userdata/smsfwd
  nv save
  sync
')

if (-not $NoStart) {
  Write-Host "[4/4] 启动 f31_smsd..." -ForegroundColor Cyan
  Run-Adb @("shell", "/mnt/userdata/smsfwd/start.sh")
  Start-Sleep -Seconds 6
  Write-Host "完成！请访问 http://192.168.0.1:8080/ 或设备局域网 IP:8080/" -ForegroundColor Green
}

