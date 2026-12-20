#!/bin/sh
/mnt/userdata/smsfwd/stop.sh
echo 0 > /proc/sys/net/ipv6/conf/wlan0-vxd/disable_ipv6 2>/dev/null || true
echo 0 > /proc/sys/net/ipv6/conf/wlan0/disable_ipv6 2>/dev/null || true
echo timer > /sys/class/leds/modem_b_led/trigger 2>/dev/null || true
nv set path_sh=/sbin || exit 1
nv set twcloud_enable=1 || true
nv set tw_fota_dm=1 || true
nv set dial_mode=auto_dial || true
nv set roam_setting_option=on || true
nv save || { echo "ERROR: nv save failed, aborting uninstall."; exit 1; }
sync
ifconfig wlan0 up 2>/dev/null || true
/bin/hostapd -B /etc_rw/wifi/hostapd.conf 2>/dev/null || true
rm -rf /mnt/userdata/smsfwd
echo "Uninstalled cleanly. Please reboot."
