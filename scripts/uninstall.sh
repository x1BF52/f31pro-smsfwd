#!/bin/sh
/mnt/userdata/smsfwd/stop.sh
nv set path_sh=/sbin
nv set twcloud_enable=1
nv set dial_mode=auto_dial
nv set roam_setting_option=on
nv save
ifconfig wlan0 up 2>/dev/null
/bin/hostapd -B /etc_rw/wifi/hostapd.conf 2>/dev/null
rm -rf /mnt/userdata/smsfwd
echo "Uninstalled cleanly. Please reboot."
