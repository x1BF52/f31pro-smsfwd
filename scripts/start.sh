#!/bin/sh
DIR=/mnt/userdata/smsfwd
echo 1 > /proc/sys/net/ipv6/conf/wlan0-vxd/disable_ipv6 2>/dev/null || true
echo 1 > /proc/sys/net/ipv6/conf/wlan0/disable_ipv6 2>/dev/null || true
if [ -f /tmp/f31_smsd.pid ]; then
  OLD=$(cat /tmp/f31_smsd.pid 2>/dev/null)
  if [ -n "$OLD" ] && kill -0 "$OLD" 2>/dev/null && grep -q "f31_smsd" "/proc/$OLD/cmdline" 2>/dev/null; then
    exit 0
  fi
fi
"$DIR/f31_smsd" -d -p 8080
