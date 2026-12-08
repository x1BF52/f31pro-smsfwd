#!/bin/sh
killall f31_smsd wpa_supplicant 2>/dev/null
sleep 1
killall -9 f31_smsd wpa_supplicant 2>/dev/null
rm -f /tmp/f31_smsd.pid
