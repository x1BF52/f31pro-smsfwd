#!/bin/sh
path_sh=/sbin
[ -x /mnt/userdata/smsfwd/start.sh ] && ( /mnt/userdata/smsfwd/start.sh >/dev/null 2>&1 & ) || true
if [ -f /sbin/global.sh ]; then . /sbin/global.sh || true; fi
