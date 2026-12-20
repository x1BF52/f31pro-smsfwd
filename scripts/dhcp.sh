#!/bin/sh
case "$1" in
  deconfig)
    ip route del default dev "$interface" 2>/dev/null || route del default dev "$interface" 2>/dev/null || true
    ifconfig "$interface" 0.0.0.0 2>/dev/null
    ;;
  bound|renew)
    ifconfig "$interface" "$ip" ${subnet:+netmask $subnet} ${broadcast:+broadcast $broadcast}
    if [ -n "$router" ]; then
      for r in $router; do
        ip route replace default via "$r" dev "$interface" 2>/dev/null || {
          route del default 2>/dev/null
          route add default gw "$r" "$interface"
        }
        break
      done
    fi
    {
      for d in $dns; do echo "nameserver $d"; done
      echo "nameserver 223.5.5.5"
      echo "nameserver 119.29.29.29"
    } > /etc_rw/resolv.conf 2>/dev/null
    ;;
esac
