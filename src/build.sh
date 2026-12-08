#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TOOLCHAIN="${TOOLCHAIN:-/tmp/f31build/arm-linux-musleabi-cross/bin}"
MBEDTLS="${MBEDTLS:-/tmp/f31build/mbedtls}"
CC="${TOOLCHAIN}/arm-linux-musleabi-gcc"
STRIP="${TOOLCHAIN}/arm-linux-musleabi-strip"

python3 "$HERE/gen_webui.py"
"$CC" -Os -Wall -Wextra -Wno-format-truncation -march=armv7-a -mfloat-abi=soft -fno-pie \
    -ffunction-sections -fdata-sections \
    -DMBEDTLS_CONFIG_FILE="\"$HERE/slim_config.h\"" \
    -I"$MBEDTLS/include" \
    "$HERE/main.c" "$HERE/util_cfg.c" "$HERE/pdu.c" \
    "$HERE/net_tls.c" "$HERE/push.c" "$HERE/modem_wifi.c" \
    "$MBEDTLS/library/libmbedtls.a" \
    "$MBEDTLS/library/libmbedx509.a" \
    "$MBEDTLS/library/libmbedcrypto.a" \
    -static -no-pie -Wl,--gc-sections -lpthread \
    -o "$HERE/../bin/f31_smsd"
"$STRIP" -s "$HERE/../bin/f31_smsd"
ls -lh "$HERE/../bin/f31_smsd"
