#include "common.h"
#include <ctype.h>

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t maxout) {
    size_t n = 0;
    while (*hex && *(hex + 1) && n < maxout) {
        int hi = hex_val(hex[0]);
        int lo = hex_val(hex[1]);
        if (hi < 0 || lo < 0) break;
        out[n++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    return (int)n;
}

static void append_utf8(char *out, size_t *pos, size_t maxout, uint32_t cp) {
    if (cp < 0x80) {
        if (*pos + 1 < maxout) out[(*pos)++] = (char)cp;
    } else if (cp < 0x800) {
        if (*pos + 2 < maxout) {
            out[(*pos)++] = (char)(0xC0 | (cp >> 6));
            out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
        }
    } else if (cp < 0x10000) {
        if (*pos + 3 < maxout) {
            out[(*pos)++] = (char)(0xE0 | (cp >> 12));
            out[(*pos)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
        }
    } else if (cp <= 0x10FFFF) {
        if (*pos + 4 < maxout) {
            out[(*pos)++] = (char)(0xF0 | (cp >> 18));
            out[(*pos)++] = (char)(0x80 | ((cp >> 12) & 0x3F));
            out[(*pos)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
        }
    }
    out[*pos] = '\0';
}

static const uint16_t gsm7_basic[128] = {
    '@',0xA3,'$',0xA5,0xE8,0xE9,0xF9,0xEC,0xF2,0xC7,'\n',0xD8,0xF8,'\r',0xC5,0xE5,
    0x394,'_',0x3A6,0x393,0x39B,0x3A9,0x3A0,0x3A8,0x3A3,0x398,0x39E,0x1B,0xC6,0xE6,0xDF,0xC9,
    ' ','!','"','#',0xA4,'%','&','\'','(',')','*','+',',','-','.','/',
    '0','1','2','3','4','5','6','7','8','9',':',';','<','=','>','?',
    0xA1,'A','B','C','D','E','F','G','H','I','J','K','L','M','N','O',
    'P','Q','R','S','T','U','V','W','X','Y','Z',0xC4,0xD6,0xD1,0xDC,0xA7,
    0xBF,'a','b','c','d','e','f','g','h','i','j','k','l','m','n','o',
    'p','q','r','s','t','u','v','w','x','y','z',0xE4,0xF6,0xF1,0xFC,0xE0
};

static uint16_t gsm7_ext(uint8_t c) {
    switch (c) {
        case 0x0A: return 0x0C;
        case 0x14: return '^';
        case 0x28: return '{';
        case 0x29: return '}';
        case 0x2F: return '\\';
        case 0x3C: return '[';
        case 0x3D: return '~';
        case 0x3E: return ']';
        case 0x40: return '|';
        case 0x65: return 0x20AC;
        default: return ' ';
    }
}

static void decode_gsm7(const uint8_t *data, size_t datalen, int num_septets, int skip_septets,
                        char *out, size_t outsz) {
    size_t pos = 0;
    out[0] = '\0';
    int esc = 0;
    for (int i = skip_septets; i < num_septets; i++) {
        int bit_offset = i * 7;
        int byte_idx = bit_offset / 8;
        int bit_idx = bit_offset % 8;
        if ((size_t)byte_idx >= datalen) break;
        uint16_t val = data[byte_idx] >> bit_idx;
        if (bit_idx > 1 && (size_t)(byte_idx + 1) < datalen) {
            val |= (uint16_t)(data[byte_idx + 1] << (8 - bit_idx));
        }
        uint8_t septet = (uint8_t)(val & 0x7F);
        if (esc) {
            append_utf8(out, &pos, outsz, gsm7_ext(septet));
            esc = 0;
        } else if (septet == 0x1B) {
            esc = 1;
        } else {
            append_utf8(out, &pos, outsz, gsm7_basic[septet]);
        }
    }
}

static void decode_ucs2(const uint8_t *data, size_t datalen, char *out, size_t outsz) {
    size_t pos = 0;
    out[0] = '\0';
    for (size_t i = 0; i + 1 < datalen; i += 2) {
        uint32_t u1 = ((uint32_t)data[i] << 8) | data[i + 1];
        if (u1 >= 0xD800 && u1 <= 0xDBFF && i + 3 < datalen) {
            uint32_t u2 = ((uint32_t)data[i + 2] << 8) | data[i + 3];
            if (u2 >= 0xDC00 && u2 <= 0xDFFF) {
                uint32_t cp = 0x10000 + (((u1 - 0xD800) << 10) | (u2 - 0xDC00));
                append_utf8(out, &pos, outsz, cp);
                i += 2;
                continue;
            }
        }
        append_utf8(out, &pos, outsz, u1);
    }
}

static int bcd_byte(uint8_t b) {
    return (b & 0x0F) * 10 + ((b >> 4) & 0x0F);
}

int pdu_decode(const char *hex, pdu_part_t *out) {
    uint8_t buf[300];
    int len = hex_to_bytes(hex, buf, sizeof(buf));
    if (len < 12) return -1;

    memset(out, 0, sizeof(*out));
    out->total = 1;
    out->seq = 1;

    int p = 0;
    // 1. SMSC
    int smsc_len = buf[p++];
    if (p + smsc_len >= len) return -1;
    p += smsc_len;

    // 2. First octet (PDU Type)
    if (p >= len) return -1;
    uint8_t pdu_type = buf[p++];
    int has_udh = (pdu_type & 0x40) != 0;

    // 3. Originating Address (OA)
    if (p + 2 > len) return -1;
    int oa_len = buf[p++]; // number of semi-octets
    uint8_t oa_toa = buf[p++];
    int oa_bytes = (oa_len + 1) / 2;
    if (p + oa_bytes > len) return -1;

    if ((oa_toa & 0x70) == 0x50) {
        // Alphanumeric 7-bit GSM sender (e.g., Tencent)
        int num_chars = (oa_len * 4) / 7;
        decode_gsm7(buf + p, (size_t)oa_bytes, num_chars, 0, out->sender, sizeof(out->sender));
    } else {
        size_t sp = 0;
        if (oa_toa == 0x91 && sp + 1 < sizeof(out->sender)) {
            out->sender[sp++] = '+';
        }
        for (int i = 0; i < oa_bytes && sp + 2 < sizeof(out->sender); i++) {
            uint8_t d1 = buf[p + i] & 0x0F;
            uint8_t d2 = (buf[p + i] >> 4) & 0x0F;
            if (d1 <= 9) out->sender[sp++] = (char)('0' + d1);
            if (d2 <= 9 && sp + 1 < sizeof(out->sender)) out->sender[sp++] = (char)('0' + d2);
        }
        out->sender[sp] = '\0';
    }
    p += oa_bytes;

    // 4. PID & DCS
    if (p + 2 > len) return -1;
    p++; /* skip PID */
    uint8_t dcs = buf[p++];

    // 5. SCTS (7 bytes)
    if (p + 7 > len) return -1;
    int yr = bcd_byte(buf[p]);
    int mo = bcd_byte(buf[p + 1]);
    int dy = bcd_byte(buf[p + 2]);
    int hr = bcd_byte(buf[p + 3]);
    int mi = bcd_byte(buf[p + 4]);
    int sc = bcd_byte(buf[p + 5]);
    p += 7;
    snprintf(out->timestamp, sizeof(out->timestamp), "20%02d-%02d-%02d %02d:%02d:%02d",
             yr, mo, dy, hr, mi, sc);

    // 6. UDL & UD
    if (p >= len) return -1;
    int udl = buf[p++];
    const uint8_t *ud = buf + p;
    int ud_bytes = len - p;
    if (ud_bytes < 0) return -1;

    int udh_total_bytes = 0;
    if (has_udh && ud_bytes >= 1) {
        int udhl = ud[0];
        if (1 + udhl <= ud_bytes) {
            udh_total_bytes = 1 + udhl;
            int q = 1;
            while (q + 2 <= udh_total_bytes) {
                uint8_t iei = ud[q];
                uint8_t ielen = ud[q + 1];
                if (q + 2 + ielen > udh_total_bytes) break;
                if (iei == 0x00 && ielen == 3) {
                    out->ref = ud[q + 2];
                    out->total = ud[q + 3];
                    out->seq = ud[q + 4];
                } else if (iei == 0x08 && ielen == 4) {
                    out->ref = (ud[q + 2] << 8) | ud[q + 3];
                    out->total = ud[q + 4];
                    out->seq = ud[q + 5];
                }
                q += 2 + ielen;
            }
        }
    }

    // Determine encoding from DCS
    int enc = 0; // 0 = GSM7, 1 = 8-bit, 2 = UCS-2
    if ((dcs & 0xC0) == 0x00) {
        int bits = (dcs >> 2) & 0x03;
        if (bits == 0) enc = 0;
        else if (bits == 1) enc = 1;
        else if (bits == 2) enc = 2;
    } else if ((dcs & 0xF0) == 0xF0) {
        enc = (dcs & 0x04) ? 1 : 0;
    }

    if (enc == 2) {
        // UCS-2
        int msg_bytes = udl - udh_total_bytes;
        if (msg_bytes < 0) msg_bytes = 0;
        if (udh_total_bytes + msg_bytes > ud_bytes) msg_bytes = ud_bytes - udh_total_bytes;
        if (msg_bytes > 0) {
            decode_ucs2(ud + udh_total_bytes, (size_t)msg_bytes, out->text, sizeof(out->text));
        }
    } else if (enc == 1) {
        // 8-bit
        int msg_bytes = udl - udh_total_bytes;
        if (msg_bytes < 0) msg_bytes = 0;
        if (udh_total_bytes + msg_bytes > ud_bytes) msg_bytes = ud_bytes - udh_total_bytes;
        size_t pos = 0;
        for (int i = 0; i < msg_bytes; i++) {
            append_utf8(out->text, &pos, sizeof(out->text), ud[udh_total_bytes + i]);
        }
    } else {
        // GSM-7: udl is total septets including UDH padding
        int skip_septets = (udh_total_bytes * 8 + 6) / 7;
        decode_gsm7(ud, (size_t)ud_bytes, udl, skip_septets, out->text, sizeof(out->text));
    }

    if (out->total < 1 || out->total > 16) out->total = 1;
    if (out->seq < 1 || out->seq > out->total) out->seq = 1;
    return 0;
}

void extract_otp_code(const char *text, char *code, size_t codesz) {
    code[0] = '\0';
    if (!text) return;
    static const char *kws[] = {
        "验证码", "驗證碼", "校验码", "校驗碼", "动态码", "動態碼",
        "确认码", "確認碼", "安全码", "安全碼", "登录码", "登入碼",
        "code", "Code", "CODE", "OTP", "otp", "PIN", "pin", "verification", NULL
    };
    const char *hit = NULL;
    for (int i = 0; kws[i]; i++) {
        const char *p = strstr(text, kws[i]);
        if (p) { hit = p; break; }
    }
    if (!hit) return;

    // First look after keyword (up to 64 bytes), then before keyword
    const char *s = hit;
    for (int pass = 0; pass < 2; pass++) {
        const char *start = (pass == 0) ? s : text;
        const char *end   = (pass == 0) ? (s + 80) : s;
        for (const char *p = start; *p && p < end; p++) {
            if (isdigit((unsigned char)*p)) {
                int len = 0;
                while (isdigit((unsigned char)p[len])) len++;
                if (len >= 4 && len <= 8) {
                    // Avoid matching years like 2025/2026 followed by - or 年
                    if (!(len == 4 && (p[4] == '-' || p[4] == '/'))) {
                        size_t cp = (size_t)len < codesz - 1 ? (size_t)len : codesz - 1;
                        memcpy(code, p, cp);
                        code[cp] = '\0';
                        return;
                    }
                }
                p += len - 1;
            }
        }
    }
}
