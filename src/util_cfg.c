#include "common.h"
#include <ctype.h>
#include <errno.h>
#include <sys/stat.h>

app_config_t g_cfg;
pthread_mutex_t g_cfg_mtx = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_archive_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_log_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_state_mtx = PTHREAD_MUTEX_INITIALIZER;
static char g_own_phone_buf[64] = "";
static int g_time_synced_val = 0;

void own_phone_get(char *out, size_t outsz) {
    if (!out || outsz == 0) return;
    pthread_mutex_lock(&g_state_mtx);
    snprintf(out, outsz, "%s", g_own_phone_buf);
    pthread_mutex_unlock(&g_state_mtx);
}

void own_phone_set(const char *phone) {
    pthread_mutex_lock(&g_state_mtx);
    snprintf(g_own_phone_buf, sizeof(g_own_phone_buf), "%s", phone ? phone : "");
    pthread_mutex_unlock(&g_state_mtx);
}

int time_synced_get(void) {
    int v;
    pthread_mutex_lock(&g_state_mtx);
    v = g_time_synced_val;
    pthread_mutex_unlock(&g_state_mtx);
    return v;
}

void time_synced_set(int val) {
    pthread_mutex_lock(&g_state_mtx);
    g_time_synced_val = val;
    pthread_mutex_unlock(&g_state_mtx);
}

long mono_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec;
}

void log_msg(const char *fmt, ...) {
    pthread_mutex_lock(&g_log_mtx);
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    char tbuf[32];
    snprintf(tbuf, sizeof(tbuf), "%04d-%02d-%02d %02d:%02d:%02d",
             tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec);

    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    struct stat st;
    if (stat(LOG_PATH, &st) == 0 && st.st_size > 65536) {
        FILE *f = fopen(LOG_PATH, "w");
        if (f) fclose(f);
    }
    FILE *f = fopen(LOG_PATH, "a");
    if (f) {
        fprintf(f, "[%s] %s\n", tbuf, msg);
        fclose(f);
    }
    fprintf(stderr, "[%s] %s\n", tbuf, msg);
    pthread_mutex_unlock(&g_log_mtx);
}

size_t json_escape(const char *in, char *out, size_t outsz) {
    size_t pos = 0;
    if (!in || outsz == 0) { if (outsz) out[0] = '\0'; return 0; }
    for (; *in && pos + 6 < outsz; in++) {
        unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') { out[pos++] = '\\'; out[pos++] = (char)c; }
        else if (c == '\n') { out[pos++] = '\\'; out[pos++] = 'n'; }
        else if (c == '\r') { out[pos++] = '\\'; out[pos++] = 'r'; }
        else if (c == '\t') { out[pos++] = '\\'; out[pos++] = 't'; }
        else if (c < 0x20) { pos += (size_t)snprintf(out + pos, outsz - pos, "\\u%04x", c); }
        else { out[pos++] = (char)c; }
    }
    out[pos] = '\0';
    return pos;
}

const char *json_find_key_top(const char *json, const char *key) {
    if (!json || !key) return NULL;
    size_t klen = strlen(key);
    const char *p = json;
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p != '{') return NULL;
    int depth = 0;
    while (*p) {
        if (*p == '{' || *p == '[') { depth++; p++; continue; }
        if (*p == '}' || *p == ']') {
            if (depth > 0) depth--;
            p++;
            if (depth == 0) break;
            continue;
        }
        if (*p == '"') {
            const char *s = p + 1;
            const char *e = s;
            while (*e && *e != '"') {
                if (*e == '\\' && e[1]) e += 2;
                else e++;
            }
            const char *after = (*e == '"') ? (e + 1) : e;
            if (depth == 1) {
                const char *q = after;
                while (*q && isspace((unsigned char)*q)) q++;
                if (*q == ':' && (size_t)(e - s) == klen && memcmp(s, key, klen) == 0) {
                    q++;
                    while (*q && isspace((unsigned char)*q)) q++;
                    return q;
                }
            }
            p = after;
            continue;
        }
        p++;
    }
    return NULL;
}

static int hex4_val(const char *s, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        unsigned char c = (unsigned char)s[i];
        uint32_t d;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(c - 'A' + 10);
        else return -1;
        v = (v << 4) | d;
    }
    *out = v;
    return 0;
}

static void json_put_utf8(char *out, size_t *pos, size_t outsz, uint32_t cp) {
    if (cp < 0x80) {
        if (*pos + 1 < outsz) out[(*pos)++] = (char)cp;
    } else if (cp < 0x800) {
        if (*pos + 2 < outsz) {
            out[(*pos)++] = (char)(0xC0 | (cp >> 6));
            out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
        }
    } else if (cp < 0x10000) {
        if (*pos + 3 < outsz) {
            out[(*pos)++] = (char)(0xE0 | (cp >> 12));
            out[(*pos)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
        }
    } else if (cp <= 0x10FFFF) {
        if (*pos + 4 < outsz) {
            out[(*pos)++] = (char)(0xF0 | (cp >> 18));
            out[(*pos)++] = (char)(0x80 | ((cp >> 12) & 0x3F));
            out[(*pos)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
        }
    }
}

int json_get_str(const char *json, const char *key, char *out, size_t outsz) {
    const char *q = json_find_key_top(json, key);
    if (!q || *q != '"' || !out || outsz == 0) return -1;
    q++;
    size_t pos = 0;
    while (*q && *q != '"') {
        if (*q == '\\' && q[1]) {
            q++;
            if (*q == 'u' && q[1] && q[2] && q[3] && q[4]) {
                uint32_t cp = 0;
                if (hex4_val(q + 1, &cp) == 0) {
                    q += 5;
                    if (cp >= 0xD800 && cp <= 0xDBFF && q[0] == '\\' && q[1] == 'u' &&
                        q[2] && q[3] && q[4] && q[5]) {
                        uint32_t lo = 0;
                        if (hex4_val(q + 2, &lo) == 0 && lo >= 0xDC00 && lo <= 0xDFFF) {
                            cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                            q += 6;
                        }
                    }
                    json_put_utf8(out, &pos, outsz, cp);
                    continue;
                }
            }
            char ch = *q;
            switch (*q) {
                case 'n': ch = '\n'; break;
                case 'r': ch = '\r'; break;
                case 't': ch = '\t'; break;
                case 'b': ch = '\b'; break;
                case 'f': ch = '\f'; break;
                case '"': ch = '"'; break;
                case '\\': ch = '\\'; break;
                case '/': ch = '/'; break;
                default: break;
            }
            if (pos + 1 < outsz) out[pos++] = ch;
            q++;
        } else {
            if (pos + 1 < outsz) out[pos++] = *q;
            q++;
        }
    }
    if (*q != '"') { out[0] = '\0'; return -1; }
    out[pos] = '\0';
    return 0;
}

int json_get_int(const char *json, const char *key, int defval) {
    const char *q = json_find_key_top(json, key);
    if (!q) return defval;
    if (strncmp(q, "true", 4) == 0) return 1;
    if (strncmp(q, "false", 5) == 0) return 0;
    if (*q == '"') q++;
    if (!isdigit((unsigned char)*q) && *q != '-') return defval;
    return atoi(q);
}

int json_get_strict_int(const char *json, const char *key, int *out) {
    const char *q = json_find_key_top(json, key);
    if (!q) return -1;
    int quoted = 0;
    if (*q == '"') { quoted = 1; q++; }
    while (*q == ' ' || *q == '\t') q++;
    if (*q != '+' && *q != '-' && !isdigit((unsigned char)*q)) return -1;
    const char *p = q;
    if (*p == '+' || *p == '-') p++;
    if (!isdigit((unsigned char)*p)) return -1;
    while (isdigit((unsigned char)*p)) p++;
    const char *after = p;
    if (quoted) {
        while (*after == ' ' || *after == '\t') after++;
        if (*after != '"') return -1;
    } else {
        if (*after && *after != ',' && *after != '}' && *after != ']' &&
            !isspace((unsigned char)*after)) return -1;
    }
    char *endptr = NULL;
    errno = 0;
    long v = strtol(q, &endptr, 10);
    if (errno != 0 || endptr != p || v < -2147483647L - 1L || v > 2147483647L) return -1;
    if (out) *out = (int)v;
    return 0;
}

int json_is_bool(const char *json, const char *key, int *out_val) {
    const char *q = json_find_key_top(json, key);
    if (!q) return 0;
    if (strncmp(q, "true", 4) == 0) {
        char next = q[4];
        if (!next || next == ',' || next == '}' || next == ']' || isspace((unsigned char)next)) {
            if (out_val) *out_val = 1;
            return 1;
        }
    }
    if (strncmp(q, "false", 5) == 0) {
        char next = q[5];
        if (!next || next == ',' || next == '}' || next == ']' || isspace((unsigned char)next)) {
            if (out_val) *out_val = 0;
            return 1;
        }
    }
    return 0;
}

void url_encode(const char *in, char *out, size_t outsz) {
    static const char hex[] = "0123456789ABCDEF";
    size_t pos = 0;
    for (; *in && pos + 4 < outsz; in++) {
        unsigned char c = (unsigned char)*in;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out[pos++] = (char)c;
        } else {
            out[pos++] = '%';
            out[pos++] = hex[c >> 4];
            out[pos++] = hex[c & 0x0F];
        }
    }
    out[pos] = '\0';
}

void b64_encode(const unsigned char *in, size_t inlen, char *out, size_t outsz) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;
    while (i < inlen && o + 4 < outsz) {
        size_t rem = inlen - i;
        uint32_t a = in[i++];
        uint32_t b = (rem > 1) ? in[i++] : 0;
        uint32_t c = (rem > 2) ? in[i++] : 0;
        uint32_t triple = (a << 16) | (b << 8) | c;
        out[o++] = tbl[(triple >> 18) & 0x3F];
        out[o++] = tbl[(triple >> 12) & 0x3F];
        out[o++] = (rem > 1) ? tbl[(triple >> 6) & 0x3F] : '=';
        out[o++] = (rem > 2) ? tbl[triple & 0x3F] : '=';
    }
    out[o] = '\0';
}

void config_set_defaults(app_config_t *c) {
    memset(c, 0, sizeof(*c));
    c->wifi_ssid[0] = '\0';
    c->wifi_psk[0] = '\0';
    c->ap_enabled = 0;
    snprintf(c->plmn_lock, sizeof(c->plmn_lock), "46001");
    c->disable_mobile_data = 1;
    c->poll_interval = 5;
    c->delete_after_read = 1;
    snprintf(c->device_name, sizeof(c->device_name), "F31Pro");
    snprintf(c->qq_scene, sizeof(c->qq_scene), "c2c");
    snprintf(c->smtp_host, sizeof(c->smtp_host), "smtp.qq.com");
    c->smtp_port = 465;
    snprintf(c->tg_api, sizeof(c->tg_api), "https://api.telegram.org");
    snprintf(c->webhook_method, sizeof(c->webhook_method), "POST");
    snprintf(c->webhook_body, sizeof(c->webhook_body),
             "{\"title\":\"短信来自 {{sender}}\",\"content\":\"{{content}}\",\"sender\":\"{{sender}}\",\"phone\":\"{{phone}}\",\"time\":\"{{time}}\",\"code\":\"{{code}}\"}");
}

#define ADD_JSTR(k, v) do { \
    if (pos + 2 < outsz) { \
        char _e[2048]; json_escape((v), _e, sizeof(_e)); \
        int _w = snprintf(out + pos, outsz - pos - 1, "%s\"%s\":\"%s\"", first ? "" : ",", (k), _e); \
        if (_w > 0) pos += ((size_t)_w < outsz - pos - 1) ? (size_t)_w : (outsz - pos - 2); \
        first = 0; \
    } \
} while(0)

#define ADD_JINT(k, v) do { \
    if (pos + 2 < outsz) { \
        int _w = snprintf(out + pos, outsz - pos - 1, "%s\"%s\":%d", first ? "" : ",", (k), (v)); \
        if (_w > 0) pos += ((size_t)_w < outsz - pos - 1) ? (size_t)_w : (outsz - pos - 2); \
        first = 0; \
    } \
} while(0)

void config_to_json_ex(const app_config_t *c, char *out, size_t outsz, int include_pw) {
    size_t pos = 0;
    int first = 1;
    out[pos++] = '{';
    ADD_JSTR("wifi_ssid", c->wifi_ssid);
    ADD_JSTR("wifi_psk", c->wifi_psk);
    ADD_JINT("ap_enabled", c->ap_enabled);
    ADD_JSTR("plmn_lock", c->plmn_lock);
    ADD_JINT("disable_mobile_data", c->disable_mobile_data);
    ADD_JINT("poll_interval", c->poll_interval);
    ADD_JINT("delete_after_read", c->delete_after_read);
    ADD_JSTR("device_name", c->device_name);
    ADD_JINT("has_web_password", c->web_password[0] ? 1 : 0);
    if (include_pw) { ADD_JSTR("web_password", c->web_password); }

    ADD_JINT("qq_enabled", c->qq_enabled);
    ADD_JSTR("qq_app_id", c->qq_app_id);
    ADD_JSTR("qq_app_secret", c->qq_app_secret);
    ADD_JSTR("qq_scene", c->qq_scene);
    ADD_JSTR("qq_target", c->qq_target);
    ADD_JINT("qq_sandbox", c->qq_sandbox);
    ADD_JINT("qq_markdown", c->qq_markdown);

    ADD_JINT("smtp_enabled", c->smtp_enabled);
    ADD_JSTR("smtp_host", c->smtp_host);
    ADD_JINT("smtp_port", c->smtp_port);
    ADD_JSTR("smtp_user", c->smtp_user);
    ADD_JSTR("smtp_pass", c->smtp_pass);
    ADD_JSTR("smtp_to", c->smtp_to);

    ADD_JINT("bark_enabled", c->bark_enabled);
    ADD_JSTR("bark_url", c->bark_url);

    ADD_JINT("ntfy_enabled", c->ntfy_enabled);
    ADD_JSTR("ntfy_url", c->ntfy_url);
    ADD_JSTR("ntfy_token", c->ntfy_token);

    ADD_JINT("dingtalk_enabled", c->dingtalk_enabled);
    ADD_JSTR("dingtalk_url", c->dingtalk_url);
    ADD_JSTR("dingtalk_secret", c->dingtalk_secret);

    ADD_JINT("wecom_enabled", c->wecom_enabled);
    ADD_JSTR("wecom_url", c->wecom_url);

    ADD_JINT("feishu_enabled", c->feishu_enabled);
    ADD_JSTR("feishu_url", c->feishu_url);
    ADD_JSTR("feishu_secret", c->feishu_secret);

    ADD_JINT("tg_enabled", c->tg_enabled);
    ADD_JSTR("tg_api", c->tg_api);
    ADD_JSTR("tg_token", c->tg_token);
    ADD_JSTR("tg_chat_id", c->tg_chat_id);

    ADD_JINT("pushplus_enabled", c->pushplus_enabled);
    ADD_JSTR("pushplus_token", c->pushplus_token);

    ADD_JINT("webhook_enabled", c->webhook_enabled);
    ADD_JSTR("webhook_url", c->webhook_url);
    ADD_JSTR("webhook_method", c->webhook_method);
    ADD_JSTR("webhook_token", c->webhook_token);
    ADD_JSTR("webhook_header", c->webhook_header);
    ADD_JSTR("webhook_body", c->webhook_body);
    if (pos + 1 < outsz) { out[pos++] = '}'; out[pos] = '\0'; } else if (outsz >= 2) { out[outsz - 2] = '}'; out[outsz - 1] = '\0'; }
}

void config_to_json(const app_config_t *c, char *out, size_t outsz) {
    config_to_json_ex(c, out, outsz, 0);
}

void config_from_json(const char *json, app_config_t *c) {
    json_get_str(json, "wifi_ssid", c->wifi_ssid, sizeof(c->wifi_ssid));
    json_get_str(json, "wifi_psk", c->wifi_psk, sizeof(c->wifi_psk));
    c->ap_enabled = json_get_int(json, "ap_enabled", c->ap_enabled);
    json_get_str(json, "plmn_lock", c->plmn_lock, sizeof(c->plmn_lock));
    c->disable_mobile_data = json_get_int(json, "disable_mobile_data", c->disable_mobile_data);
    c->poll_interval = json_get_int(json, "poll_interval", c->poll_interval);
    if (c->poll_interval < 2) c->poll_interval = 2;
    if (c->poll_interval > 300) c->poll_interval = 300;
    c->delete_after_read = json_get_int(json, "delete_after_read", c->delete_after_read);
    json_get_str(json, "device_name", c->device_name, sizeof(c->device_name));
    if (json_get_int(json, "set_web_password", 0) == 1) {
        json_get_str(json, "web_password", c->web_password, sizeof(c->web_password));
    }

    c->qq_enabled = json_get_int(json, "qq_enabled", c->qq_enabled);
    json_get_str(json, "qq_app_id", c->qq_app_id, sizeof(c->qq_app_id));
    json_get_str(json, "qq_app_secret", c->qq_app_secret, sizeof(c->qq_app_secret));
    json_get_str(json, "qq_scene", c->qq_scene, sizeof(c->qq_scene));
    json_get_str(json, "qq_target", c->qq_target, sizeof(c->qq_target));
    c->qq_sandbox = json_get_int(json, "qq_sandbox", c->qq_sandbox);
    c->qq_markdown = json_get_int(json, "qq_markdown", c->qq_markdown);

    c->smtp_enabled = json_get_int(json, "smtp_enabled", c->smtp_enabled);
    json_get_str(json, "smtp_host", c->smtp_host, sizeof(c->smtp_host));
    c->smtp_port = json_get_int(json, "smtp_port", c->smtp_port);
    json_get_str(json, "smtp_user", c->smtp_user, sizeof(c->smtp_user));
    json_get_str(json, "smtp_pass", c->smtp_pass, sizeof(c->smtp_pass));
    json_get_str(json, "smtp_to", c->smtp_to, sizeof(c->smtp_to));

    c->bark_enabled = json_get_int(json, "bark_enabled", c->bark_enabled);
    json_get_str(json, "bark_url", c->bark_url, sizeof(c->bark_url));

    c->ntfy_enabled = json_get_int(json, "ntfy_enabled", c->ntfy_enabled);
    json_get_str(json, "ntfy_url", c->ntfy_url, sizeof(c->ntfy_url));
    json_get_str(json, "ntfy_token", c->ntfy_token, sizeof(c->ntfy_token));

    c->dingtalk_enabled = json_get_int(json, "dingtalk_enabled", c->dingtalk_enabled);
    json_get_str(json, "dingtalk_url", c->dingtalk_url, sizeof(c->dingtalk_url));
    json_get_str(json, "dingtalk_secret", c->dingtalk_secret, sizeof(c->dingtalk_secret));

    c->wecom_enabled = json_get_int(json, "wecom_enabled", c->wecom_enabled);
    json_get_str(json, "wecom_url", c->wecom_url, sizeof(c->wecom_url));

    c->feishu_enabled = json_get_int(json, "feishu_enabled", c->feishu_enabled);
    json_get_str(json, "feishu_url", c->feishu_url, sizeof(c->feishu_url));
    json_get_str(json, "feishu_secret", c->feishu_secret, sizeof(c->feishu_secret));

    c->tg_enabled = json_get_int(json, "tg_enabled", c->tg_enabled);
    json_get_str(json, "tg_api", c->tg_api, sizeof(c->tg_api));
    json_get_str(json, "tg_token", c->tg_token, sizeof(c->tg_token));
    json_get_str(json, "tg_chat_id", c->tg_chat_id, sizeof(c->tg_chat_id));

    c->pushplus_enabled = json_get_int(json, "pushplus_enabled", c->pushplus_enabled);
    json_get_str(json, "pushplus_token", c->pushplus_token, sizeof(c->pushplus_token));

    c->webhook_enabled = json_get_int(json, "webhook_enabled", c->webhook_enabled);
    json_get_str(json, "webhook_url", c->webhook_url, sizeof(c->webhook_url));
    json_get_str(json, "webhook_method", c->webhook_method, sizeof(c->webhook_method));
    json_get_str(json, "webhook_token", c->webhook_token, sizeof(c->webhook_token));
    json_get_str(json, "webhook_header", c->webhook_header, sizeof(c->webhook_header));
    json_get_str(json, "webhook_body", c->webhook_body, sizeof(c->webhook_body));
}

int config_load(app_config_t *c) {
    config_set_defaults(c);
    FILE *f = fopen(CONFIG_PATH, "r");
    if (!f) return -1;
    char buf[16384];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    config_from_json(buf, c);
    json_get_str(buf, "web_password", c->web_password, sizeof(c->web_password));
    return 0;
}

int config_save(const app_config_t *c) {
    char *buf = malloc(32768);
    if (!buf) return -1;
    config_to_json_ex(c, buf, 32768, 1);
    char tmp[128];
    snprintf(tmp, sizeof(tmp), "%s.tmp", CONFIG_PATH);
    FILE *f = fopen(tmp, "w");
    if (!f) { free(buf); return -1; }
    int werr = (fputs(buf, f) == EOF || fflush(f) != 0);
    fsync(fileno(f));
    if (fclose(f) != 0) werr = 1;
    free(buf);
    if (werr || rename(tmp, CONFIG_PATH) != 0) {
        unlink(tmp);
        log_msg("ERROR: config_save failed (disk full/ro?)");
        return -1;
    }
    return 0;
}

static int archive_line_id(const char *line, long *out_id) {
    int v = 0;
    if (json_get_strict_int(line, "id", &v) != 0) return -1;
    if (out_id) *out_id = (long)v;
    return 0;
}

int archive_append(const sms_record_t *rec) {
    pthread_mutex_lock(&g_archive_mtx);
    char **lines = calloc(MAX_ARCHIVE + 16, sizeof(char *));
    if (!lines) {
        log_msg("ERROR: archive_append OOM");
        pthread_mutex_unlock(&g_archive_mtx);
        return -1;
    }
    int count = 0;
    int oom = 0;
    FILE *f = fopen(ARCHIVE_PATH, "r");
    if (f) {
        char line[6144];
        while (fgets(line, sizeof(line), f)) {
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
            if (l < 5) continue;
            if (count >= MAX_ARCHIVE) {
                free(lines[0]);
                memmove(lines, lines + 1, (size_t)(count - 1) * sizeof(char *));
                count--;
            }
            char *dup = strdup(line);
            if (!dup) { oom = 1; break; }
            lines[count++] = dup;
        }
        fclose(f);
    }

    int rc = -1;
    if (!oom) {
        char es[128], ep[128], et[64], ec[32], ebody[4096], eps[512];
        json_escape(rec->sender, es, sizeof(es));
        json_escape(rec->phone, ep, sizeof(ep));
        json_escape(rec->timestamp, et, sizeof(et));
        json_escape(rec->code, ec, sizeof(ec));
        json_escape(rec->content, ebody, sizeof(ebody));
        json_escape(rec->push_status, eps, sizeof(eps));

        char newline[5120];
        snprintf(newline, sizeof(newline),
                 "{\"id\":%ld,\"sender\":\"%s\",\"phone\":\"%s\",\"time\":\"%s\",\"code\":\"%s\",\"content\":\"%s\",\"push\":\"%s\"}",
                 rec->id, es, ep, et, ec, ebody, eps);

        if (count >= MAX_ARCHIVE) {
            free(lines[0]);
            memmove(lines, lines + 1, (size_t)(count - 1) * sizeof(char *));
            count--;
        }
        char *dup = strdup(newline);
        if (!dup) {
            oom = 1;
        } else {
            lines[count++] = dup;
            char tmp[128];
            snprintf(tmp, sizeof(tmp), "%s.tmp", ARCHIVE_PATH);
            f = fopen(tmp, "w");
            if (f) {
                int werr = 0;
                for (int i = 0; i < count; i++) {
                    if (fprintf(f, "%s\n", lines[i]) < 0) werr = 1;
                }
                if (fflush(f) != 0) werr = 1;
                fsync(fileno(f));
                if (fclose(f) != 0) werr = 1;
                if (!werr && rename(tmp, ARCHIVE_PATH) == 0) rc = 0;
                else unlink(tmp);
            }
        }
    }
    if (rc != 0) log_msg("ERROR: archive_append failed for SMS #%ld (%s)", rec->id, oom ? "OOM" : "disk full/ro?");
    for (int i = 0; i < count; i++) free(lines[i]);
    free(lines);
    pthread_mutex_unlock(&g_archive_mtx);
    return rc;
}

void archive_get_json(char *out, size_t outsz) {
    if (!out || outsz < 3) return;
    pthread_mutex_lock(&g_archive_mtx);
    char **lines = calloc(MAX_ARCHIVE + 16, sizeof(char *));
    if (!lines) {
        snprintf(out, outsz, "[]");
        pthread_mutex_unlock(&g_archive_mtx);
        return;
    }
    int count = 0;
    FILE *f = fopen(ARCHIVE_PATH, "r");
    if (f) {
        char line[6144];
        while (fgets(line, sizeof(line), f) && count < MAX_ARCHIVE) {
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
            if (l >= 5) {
                char *dup = strdup(line);
                if (!dup) break;
                lines[count++] = dup;
            }
        }
        fclose(f);
    }
    size_t pos = 0;
    pos += (size_t)snprintf(out + pos, outsz - pos, "[");
    // Return newest first
    for (int i = count - 1; i >= 0; i--) {
        size_t llen = strlen(lines[i]);
        size_t need = llen + 4;
        if (pos + need >= outsz) break;
        if (i < count - 1) out[pos++] = ',';
        memcpy(out + pos, lines[i], llen);
        pos += llen;
        out[pos] = '\0';
    }
    if (pos + 2 < outsz) { out[pos++] = ']'; out[pos] = '\0'; }
    for (int i = 0; i < count; i++) free(lines[i]);
    free(lines);
    pthread_mutex_unlock(&g_archive_mtx);
}

void archive_delete(long id) {
    pthread_mutex_lock(&g_archive_mtx);
    if (id <= 0) {
        FILE *f = fopen(ARCHIVE_PATH, "w");
        if (f) fclose(f);
        pthread_mutex_unlock(&g_archive_mtx);
        return;
    }
    char **lines = calloc(MAX_ARCHIVE + 16, sizeof(char *));
    if (!lines) { pthread_mutex_unlock(&g_archive_mtx); return; }
    int count = 0;
    int oom = 0;
    FILE *f = fopen(ARCHIVE_PATH, "r");
    if (f) {
        char line[6144];
        while (fgets(line, sizeof(line), f) && count < MAX_ARCHIVE) {
            long lid = 0;
            if (archive_line_id(line, &lid) == 0 && lid == id) continue;
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
            if (l >= 5) {
                char *dup = strdup(line);
                if (!dup) { oom = 1; break; }
                lines[count++] = dup;
            }
        }
        fclose(f);
    }
    if (!oom) {
        char tmp[128];
        snprintf(tmp, sizeof(tmp), "%s.tmp", ARCHIVE_PATH);
        f = fopen(tmp, "w");
        if (f) {
            int werr = 0;
            for (int i = 0; i < count; i++) {
                if (fprintf(f, "%s\n", lines[i]) < 0) werr = 1;
            }
            if (fflush(f) != 0) werr = 1;
            fsync(fileno(f));
            if (fclose(f) != 0) werr = 1;
            if (!werr) {
                if (rename(tmp, ARCHIVE_PATH) != 0) unlink(tmp);
            } else {
                unlink(tmp);
            }
        }
    }
    for (int i = 0; i < count; i++) free(lines[i]);
    free(lines);
    pthread_mutex_unlock(&g_archive_mtx);
}

int archive_count(void) {
    pthread_mutex_lock(&g_archive_mtx);
    int c = 0;
    FILE *f = fopen(ARCHIVE_PATH, "r");
    if (f) {
        char line[6144];
        while (fgets(line, sizeof(line), f)) {
            if (strlen(line) >= 5) c++;
        }
        fclose(f);
    }
    pthread_mutex_unlock(&g_archive_mtx);
    return c;
}

int archive_find_by_id(long id, sms_record_t *out) {
    if (id <= 0 || !out) return -1;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&g_archive_mtx);
    FILE *f = fopen(ARCHIVE_PATH, "r");
    int found = -1;
    if (f) {
        char line[6144];
        while (fgets(line, sizeof(line), f)) {
            long lid = 0;
            if (archive_line_id(line, &lid) == 0 && lid == id) {
                out->id = id;
                json_get_str(line, "sender", out->sender, sizeof(out->sender));
                json_get_str(line, "phone", out->phone, sizeof(out->phone));
                json_get_str(line, "time", out->timestamp, sizeof(out->timestamp));
                json_get_str(line, "code", out->code, sizeof(out->code));
                json_get_str(line, "content", out->content, sizeof(out->content));
                json_get_str(line, "push", out->push_status, sizeof(out->push_status));
                found = 0;
                break;
            }
        }
        fclose(f);
    }
    pthread_mutex_unlock(&g_archive_mtx);
    return found;
}

int archive_update_push(long id, const char *push_status) {
    if (id <= 0 || !push_status) return -1;
    pthread_mutex_lock(&g_archive_mtx);
    char **lines = calloc(MAX_ARCHIVE + 16, sizeof(char *));
    if (!lines) { pthread_mutex_unlock(&g_archive_mtx); return -1; }
    int count = 0;
    int updated = -1;
    int oom = 0;
    FILE *f = fopen(ARCHIVE_PATH, "r");
    if (f) {
        char line[6144];
        while (fgets(line, sizeof(line), f) && count < MAX_ARCHIVE) {
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
            if (l < 5) continue;
            long lid = 0;
            if (archive_line_id(line, &lid) == 0 && lid == id) {
                sms_record_t rec;
                memset(&rec, 0, sizeof(rec));
                rec.id = id;
                json_get_str(line, "sender", rec.sender, sizeof(rec.sender));
                json_get_str(line, "phone", rec.phone, sizeof(rec.phone));
                json_get_str(line, "time", rec.timestamp, sizeof(rec.timestamp));
                json_get_str(line, "code", rec.code, sizeof(rec.code));
                json_get_str(line, "content", rec.content, sizeof(rec.content));
                snprintf(rec.push_status, sizeof(rec.push_status), "%s", push_status);

                char es[128], ep[128], et[64], ec[32], ebody[4096], eps[512];
                json_escape(rec.sender, es, sizeof(es));
                json_escape(rec.phone, ep, sizeof(ep));
                json_escape(rec.timestamp, et, sizeof(et));
                json_escape(rec.code, ec, sizeof(ec));
                json_escape(rec.content, ebody, sizeof(ebody));
                json_escape(rec.push_status, eps, sizeof(eps));

                char newline[5120];
                snprintf(newline, sizeof(newline),
                         "{\"id\":%ld,\"sender\":\"%s\",\"phone\":\"%s\",\"time\":\"%s\",\"code\":\"%s\",\"content\":\"%s\",\"push\":\"%s\"}",
                         rec.id, es, ep, et, ec, ebody, eps);
                char *dup = strdup(newline);
                if (!dup) { oom = 1; break; }
                lines[count++] = dup;
                updated = 0;
            } else {
                char *dup = strdup(line);
                if (!dup) { oom = 1; break; }
                lines[count++] = dup;
            }
        }
        fclose(f);
    }
    if (oom) updated = -1;
    if (updated == 0) {
        char tmp[128];
        snprintf(tmp, sizeof(tmp), "%s.tmp", ARCHIVE_PATH);
        f = fopen(tmp, "w");
        if (f) {
            int werr = 0;
            for (int i = 0; i < count; i++) {
                if (fprintf(f, "%s\n", lines[i]) < 0) werr = 1;
            }
            if (fflush(f) != 0) werr = 1;
            fsync(fileno(f));
            if (fclose(f) != 0) werr = 1;
            if (werr || rename(tmp, ARCHIVE_PATH) != 0) {
                unlink(tmp);
                updated = -1;
            }
        } else {
            updated = -1;
        }
    }
    for (int i = 0; i < count; i++) free(lines[i]);
    free(lines);
    pthread_mutex_unlock(&g_archive_mtx);
    return updated;
}

long archive_max_id(void) {
    long mx = 0;
    pthread_mutex_lock(&g_archive_mtx);
    FILE *f = fopen(ARCHIVE_PATH, "r");
    if (f) {
        char line[6144];
        while (fgets(line, sizeof(line), f)) {
            long lid = 0;
            if (archive_line_id(line, &lid) == 0 && lid > mx) mx = lid;
        }
        fclose(f);
    }
    pthread_mutex_unlock(&g_archive_mtx);
    return mx;
}
