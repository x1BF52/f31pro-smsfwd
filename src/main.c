#include "common.h"
#include "web_ui.h"
#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static volatile int g_running = 1;
static int g_port = 8080;

#define MAX_HTTP_WORKERS 4
static pthread_mutex_t g_http_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_http_workers = 0;

// ---- Lightweight in-memory session store (only active when web_password is set) ----
#define MAX_SESSIONS 8
#define SESSION_TTL_SEC 604800L
typedef struct {
    char token[65];
    long expires_mono;
} session_t;

static pthread_mutex_t g_sess_mtx = PTHREAD_MUTEX_INITIALIZER;
static session_t g_sessions[MAX_SESSIONS];

static void handle_sig(int sig) {
    (void)sig;
    g_running = 0;
}

static int consttime_eq(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    size_t n = la > lb ? la : lb;
    unsigned char diff = (unsigned char)(la ^ lb);
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (i < la) ? (unsigned char)a[i] : 0;
        unsigned char cb = (i < lb) ? (unsigned char)b[i] : 0;
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0;
}

static int session_create(char *out_tok, size_t outsz) {
    unsigned char raw[32];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, raw, sizeof(raw)) != sizeof(raw)) {
        if (fd >= 0) close(fd);
        return -1;
    }
    close(fd);
    static const char hex[] = "0123456789abcdef";
    char tok[65];
    for (int i = 0; i < 32; i++) {
        tok[i * 2] = hex[(raw[i] >> 4) & 0xF];
        tok[i * 2 + 1] = hex[raw[i] & 0xF];
    }
    tok[64] = '\0';

    long now = mono_sec();
    pthread_mutex_lock(&g_sess_mtx);
    int slot = 0;
    long oldest = g_sessions[0].expires_mono;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!g_sessions[i].token[0] || g_sessions[i].expires_mono < now) {
            slot = i;
            break;
        }
        if (g_sessions[i].expires_mono < oldest) {
            oldest = g_sessions[i].expires_mono;
            slot = i;
        }
    }
    snprintf(g_sessions[slot].token, sizeof(g_sessions[slot].token), "%s", tok);
    g_sessions[slot].expires_mono = now + SESSION_TTL_SEC;
    pthread_mutex_unlock(&g_sess_mtx);

    snprintf(out_tok, outsz, "%s", tok);
    return 0;
}

static int extract_req_token(const char *req, const char *hdr_end, char *tok, size_t toksz) {
    tok[0] = '\0';
    size_t hlen = hdr_end ? (size_t)(hdr_end - req) : strlen(req);
    const char *p = req;
    const char *end = req + hlen;
    while (p < end) {
        const char *eol = strstr(p, "\r\n");
        if (!eol || eol > end) eol = end;
        if (strncasecmp(p, "X-Auth-Token:", 13) == 0) {
            const char *v = p + 13;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            size_t len = (size_t)(eol - v);
            if (len >= toksz) len = toksz - 1;
            memcpy(tok, v, len);
            tok[len] = '\0';
            return tok[0] ? 1 : 0;
        }
        if (strncasecmp(p, "Cookie:", 7) == 0) {
            const char *c = p + 7;
            while (c < eol) {
                while (c < eol && (*c == ' ' || *c == ';')) c++;
                if (c + 8 <= eol && strncmp(c, "f31_sid=", 8) == 0) {
                    const char *v = c + 8;
                    const char *e = v;
                    while (e < eol && *e != ';' && *e != ' ' && *e != '\r' && *e != '\n') e++;
                    size_t len = (size_t)(e - v);
                    if (len >= toksz) len = toksz - 1;
                    memcpy(tok, v, len);
                    tok[len] = '\0';
                    return tok[0] ? 1 : 0;
                }
                while (c < eol && *c != ';') c++;
            }
        }
        p = (eol < end) ? (eol + 2) : end;
    }
    return 0;
}

static void session_revoke(const char *tok) {
    if (!tok || !tok[0]) return;
    pthread_mutex_lock(&g_sess_mtx);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_sessions[i].token[0] && consttime_eq(g_sessions[i].token, tok)) {
            g_sessions[i].token[0] = '\0';
            g_sessions[i].expires_mono = 0;
        }
    }
    pthread_mutex_unlock(&g_sess_mtx);
}

static void session_clear_all(void) {
    pthread_mutex_lock(&g_sess_mtx);
    memset(g_sessions, 0, sizeof(g_sessions));
    pthread_mutex_unlock(&g_sess_mtx);
}

static int check_auth(const char *req, const char *hdr_end, int *auth_required) {
    char pw[64];
    pthread_mutex_lock(&g_cfg_mtx);
    snprintf(pw, sizeof(pw), "%s", g_cfg.web_password);
    pthread_mutex_unlock(&g_cfg_mtx);

    if (!pw[0]) {
        if (auth_required) *auth_required = 0;
        return 1;
    }
    if (auth_required) *auth_required = 1;

    char tok[96] = "";
    if (!extract_req_token(req, hdr_end, tok, sizeof(tok))) return 0;

    long now = mono_sec();
    int valid = 0;
    pthread_mutex_lock(&g_sess_mtx);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_sessions[i].token[0] && g_sessions[i].expires_mono >= now &&
            consttime_eq(g_sessions[i].token, tok)) {
            g_sessions[i].expires_mono = now + SESSION_TTL_SEC;
            valid = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_sess_mtx);
    return valid;
}

static void get_system_status_json(char *out, size_t outsz) {
    long mem_free = 0, mem_cached = 0;
    FILE *f = fopen("/proc/meminfo", "r");
    if (f) {
        char line[128];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "MemFree:", 8) == 0) sscanf(line + 8, "%ld", &mem_free);
            else if (strncmp(line, "Cached:", 7) == 0) sscanf(line + 7, "%ld", &mem_cached);
        }
        fclose(f);
    }
    double up = 0;
    f = fopen("/proc/uptime", "r");
    if (f) { if (fscanf(f, "%lf", &up) != 1) up = 0; fclose(f); }

    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    char tbuf[32];
    snprintf(tbuf, sizeof(tbuf), "%02d-%02d %02d:%02d:%02d",
             tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);

    int has_pw = 0;
    pthread_mutex_lock(&g_cfg_mtx);
    has_pw = g_cfg.web_password[0] ? 1 : 0;
    pthread_mutex_unlock(&g_cfg_mtx);

    snprintf(out, outsz,
             "{\"time\":\"%s\",\"time_synced\":%d,\"uptime_sec\":%ld,"
             "\"mem_avail_kb\":%ld,\"sms_count\":%d,\"retry_pending\":%d,\"has_password\":%d}",
             tbuf, time_synced_get(), (long)up, mem_free + mem_cached,
             archive_count(), retry_pending_count(), has_pw);
}

static void send_all_fd(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        sent += (size_t)n;
    }
}

static void http_send_ex(int fd, int code, const char *ctype, const char *extra_hdr,
                         const char *body, size_t blen) {
    const char *st = "OK";
    if (code == 400) st = "Bad Request";
    else if (code == 401) st = "Unauthorized";
    else if (code == 404) st = "Not Found";
    else if (code == 500) st = "Internal Server Error";
    else if (code == 503) st = "Service Unavailable";

    char hdr[768];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-cache\r\n"
        "%s"
        "Connection: close\r\n\r\n",
        code, st, ctype, blen, extra_hdr ? extra_hdr : "");
    if (hlen > 0) {
        size_t hl = ((size_t)hlen < sizeof(hdr)) ? (size_t)hlen : (sizeof(hdr) - 1);
        send_all_fd(fd, hdr, hl);
    }
    if (body && blen > 0) send_all_fd(fd, body, blen);
}

static void http_send(int fd, int code, const char *ctype, const char *body, size_t blen) {
    http_send_ex(fd, code, ctype, NULL, body, blen);
}

static void handle_http_client(int fd) {
    struct timeval tv = { 15, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char *req = calloc(1, 24576);
    if (!req) { close(fd); return; }

    size_t tot = 0;
    char *hdr_end = NULL;
    size_t content_len = 0;
    while (tot + 1 < 24576) {
        ssize_t n = recv(fd, req + tot, 24575 - tot, 0);
        if (n <= 0) break;
        tot += (size_t)n;
        req[tot] = '\0';
        if (!hdr_end) {
            hdr_end = strstr(req, "\r\n\r\n");
            if (hdr_end) {
                const char *hp = req;
                while (hp < hdr_end) {
                    const char *eol = strstr(hp, "\r\n");
                    if (!eol || eol > hdr_end) eol = hdr_end;
                    if (eol - hp > 15 && strncasecmp(hp, "Content-Length:", 15) == 0) {
                        long v = atol(hp + 15);
                        if (v > 0) content_len = (size_t)v;
                        break;
                    }
                    hp = (eol < hdr_end) ? (eol + 2) : hdr_end;
                }
            }
        }
        if (hdr_end) {
            size_t got_body = tot - (size_t)((hdr_end + 4) - req);
            if (got_body >= content_len) break;
        }
    }

    char method[16] = "", path[256] = "";
    if (sscanf(req, "%15s %255s", method, path) != 2) {
        free(req);
        close(fd);
        return;
    }
    char *q = strchr(path, '?');
    if (q) *q = '\0';
    const char *body = hdr_end ? (hdr_end + 4) : "";

    // Static UI (always served; JS checks /api/auth)
    if (strcmp(method, "GET") == 0 && (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0)) {
        http_send_ex(fd, 200, "text/html; charset=utf-8", "Content-Encoding: gzip\r\n", (const char *)WEB_UI_HTML_GZ, sizeof(WEB_UI_HTML_GZ));
        free(req);
        close(fd);
        return;
    }

    // Auth endpoints (public)
    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/auth") == 0) {
        int req_auth = 0;
        int ok = check_auth(req, hdr_end, &req_auth);
        char out[128];
        snprintf(out, sizeof(out), "{\"auth_required\":%s,\"authenticated\":%s}",
                 req_auth ? "true" : "false", ok ? "true" : "false");
        http_send(fd, 200, "application/json", out, strlen(out));
        free(req);
        close(fd);
        return;
    }
    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/auth") == 0) {
        char pass[64] = "", real_pw[64] = "";
        json_get_str(body, "password", pass, sizeof(pass));
        pthread_mutex_lock(&g_cfg_mtx);
        snprintf(real_pw, sizeof(real_pw), "%s", g_cfg.web_password);
        pthread_mutex_unlock(&g_cfg_mtx);
        if (!real_pw[0] || consttime_eq(pass, real_pw)) {
            char tok[65] = "", hdr[192] = "";
            if (real_pw[0] && session_create(tok, sizeof(tok)) == 0) {
                snprintf(hdr, sizeof(hdr),
                         "Set-Cookie: f31_sid=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800\r\n",
                         tok);
            }
            const char *ok = "{\"ok\":true}";
            http_send_ex(fd, 200, "application/json", hdr, ok, strlen(ok));
        } else {
            usleep(400000);
            const char *bad = "{\"ok\":false,\"error\":\"密码错误\"}";
            http_send(fd, 401, "application/json; charset=utf-8", bad, strlen(bad));
        }
        free(req);
        close(fd);
        return;
    }
    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/logout") == 0) {
        char tok[96] = "";
        if (extract_req_token(req, hdr_end, tok, sizeof(tok))) session_revoke(tok);
        const char *hdr = "Set-Cookie: f31_sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0\r\n";
        const char *ok = "{\"ok\":true}";
        http_send_ex(fd, 200, "application/json", hdr, ok, strlen(ok));
        free(req);
        close(fd);
        return;
    }

    // Protect all other /api/* routes if web_password is set
    if (strncmp(path, "/api/", 5) == 0 && !check_auth(req, hdr_end, NULL)) {
        const char *unauth = "{\"ok\":false,\"auth_required\":true,\"error\":\"请先登录\"}";
        http_send(fd, 401, "application/json; charset=utf-8", unauth, strlen(unauth));
        free(req);
        close(fd);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/status") == 0) {
        char m[512], w[512], s[320], out[1600];
        modem_get_status_json(m, sizeof(m));
        wifi_get_status_json(w, sizeof(w));
        get_system_status_json(s, sizeof(s));
        snprintf(out, sizeof(out), "{\"modem\":%s,\"wifi\":%s,\"system\":%s}", m, w, s);
        http_send(fd, 200, "application/json; charset=utf-8", out, strlen(out));
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/sms") == 0) {
        char *buf = malloc(131072);
        if (buf) {
            archive_get_json(buf, 131072);
            http_send(fd, 200, "application/json; charset=utf-8", buf, strlen(buf));
            free(buf);
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/sms/check") == 0) {
        modem_poll_sms();
        const char *ok = "{\"ok\":true}";
        http_send(fd, 200, "application/json", ok, strlen(ok));
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/sms/delete") == 0) {
        long id = (long)json_get_int(body, "id", 0);
        archive_delete(id);
        const char *ok = "{\"ok\":true}";
        http_send(fd, 200, "application/json", ok, strlen(ok));
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/sms/resend") == 0) {
        long id = (long)json_get_int(body, "id", 0);
        sms_record_t rec;
        if (archive_find_by_id(id, &rec) != 0) {
            const char *nf = "{\"ok\":false,\"result\":\"未找到该短信\"}";
            http_send(fd, 404, "application/json; charset=utf-8", nf, strlen(nf));
        } else {
            app_config_t cfg_copy;
            pthread_mutex_lock(&g_cfg_mtx);
            cfg_copy = g_cfg;
            pthread_mutex_unlock(&g_cfg_mtx);

            char sum[256] = "", esum[512], out[768];
            push_sms_all(&cfg_copy, &rec, NULL, sum, sizeof(sum));
            archive_update_push(id, sum);
            json_escape(sum, esum, sizeof(esum));
            snprintf(out, sizeof(out), "{\"ok\":true,\"result\":\"%s\"}", esum);
            http_send(fd, 200, "application/json; charset=utf-8", out, strlen(out));
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/sms/send") == 0) {
        char num[64] = "", txt[512] = "", err[256] = "", eerr[512], out[640];
        json_get_str(body, "number", num, sizeof(num));
        json_get_str(body, "content", txt, sizeof(txt));
        int r = modem_send_sms(num, txt, err, sizeof(err));
        json_escape(err, eerr, sizeof(eerr));
        snprintf(out, sizeof(out), "{\"ok\":%s,\"msg\":\"%s\"}", r == 0 ? "true" : "false", eerr);
        http_send(fd, 200, "application/json; charset=utf-8", out, strlen(out));
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/config") == 0) {
        char *buf = malloc(32768);
        if (buf) {
            pthread_mutex_lock(&g_cfg_mtx);
            config_to_json(&g_cfg, buf, 32768);
            pthread_mutex_unlock(&g_cfg_mtx);
            http_send(fd, 200, "application/json; charset=utf-8", buf, strlen(buf));
            free(buf);
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/config") == 0) {
        char old_ssid[128], old_psk[128], old_plmn[32], old_pw[64], old_qq_id[64], old_qq_sec[128];
        int old_ap, old_dm;
        pthread_mutex_lock(&g_cfg_mtx);
        snprintf(old_ssid, sizeof(old_ssid), "%s", g_cfg.wifi_ssid);
        snprintf(old_psk, sizeof(old_psk), "%s", g_cfg.wifi_psk);
        snprintf(old_plmn, sizeof(old_plmn), "%s", g_cfg.plmn_lock);
        snprintf(old_pw, sizeof(old_pw), "%s", g_cfg.web_password);
        snprintf(old_qq_id, sizeof(old_qq_id), "%s", g_cfg.qq_app_id);
        snprintf(old_qq_sec, sizeof(old_qq_sec), "%s", g_cfg.qq_app_secret);
        old_ap = g_cfg.ap_enabled;
        old_dm = g_cfg.disable_mobile_data;

        config_from_json(body, &g_cfg);
        int save_rc = config_save(&g_cfg);

        int wifi_changed = (strcmp(old_ssid, g_cfg.wifi_ssid) != 0 ||
                            strcmp(old_psk, g_cfg.wifi_psk) != 0 ||
                            old_ap != g_cfg.ap_enabled ||
                            old_dm != g_cfg.disable_mobile_data);
        int plmn_changed = (strcmp(old_plmn, g_cfg.plmn_lock) != 0);
        int pw_changed = (strcmp(old_pw, g_cfg.web_password) != 0);
        int qq_cred_changed = (strcmp(old_qq_id, g_cfg.qq_app_id) != 0 ||
                               strcmp(old_qq_sec, g_cfg.qq_app_secret) != 0);
        int has_new_pw = g_cfg.web_password[0] ? 1 : 0;
        char new_plmn[32];
        snprintf(new_plmn, sizeof(new_plmn), "%s", g_cfg.plmn_lock);
        pthread_mutex_unlock(&g_cfg_mtx);

        if (qq_cred_changed) qq_reset_token_cache();

        char extra_hdr[192] = "";
        if (pw_changed) {
            session_clear_all();
            if (has_new_pw) {
                char tok[65] = "";
                if (session_create(tok, sizeof(tok)) == 0) {
                    snprintf(extra_hdr, sizeof(extra_hdr),
                             "Set-Cookie: f31_sid=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800\r\n",
                             tok);
                }
            } else {
                snprintf(extra_hdr, sizeof(extra_hdr),
                         "Set-Cookie: f31_sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0\r\n");
            }
        }

        if (plmn_changed) {
            char rbuf[256];
            if (new_plmn[0]) {
                char ccmd[64];
                snprintf(ccmd, sizeof(ccmd), "AT+COPS=1,2,\"%s\",7", new_plmn);
                at_cmd(ccmd, rbuf, sizeof(rbuf));
            } else {
                at_cmd("AT+COPS=0", rbuf, sizeof(rbuf));
            }
        }
        const char *ok = (save_rc == 0)
            ? "{\"ok\":true,\"msg\":\"配置已保存并生效\"}"
            : "{\"ok\":false,\"msg\":\"配置写入闪存失败，请检查存储空间\"}";
        http_send_ex(fd, save_rc == 0 ? 200 : 500, "application/json; charset=utf-8", extra_hdr, ok, strlen(ok));
        if (wifi_changed) {
            log_msg("Config changed WiFi/AP, reapplying...");
            wifi_apply_config();
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/push/test") == 0) {
        char ch[32] = "";
        json_get_str(body, "channel", ch, sizeof(ch));
        sms_record_t rec;
        memset(&rec, 0, sizeof(rec));
        rec.id = (long)time(NULL);
        snprintf(rec.sender, sizeof(rec.sender), "F31Pro测试");
        own_phone_get(rec.phone, sizeof(rec.phone));
        time_t now = time(NULL);
        struct tm tm;
        localtime_r(&now, &tm);
        snprintf(rec.timestamp, sizeof(rec.timestamp), "%04d-%02d-%02d %02d:%02d:%02d",
                 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
        snprintf(rec.code, sizeof(rec.code), "123456");
        snprintf(rec.content, sizeof(rec.content), "【F31 Pro】短信转发测试消息，验证码：123456，收到说明推送配置正常！");

        app_config_t cfg_copy;
        pthread_mutex_lock(&g_cfg_mtx);
        cfg_copy = g_cfg;
        pthread_mutex_unlock(&g_cfg_mtx);

        char sum[512] = "", esum[1024], out[1280];
        push_sms_all(&cfg_copy, &rec, ch[0] ? ch : NULL, sum, sizeof(sum));
        json_escape(sum, esum, sizeof(esum));
        int ok_flag = (strstr(sum, ":OK") != NULL && strstr(sum, ":FAIL") == NULL);
        snprintf(out, sizeof(out), "{\"ok\":%s,\"result\":\"%s\"}", ok_flag ? "true" : "false", esum);
        http_send(fd, 200, "application/json; charset=utf-8", out, strlen(out));
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/qq/bind/start") == 0) {
        char buf[1536];
        qq_bind_start(buf, sizeof(buf));
        http_send(fd, 200, "application/json; charset=utf-8", buf, strlen(buf));
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/qq/bind/poll") == 0) {
        char buf[1536];
        qq_bind_poll(buf, sizeof(buf));
        http_send(fd, 200, "application/json; charset=utf-8", buf, strlen(buf));
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/wifi/scan") == 0) {
        char *buf = malloc(8192);
        if (buf) {
            wifi_scan_json(buf, 8192);
            http_send(fd, 200, "application/json; charset=utf-8", buf, strlen(buf));
            free(buf);
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/at") == 0) {
        char cmd[256] = "", resp[2048] = "", eresp[4096], out[4608];
        json_get_str(body, "cmd", cmd, sizeof(cmd));
        if (cmd[0]) at_cmd(cmd, resp, sizeof(resp));
        json_escape(resp, eresp, sizeof(eresp));
        snprintf(out, sizeof(out), "{\"ok\":true,\"output\":\"%s\"}", eresp);
        http_send(fd, 200, "application/json; charset=utf-8", out, strlen(out));
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/logs") == 0) {
        char *lbuf = calloc(1, 16384);
        char *ebuf = calloc(1, 32768);
        if (lbuf && ebuf) {
            FILE *f = fopen(LOG_PATH, "r");
            if (f) {
                fseek(f, 0, SEEK_END);
                long sz = ftell(f);
                if (sz > 15000) fseek(f, sz - 15000, SEEK_SET);
                else fseek(f, 0, SEEK_SET);
                size_t n = fread(lbuf, 1, 15000, f);
                lbuf[n] = '\0';
                fclose(f);
            }
            json_escape(lbuf, ebuf, 32000);
            char *out = malloc(32768);
            if (out) {
                snprintf(out, 32768, "{\"logs\":\"%s\"}", ebuf);
                http_send(fd, 200, "application/json; charset=utf-8", out, strlen(out));
                free(out);
            }
        }
        free(lbuf);
        free(ebuf);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/logs/clear") == 0) {
        FILE *f = fopen(LOG_PATH, "w");
        if (f) fclose(f);
        log_msg("Logs cleared via Web UI");
        const char *ok = "{\"ok\":true}";
        http_send(fd, 200, "application/json", ok, strlen(ok));
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/reboot") == 0) {
        const char *ok = "{\"ok\":true}";
        http_send(fd, 200, "application/json", ok, strlen(ok));
        close(fd);
        free(req);
        sleep(1);
        int r = system("/sbin/reboot");
        (void)r;
        return;
    } else {
        const char *nf = "{\"error\":\"not found\"}";
        http_send(fd, 404, "application/json", nf, strlen(nf));
    }

    free(req);
    close(fd);
}

static void *http_client_thread(void *arg) {
    int cfd = (int)(intptr_t)arg;
    handle_http_client(cfd);
    pthread_mutex_lock(&g_http_mtx);
    if (g_http_workers > 0) g_http_workers--;
    pthread_mutex_unlock(&g_http_mtx);
    return NULL;
}

static void *worker_thread(void *arg) {
    (void)arg;
    { int r = system("killall tw_cloudc 2>/dev/null"); (void)r; }
    wifi_apply_config();
    modem_init_once();
    sleep(4);

    long last_wifi = -100;
    long last_sms = -100;
    while (g_running) {
        long now = mono_sec();
        if (now - last_wifi >= 10) {
            wifi_watchdog_tick();
            retry_tick();
            last_wifi = mono_sec();
        }
        int interval = 5;
        pthread_mutex_lock(&g_cfg_mtx);
        interval = g_cfg.poll_interval;
        pthread_mutex_unlock(&g_cfg_mtx);
        if (interval < 2) interval = 2;

        if (now - last_sms >= interval) {
            modem_poll_sms();
            last_sms = mono_sec();
        }
        sleep(1);
    }
    return NULL;
}

int main(int argc, char **argv) {
    int daemonize = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) g_port = atoi(argv[++i]);
        else if (strcmp(argv[i], "-d") == 0) daemonize = 1;
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    if (daemonize) {
        if (daemon(0, 0) != 0) return 1;
    }
    {
        struct sigaction sa_sig;
        memset(&sa_sig, 0, sizeof(sa_sig));
        sa_sig.sa_handler = handle_sig;
        sigaction(SIGTERM, &sa_sig, NULL);
        sigaction(SIGINT, &sa_sig, NULL);
    }
    setenv("TZ", "CST-8", 1);
    tzset();

    mkdir(BASE_DIR, 0755);
    if (config_load(&g_cfg) != 0) {
        config_save(&g_cfg);
    }

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        log_msg("socket() failed: %s", strerror(errno));
        return 1;
    }
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)g_port);
    sa.sin_addr.s_addr = INADDR_ANY;
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(srv, 16) != 0) {
        log_msg("bind/listen %d failed (already running?): %s", g_port, strerror(errno));
        close(srv);
        return 1;
    }

    {
        FILE *pf = fopen("/tmp/f31_smsd.pid", "w");
        if (pf) { fprintf(pf, "%d\n", getpid()); fclose(pf); }
    }
    log_msg("f31_smsd starting on port %d (ssid='%s', ap=%d, plmn='%s', auth=%d)",
            g_port, g_cfg.wifi_ssid, g_cfg.ap_enabled, g_cfg.plmn_lock, g_cfg.web_password[0] ? 1 : 0);

    pthread_t wt;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 262144);
    pthread_create(&wt, &attr, worker_thread, NULL);
    pthread_attr_destroy(&attr);

    while (g_running) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        int cfd = accept(srv, (struct sockaddr *)&cli, &clen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            usleep(100000);
            continue;
        }
        int spawn = 0;
        pthread_mutex_lock(&g_http_mtx);
        if (g_http_workers < MAX_HTTP_WORKERS) {
            g_http_workers++;
            spawn = 1;
        }
        pthread_mutex_unlock(&g_http_mtx);

        if (spawn) {
            pthread_t ht;
            pthread_attr_t hattr;
            pthread_attr_init(&hattr);
            pthread_attr_setdetachstate(&hattr, PTHREAD_CREATE_DETACHED);
            pthread_attr_setstacksize(&hattr, 196608);
            if (pthread_create(&ht, &hattr, http_client_thread, (void *)(intptr_t)cfd) != 0) {
                pthread_mutex_lock(&g_http_mtx);
                if (g_http_workers > 0) g_http_workers--;
                pthread_mutex_unlock(&g_http_mtx);
                handle_http_client(cfd);
            }
            pthread_attr_destroy(&hattr);
        } else {
            const char *busy = "{\"ok\":false,\"error\":\"服务器忙，请稍后重试\"}";
            http_send(cfd, 503, "application/json; charset=utf-8", busy, strlen(busy));
            close(cfd);
        }
    }
    close(srv);
    return 0;
}
