#include "common.h"
#include <ctype.h>

static void append_status(char *sum, size_t sz, const char *ch, int ok, const char *detail) {
    size_t len = strlen(sum);
    snprintf(sum + len, sz - len, "%s%s:%s%s%s",
             len > 0 ? "; " : "",
             ch, ok ? "OK" : "FAIL",
             (!ok && detail && *detail) ? "(" : "",
             (!ok && detail && *detail) ? detail : "");
    if (!ok && detail && *detail) {
        len = strlen(sum);
        if (len + 2 < sz) { sum[len] = ')'; sum[len + 1] = '\0'; }
    }
}

static void replace_tpl(const char *tpl, const sms_record_t *rec, const char *title, int json_mode,
                        char *out, size_t outsz) {
    char es_title[512], es_sender[256], es_content[3072], es_time[64], es_phone[128], es_code[32];
    if (json_mode) {
        json_escape(title ? title : "", es_title, sizeof(es_title));
        json_escape(rec->sender, es_sender, sizeof(es_sender));
        json_escape(rec->content, es_content, sizeof(es_content));
        json_escape(rec->timestamp, es_time, sizeof(es_time));
        json_escape(rec->phone, es_phone, sizeof(es_phone));
        json_escape(rec->code, es_code, sizeof(es_code));
    } else {
        url_encode(title ? title : "", es_title, sizeof(es_title));
        url_encode(rec->sender, es_sender, sizeof(es_sender));
        url_encode(rec->content, es_content, sizeof(es_content));
        url_encode(rec->timestamp, es_time, sizeof(es_time));
        url_encode(rec->phone, es_phone, sizeof(es_phone));
        url_encode(rec->code, es_code, sizeof(es_code));
    }

    size_t pos = 0;
    for (const char *p = tpl; *p && pos + 1 < outsz; ) {
        const char *rep = NULL;
        size_t adv = 0;
        if (strncmp(p, "{{title}}", 9) == 0) { rep = es_title; adv = 9; }
        else if (strncmp(p, "{{sender}}", 10) == 0) { rep = es_sender; adv = 10; }
        else if (strncmp(p, "{{content}}", 11) == 0) { rep = es_content; adv = 11; }
        else if (strncmp(p, "{{time}}", 8) == 0) { rep = es_time; adv = 8; }
        else if (strncmp(p, "{{phone}}", 9) == 0) { rep = es_phone; adv = 9; }
        else if (strncmp(p, "{{code}}", 8) == 0) { rep = es_code; adv = 8; }
        if (rep) {
            size_t rl = strlen(rep);
            if (pos + rl >= outsz) rl = outsz - 1 - pos;
            memcpy(out + pos, rep, rl);
            pos += rl;
            p += adv;
        } else {
            out[pos++] = *p++;
        }
    }
    out[pos] = '\0';
}


static void memzero_volatile(void *p, size_t n) {
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) *vp++ = 0;
}

static int str_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return 0;
    size_t nlen = strlen(needle);
    for (; *hay; hay++) {
        if (strncasecmp(hay, needle, nlen) == 0) return 1;
    }
    return 0;
}

// QQ Bot C2C/Group plain text rejects unwhitelisted URLs (code 40054005).
// Insert UTF-8 ZWSP (E2 80 8B) after "://" and "." inside URL-like tokens.
static void sanitize_qq_urls(const char *in, char *out, size_t outsz) {
    size_t pos = 0;
    const char *p = in;
    if (!out || outsz == 0) return;
    while (*p && pos + 8 < outsz) {
        if (strncasecmp(p, "http://", 7) == 0 || strncasecmp(p, "https://", 8) == 0 || strncasecmp(p, "www.", 4) == 0) {
            while (*p && !isspace((unsigned char)*p) &&
                   *p != '<' && *p != '>' && *p != '(' && *p != ')' && pos + 8 < outsz) {
                if (strncmp(p, "://", 3) == 0) {
                    memcpy(out + pos, ":\xE2\x80\x8B//", 6);
                    pos += 6; p += 3;
                } else if (*p == '.') {
                    memcpy(out + pos, ".\xE2\x80\x8B", 4);
                    pos += 4; p++;
                } else {
                    unsigned char c = (unsigned char)*p;
                    size_t clen = (c < 0x80) ? 1 : ((c & 0xE0) == 0xC0 ? 2 : ((c & 0xF0) == 0xE0 ? 3 : ((c & 0xF8) == 0xF0 ? 4 : 1)));
                    if (pos + clen + 1 >= outsz) break;
                    for (size_t k = 0; k < clen && *p; k++) out[pos++] = *p++;
                }
            }
        } else {
            unsigned char c = (unsigned char)*p;
            size_t clen = (c < 0x80) ? 1 : ((c & 0xE0) == 0xC0 ? 2 : ((c & 0xF0) == 0xE0 ? 3 : ((c & 0xF8) == 0xF0 ? 4 : 1)));
            if (pos + clen + 1 >= outsz) break;
            for (size_t k = 0; k < clen && *p; k++) out[pos++] = *p++;
        }
    }
    out[pos] = '\0';
}

static int qq_has_md_block(const char *s, size_t len) {
    size_t i = 0;
    while (i < len) {
        while (i < len && (s[i] == ' ' || s[i] == '\t')) i++;
        if (i < len) {
            if (s[i] == '#' || s[i] == '>' || s[i] == '|') return 1;
            if (i + 2 < len && ((s[i] == '`' && s[i+1] == '`' && s[i+2] == '`') ||
                                (s[i] == '~' && s[i+1] == '~' && s[i+2] == '~'))) return 1;
            if (i + 1 < len && (s[i] == '-' || s[i] == '*' || s[i] == '+') &&
                (s[i+1] == ' ' || s[i+1] == '\t')) return 1;
            if (isdigit((unsigned char)s[i])) {
                size_t j = i;
                while (j < len && isdigit((unsigned char)s[j])) j++;
                if (j + 1 < len && s[j] == '.' && (s[j+1] == ' ' || s[j+1] == '\t')) return 1;
            }
        }
        while (i < len && s[i] != '\n') i++;
        if (i < len && s[i] == '\n') i++;
    }
    return 0;
}

static void format_qq_markdown(const char *title, const char *body, char *out, size_t outsz) {
    size_t pos = 0;
    if (!out || outsz == 0) return;
    out[0] = '\0';
    while (title && isspace((unsigned char)*title)) title++;
    size_t tlen = title ? strlen(title) : 0;
    while (tlen > 0 && isspace((unsigned char)title[tlen - 1])) tlen--;

    if (tlen > 0) {
        int w = snprintf(out + pos, outsz - pos, "### %.*s", (int)tlen, title);
        if (w > 0) pos += ((size_t)w < outsz - pos) ? (size_t)w : (outsz - pos - 1);
    }
    if (!body || !*body) return;

    const char *sep = strstr(body, "\n\n");
    size_t head_len = sep ? (size_t)(sep - body) : strlen(body);
    const char *rest = sep ? (sep + 2) : NULL;

    if (head_len > 0) {
        if (pos > 0 && pos + 2 < outsz) { out[pos++] = '\n'; out[pos++] = '\n'; }
        int plain_head = !qq_has_md_block(body, head_len);
        for (size_t i = 0; i < head_len && pos + 4 < outsz; i++) {
            if (plain_head && body[i] == '\n') {
                out[pos++] = ' '; out[pos++] = ' '; out[pos++] = '\n';
            } else {
                out[pos++] = body[i];
            }
        }
        out[pos] = '\0';
    }
    if (rest && *rest && pos + 2 < outsz) {
        if (pos > 0) { out[pos++] = '\n'; out[pos++] = '\n'; }
        snprintf(out + pos, outsz - pos, "%s", rest);
    }
}

static pthread_mutex_t g_qq_mtx = PTHREAD_MUTEX_INITIALIZER;
static char g_qq_tok[256] = "";
static char g_qq_tok_appid[64] = "";
static char g_qq_tok_secret[128] = "";
static long g_qq_tok_refresh_at = 0;
static unsigned long g_qq_gen = 0;
static unsigned long g_qq_tok_gen = 0;
static unsigned long g_qq_reset_epoch = 0;

void qq_reset_token_cache(void) {
    pthread_mutex_lock(&g_qq_mtx);
    memzero_volatile(g_qq_tok, sizeof(g_qq_tok));
    memzero_volatile(g_qq_tok_appid, sizeof(g_qq_tok_appid));
    memzero_volatile(g_qq_tok_secret, sizeof(g_qq_tok_secret));
    g_qq_tok_refresh_at = 0;
    g_qq_tok_gen = 0;
    g_qq_gen++;
    g_qq_reset_epoch++;
    pthread_mutex_unlock(&g_qq_mtx);
}

static int qq_get_token(const app_config_t *cfg, const char *failed_token,
                        char *tok, size_t toksz, char *err, size_t errsz) {
    long now = mono_sec();
    unsigned long gen = 0, epoch = 0;
    pthread_mutex_lock(&g_qq_mtx);
    int cred_match = (g_qq_tok[0] != '\0' &&
                      strcmp(g_qq_tok_appid, cfg->qq_app_id) == 0 &&
                      strcmp(g_qq_tok_secret, cfg->qq_app_secret) == 0);
    if (failed_token && failed_token[0]) {
        if (cred_match && strcmp(g_qq_tok, failed_token) != 0 && now < g_qq_tok_refresh_at) {
            snprintf(tok, toksz, "%s", g_qq_tok);
            pthread_mutex_unlock(&g_qq_mtx);
            return 0;
        }
        if (cred_match && strcmp(g_qq_tok, failed_token) == 0) {
            memzero_volatile(g_qq_tok, sizeof(g_qq_tok));
            g_qq_tok_refresh_at = 0;
        }
    } else if (cred_match && now < g_qq_tok_refresh_at) {
        snprintf(tok, toksz, "%s", g_qq_tok);
        pthread_mutex_unlock(&g_qq_mtx);
        return 0;
    }
    gen = ++g_qq_gen;
    epoch = g_qq_reset_epoch;
    pthread_mutex_unlock(&g_qq_mtx);

    char e_id[128], e_sec[256], body[512], resp[1024];
    json_escape(cfg->qq_app_id, e_id, sizeof(e_id));
    json_escape(cfg->qq_app_secret, e_sec, sizeof(e_sec));
    snprintf(body, sizeof(body), "{\"appId\":\"%s\",\"clientSecret\":\"%s\"}", e_id, e_sec);
    int hc = 0;
    int r = http_request("POST", "https://api.bot.qq.com/app/getAppAccessToken",
                         "Accept: application/json\r\n", "application/json", body, &hc, resp, sizeof(resp));
    memzero_volatile(e_sec, sizeof(e_sec));
    memzero_volatile(body, sizeof(body));

    char newtok[256] = "";
    if (r == 0 && json_get_str(resp, "access_token", newtok, sizeof(newtok)) == 0) {
        char *s = newtok;
        while (*s && isspace((unsigned char)*s)) s++;
        size_t sl = strlen(s);
        while (sl > 0 && isspace((unsigned char)s[sl - 1])) s[--sl] = '\0';
        if (sl > 0) {
            int ttl = 7200;
            if (json_get_strict_int(resp, "expires_in", &ttl) != 0 || ttl <= 0) ttl = 7200;
            if (ttl < 10) ttl = 10;
            long margin = ttl / 2;
            if (margin > 60) margin = 60;
            long refresh_at = mono_sec() + ttl - margin;

            pthread_mutex_lock(&g_qq_mtx);
            if (g_qq_reset_epoch == epoch && (!g_qq_tok[0] || g_qq_tok_gen <= gen)) {
                snprintf(g_qq_tok, sizeof(g_qq_tok), "%s", s);
                snprintf(g_qq_tok_appid, sizeof(g_qq_tok_appid), "%s", cfg->qq_app_id);
                snprintf(g_qq_tok_secret, sizeof(g_qq_tok_secret), "%s", cfg->qq_app_secret);
                g_qq_tok_refresh_at = refresh_at;
                g_qq_tok_gen = gen;
            }
            pthread_mutex_unlock(&g_qq_mtx);
            snprintf(tok, toksz, "%s", s);
            return 0;
        }
    }
    char emsg[128] = "";
    if (json_get_str(resp, "message", emsg, sizeof(emsg)) != 0) {
        json_get_str(resp, "msg", emsg, sizeof(emsg));
    }
    if (emsg[0]) snprintf(err, errsz, "token HTTP %d %s", hc, emsg);
    else snprintf(err, errsz, "token HTTP %d %.60s", hc, resp);
    return -1;
}

typedef struct {
    int ok;
    int http_code;
    int has_code;
    int qq_code;
    int auth_failed;
    char err[160];
} qq_res_t;

static void qq_parse_msg_result(int http_ok, int http_code, const char *resp, qq_res_t *out) {
    memset(out, 0, sizeof(*out));
    out->http_code = http_code;
    const char *p = resp ? resp : "";
    while (*p && isspace((unsigned char)*p)) p++;
    if (!*p) {
        out->ok = http_ok ? 1 : 0;
        if (!out->ok) snprintf(out->err, sizeof(out->err), "HTTP %d", http_code);
        return;
    }
    if (*p != '{') {
        out->ok = 0;
        if (http_ok) snprintf(out->err, sizeof(out->err), "invalid json response");
        else snprintf(out->err, sizeof(out->err), "HTTP %d %.80s", http_code, p);
        return;
    }

    static const char *code_keys[] = { "code", "errcode", "err_code", "StatusCode", NULL };
    int parsed_code = 0;
    int found_int_code = 0;
    int found_bad_code = 0;
    for (int i = 0; code_keys[i]; i++) {
        if (json_get_strict_int(p, code_keys[i], &parsed_code) == 0) {
            found_int_code = 1;
            break;
        }
        // Detect non-integer / boolean code values (e.g. "code":false/true or "code":"ERR")
        char sbuf[32] = "";
        if ((json_get_str(p, code_keys[i], sbuf, sizeof(sbuf)) == 0 && sbuf[0]) ||
            json_is_bool(p, code_keys[i], NULL)) {
            found_bad_code = 1;
            break;
        }
    }

    int ok_val = 1;
    int ok_false = (json_is_bool(p, "ok", &ok_val) && ok_val == 0);
    int code_ok = !found_bad_code && (!found_int_code || parsed_code == 0 || parsed_code == 200);
    if (found_int_code) {
        out->has_code = 1;
        out->qq_code = parsed_code;
    }
    if (http_ok && !ok_false && code_ok) {
        out->ok = 1;
        return;
    }

    out->ok = 0;
    out->auth_failed = (http_code == 401 ||
                        (found_int_code && (parsed_code == 11244 || parsed_code == 11281 || parsed_code == 11282)));
    char msg[128] = "";
    static const char *msg_keys[] = { "msg", "errmsg", "description", "errorDescription", "message", NULL };
    for (int i = 0; msg_keys[i]; i++) {
        if (json_get_str(p, msg_keys[i], msg, sizeof(msg)) == 0 && msg[0]) break;
    }
    if (found_int_code && msg[0]) {
        snprintf(out->err, sizeof(out->err), "HTTP %d code=%d %.90s", http_code, parsed_code, msg);
    } else if (found_int_code) {
        snprintf(out->err, sizeof(out->err), "HTTP %d code=%d", http_code, parsed_code);
    } else if (msg[0]) {
        snprintf(out->err, sizeof(out->err), "HTTP %d %.100s", http_code, msg);
    } else {
        snprintf(out->err, sizeof(out->err), "HTTP %d %.80s", http_code, p);
    }
}

static int qq_can_fallback_markdown(const qq_res_t *r) {
    if (r->auth_failed || r->http_code <= 0 || r->http_code == 429 || r->http_code >= 500) return 0;
    if (r->has_code && r->qq_code == 40054008) return 1;
    if (r->http_code == 400 || r->http_code == 403) {
        if (str_contains_ci(r->err, "markdown") ||
            str_contains_ci(r->err, "msg_type") ||
            str_contains_ci(r->err, "not allowed") ||
            str_contains_ci(r->err, "no permission") ||
            strstr(r->err, "无权限") != NULL ||
            strstr(r->err, "不支持") != NULL) {
            return 1;
        }
    }
    return 0;
}

static void qq_post_with_auth(const app_config_t *cfg, const char *url, const char *body, qq_res_t *res) {
    char tok[256] = "", failed_tok[256] = "", resp[1024] = "";
    memset(res, 0, sizeof(*res));
    for (int attempt = 0; attempt < 2; attempt++) {
        if (qq_get_token(cfg, failed_tok[0] ? failed_tok : NULL, tok, sizeof(tok), res->err, sizeof(res->err)) != 0) {
            res->ok = 0;
            res->auth_failed = 1;
            return;
        }
        char hdr[340];
        snprintf(hdr, sizeof(hdr), "Accept: application/json\r\nAuthorization: QQBot %s\r\n", tok);
        int hc = 0;
        int r = http_request("POST", url, hdr, "application/json", body, &hc, resp, sizeof(resp));
        qq_parse_msg_result(r == 0, hc, resp, res);
        if (res->ok || !res->auth_failed || attempt > 0) return;
        snprintf(failed_tok, sizeof(failed_tok), "%s", tok);
    }
}

void push_sms_all(const app_config_t *cfg, const sms_record_t *rec,
                  const char *only_channel, char *summary, size_t sumsz) {
    summary[0] = '\0';
    int any = 0;

    char title[256];
    if (rec->code[0]) {
        snprintf(title, sizeof(title), "[%s] %s 验证码: %s",
                 cfg->device_name[0] ? cfg->device_name : "F31Pro", rec->sender, rec->code);
    } else {
        snprintf(title, sizeof(title), "[%s] 新短信 - %s",
                 cfg->device_name[0] ? cfg->device_name : "F31Pro", rec->sender);
    }

    char full_text[2560];
    snprintf(full_text, sizeof(full_text),
             "发件人: %s\n本机号: %s\n时间: %s\n\n%s",
             rec->sender, rec->phone[0] ? rec->phone : "-", rec->timestamp, rec->content);

    char j_title[512], j_text[4096], j_content[3072], j_code[64];
    json_escape(title, j_title, sizeof(j_title));
    json_escape(full_text, j_text, sizeof(j_text));
    json_escape(rec->content, j_content, sizeof(j_content));
    json_escape(rec->code, j_code, sizeof(j_code));

    int http_code = 0;
    char resp[512];

    // 0. QQ Official Bot (q.qq.com)
    if ((!only_channel && cfg->qq_enabled) || (only_channel && strcmp(only_channel, "qqbot") == 0)) {
        any = 1;
        char err[160] = "";
        int ok = 0;
        if (!cfg->qq_app_id[0] || !cfg->qq_app_secret[0] || !cfg->qq_target[0]) {
            snprintf(err, sizeof(err), "请填 AppID/Secret/Target");
        } else {
            const char *base = cfg->qq_sandbox ? "https://sandbox.api.sgroup.qq.com" : "https://api.bot.qq.com";
            const char *scene = cfg->qq_scene[0] ? cfg->qq_scene : "c2c";
            char tgt_enc[256], url[512];
            url_encode(cfg->qq_target, tgt_enc, sizeof(tgt_enc));
            int is_v2 = 1;
            if (strcmp(scene, "group") == 0) snprintf(url, sizeof(url), "%s/v2/groups/%s/messages", base, tgt_enc);
            else if (strcmp(scene, "channel") == 0) { snprintf(url, sizeof(url), "%s/channels/%s/messages", base, tgt_enc); is_v2 = 0; }
            else if (strcmp(scene, "dms") == 0) { snprintf(url, sizeof(url), "%s/dms/%s/messages", base, tgt_enc); is_v2 = 0; }
            else snprintf(url, sizeof(url), "%s/v2/users/%s/messages", base, tgt_enc);

            char raw_msg[3072], safe_msg[3584], j_qq[4608], body[5120];
            if (title[0] && full_text[0]) snprintf(raw_msg, sizeof(raw_msg), "%s\n%s", title, full_text);
            else snprintf(raw_msg, sizeof(raw_msg), "%s", title[0] ? title : full_text);

            qq_res_t qr;
            if (is_v2 && cfg->qq_markdown) {
                format_qq_markdown(title, full_text, safe_msg, sizeof(safe_msg));
                json_escape(safe_msg, j_qq, sizeof(j_qq));
                snprintf(body, sizeof(body), "{\"msg_type\":2,\"markdown\":{\"content\":\"%s\"}}", j_qq);
                qq_post_with_auth(cfg, url, body, &qr);
                if (!qr.ok && qq_can_fallback_markdown(&qr)) {
                    qq_res_t pr;
                    sanitize_qq_urls(raw_msg, safe_msg, sizeof(safe_msg));
                    json_escape(safe_msg, j_qq, sizeof(j_qq));
                    snprintf(body, sizeof(body), "{\"msg_type\":0,\"content\":\"%s\"}", j_qq);
                    qq_post_with_auth(cfg, url, body, &pr);
                    if (pr.ok) {
                        ok = 1;
                    } else {
                        snprintf(err, sizeof(err), "md:%s; plain:%s", qr.err, pr.err);
                    }
                } else if (qr.ok) {
                    ok = 1;
                } else {
                    snprintf(err, sizeof(err), "%s", qr.err);
                }
            } else {
                if (is_v2) sanitize_qq_urls(raw_msg, safe_msg, sizeof(safe_msg));
                else snprintf(safe_msg, sizeof(safe_msg), "%s", raw_msg);
                json_escape(safe_msg, j_qq, sizeof(j_qq));
                if (is_v2) snprintf(body, sizeof(body), "{\"msg_type\":0,\"content\":\"%s\"}", j_qq);
                else snprintf(body, sizeof(body), "{\"content\":\"%s\"}", j_qq);
                qq_post_with_auth(cfg, url, body, &qr);
                if (qr.ok) ok = 1;
                else snprintf(err, sizeof(err), "%s", qr.err);
            }
        }
        append_status(summary, sumsz, "QQBot", ok, err);
        log_msg("Push QQBot -> %s (%s)", ok ? "OK" : "FAIL", ok ? "OK" : err);
    }

    // 1. SMTP Email (QQ Mail / 163 / Gmail / Custom SMTPS)
    if ((!only_channel && cfg->smtp_enabled) || (only_channel && strcmp(only_channel, "smtp") == 0)) {
        any = 1;
        char err[128] = "";
        int r = smtp_send_mail(cfg->smtp_host, cfg->smtp_port, cfg->smtp_user, cfg->smtp_pass,
                               cfg->smtp_to[0] ? cfg->smtp_to : cfg->smtp_user,
                               title, full_text, err, sizeof(err));
        append_status(summary, sumsz, "SMTP", r == 0, err);
        log_msg("Push SMTP -> %s (%s)", r == 0 ? "OK" : "FAIL", err);
    }

    // 2. Bark (iOS)
    if ((!only_channel && cfg->bark_enabled) || (only_channel && strcmp(only_channel, "bark") == 0)) {
        any = 1;
        char url[320];
        snprintf(url, sizeof(url), "%s", cfg->bark_url);
        size_t ul = strlen(url);
        while (ul > 0 && url[ul - 1] == '/') url[--ul] = '\0';
        char body[5632];
        if (rec->code[0]) {
            snprintf(body, sizeof(body),
                     "{\"title\":\"%s\",\"body\":\"%s\",\"group\":\"SMS\",\"copy\":\"%s\",\"autoCopy\":1}",
                     j_title, j_text, j_code);
        } else {
            snprintf(body, sizeof(body),
                     "{\"title\":\"%s\",\"body\":\"%s\",\"group\":\"SMS\"}",
                     j_title, j_text);
        }
        int r = http_request("POST", url, NULL, "application/json; charset=utf-8", body,
                             &http_code, resp, sizeof(resp));
        char detail[64]; snprintf(detail, sizeof(detail), "HTTP %d", http_code);
        append_status(summary, sumsz, "Bark", r == 0, detail);
        log_msg("Push Bark -> %s (HTTP %d)", r == 0 ? "OK" : "FAIL", http_code);
    }

    // 3. ntfy
    if ((!only_channel && cfg->ntfy_enabled) || (only_channel && strcmp(only_channel, "ntfy") == 0)) {
        any = 1;
        char hdr[512] = "";
        char subj64[384];
        b64_encode((const unsigned char *)title, strlen(title), subj64, sizeof(subj64));
        if (cfg->ntfy_token[0]) {
            snprintf(hdr, sizeof(hdr), "Title: =?UTF-8?B?%s?=\r\nAuthorization: Bearer %s\r\n",
                     subj64, cfg->ntfy_token);
        } else {
            snprintf(hdr, sizeof(hdr), "Title: =?UTF-8?B?%s?=\r\n", subj64);
        }
        int r = http_request("POST", cfg->ntfy_url, hdr, "text/plain; charset=utf-8", full_text,
                             &http_code, resp, sizeof(resp));
        char detail[64]; snprintf(detail, sizeof(detail), "HTTP %d", http_code);
        append_status(summary, sumsz, "ntfy", r == 0, detail);
        log_msg("Push ntfy -> %s (HTTP %d)", r == 0 ? "OK" : "FAIL", http_code);
    }

    // 4. DingTalk
    if ((!only_channel && cfg->dingtalk_enabled) || (only_channel && strcmp(only_channel, "dingtalk") == 0)) {
        any = 1;
        char url[640];
        if (cfg->dingtalk_secret[0]) {
            long long ts = (long long)time(NULL) * 1000LL;
            char to_sign[256], sig_b64[128], sig_enc[256];
            snprintf(to_sign, sizeof(to_sign), "%lld\n%s", ts, cfg->dingtalk_secret);
            hmac_sha256_b64(cfg->dingtalk_secret, to_sign, sig_b64, sizeof(sig_b64));
            url_encode(sig_b64, sig_enc, sizeof(sig_enc));
            snprintf(url, sizeof(url), "%s%stimestamp=%lld&sign=%s",
                     cfg->dingtalk_url, strchr(cfg->dingtalk_url, '?') ? "&" : "?", ts, sig_enc);
        } else {
            snprintf(url, sizeof(url), "%s", cfg->dingtalk_url);
        }
        char body[5632];
        snprintf(body, sizeof(body),
                 "{\"msgtype\":\"text\",\"text\":{\"content\":\"%s\\n%s\"}}",
                 j_title, j_text);
        int r = http_request("POST", url, NULL, "application/json; charset=utf-8", body,
                             &http_code, resp, sizeof(resp));
        int ok = (r == 0 && (json_get_int(resp, "errcode", -1) == 0));
        char detail[64]; snprintf(detail, sizeof(detail), "HTTP %d", http_code);
        append_status(summary, sumsz, "DingTalk", ok, detail);
        log_msg("Push DingTalk -> %s (HTTP %d, %.80s)", ok ? "OK" : "FAIL", http_code, resp);
    }

    // 5. WeCom (企业微信)
    if ((!only_channel && cfg->wecom_enabled) || (only_channel && strcmp(only_channel, "wecom") == 0)) {
        any = 1;
        char body[5632];
        snprintf(body, sizeof(body),
                 "{\"msgtype\":\"text\",\"text\":{\"content\":\"%s\\n%s\"}}",
                 j_title, j_text);
        int r = http_request("POST", cfg->wecom_url, NULL, "application/json; charset=utf-8", body,
                             &http_code, resp, sizeof(resp));
        int ok = (r == 0 && (json_get_int(resp, "errcode", -1) == 0));
        char detail[64]; snprintf(detail, sizeof(detail), "HTTP %d", http_code);
        append_status(summary, sumsz, "WeCom", ok, detail);
        log_msg("Push WeCom -> %s (HTTP %d)", ok ? "OK" : "FAIL", http_code);
    }

    // 6. Feishu (飞书)
    if ((!only_channel && cfg->feishu_enabled) || (only_channel && strcmp(only_channel, "feishu") == 0)) {
        any = 1;
        char body[5632];
        if (cfg->feishu_secret[0]) {
            long long ts = (long long)time(NULL);
            char keystr[256], sig_b64[128];
            snprintf(keystr, sizeof(keystr), "%lld\n%s", ts, cfg->feishu_secret);
            hmac_sha256_b64(keystr, "", sig_b64, sizeof(sig_b64));
            snprintf(body, sizeof(body),
                     "{\"timestamp\":\"%lld\",\"sign\":\"%s\",\"msg_type\":\"text\",\"content\":{\"text\":\"%s\\n%s\"}}",
                     ts, sig_b64, j_title, j_text);
        } else {
            snprintf(body, sizeof(body),
                     "{\"msg_type\":\"text\",\"content\":{\"text\":\"%s\\n%s\"}}",
                     j_title, j_text);
        }
        int r = http_request("POST", cfg->feishu_url, NULL, "application/json; charset=utf-8", body,
                             &http_code, resp, sizeof(resp));
        int ok = (r == 0 && (json_get_int(resp, "code", -1) == 0 || json_get_int(resp, "StatusCode", -1) == 0));
        char detail[64]; snprintf(detail, sizeof(detail), "HTTP %d", http_code);
        append_status(summary, sumsz, "Feishu", ok, detail);
        log_msg("Push Feishu -> %s (HTTP %d)", ok ? "OK" : "FAIL", http_code);
    }

    // 7. Telegram
    if ((!only_channel && cfg->tg_enabled) || (only_channel && strcmp(only_channel, "tg") == 0)) {
        any = 1;
        char api[160];
        snprintf(api, sizeof(api), "%s", cfg->tg_api[0] ? cfg->tg_api : "https://api.telegram.org");
        size_t al = strlen(api);
        while (al > 0 && api[al - 1] == '/') api[--al] = '\0';
        char url[384], body[4608];
        snprintf(url, sizeof(url), "%s/bot%s/sendMessage", api, cfg->tg_token);
        snprintf(body, sizeof(body),
                 "{\"chat_id\":\"%s\",\"text\":\"%s\\n%s\"}",
                 cfg->tg_chat_id, j_title, j_text);
        int r = http_request("POST", url, NULL, "application/json; charset=utf-8", body,
                             &http_code, resp, sizeof(resp));
        char detail[64]; snprintf(detail, sizeof(detail), "HTTP %d", http_code);
        append_status(summary, sumsz, "TG", r == 0, detail);
        log_msg("Push TG -> %s (HTTP %d)", r == 0 ? "OK" : "FAIL", http_code);
    }

    // 8. PushPlus
    if ((!only_channel && cfg->pushplus_enabled) || (only_channel && strcmp(only_channel, "pushplus") == 0)) {
        any = 1;
        char body[5632];
        snprintf(body, sizeof(body),
                 "{\"token\":\"%s\",\"title\":\"%s\",\"content\":\"%s\",\"template\":\"txt\"}",
                 cfg->pushplus_token, j_title, j_text);
        int r = http_request("POST", "https://www.pushplus.plus/send", NULL,
                             "application/json; charset=utf-8", body,
                             &http_code, resp, sizeof(resp));
        int ok = (r == 0 && (json_get_int(resp, "code", -1) == 200));
        char detail[64]; snprintf(detail, sizeof(detail), "HTTP %d", http_code);
        append_status(summary, sumsz, "PushPlus", ok, detail);
        log_msg("Push PushPlus -> %s (HTTP %d)", ok ? "OK" : "FAIL", http_code);
    }

    // 9. Custom Webhook
    if ((!only_channel && cfg->webhook_enabled) || (only_channel && strcmp(only_channel, "webhook") == 0)) {
        any = 1;
        char url[1024], body[4608], hdr[640] = "";
        int bad_hdr = 0;
        replace_tpl(cfg->webhook_url, rec, title, 0, url, sizeof(url));
        const char *m = (cfg->webhook_method[0] && strcasecmp(cfg->webhook_method, "GET") == 0) ? "GET" : "POST";
        if (cfg->webhook_token[0]) {
            for (const char *tp = cfg->webhook_token; *tp && !bad_hdr; tp++) {
                unsigned char tc = (unsigned char)*tp;
                if (tc < 0x20 || tc == 0x7F) bad_hdr = 1;
            }
            if (!bad_hdr) {
                snprintf(hdr, sizeof(hdr), "Authorization: Bearer %s\r\n", cfg->webhook_token);
            }
        }
        if (!bad_hdr && cfg->webhook_header[0]) {
            const char *colon = strchr(cfg->webhook_header, ':');
            if (!colon || colon == cfg->webhook_header) bad_hdr = 1;
            for (const char *hp = cfg->webhook_header; *hp && !bad_hdr; hp++) {
                unsigned char hc_c = (unsigned char)*hp;
                if (hc_c < 0x20 || hc_c == 0x7F) bad_hdr = 1;
            }
            if (!bad_hdr) {
                size_t hl = strlen(hdr);
                snprintf(hdr + hl, sizeof(hdr) - hl, "%s\r\n", cfg->webhook_header);
            }
        }
        int r = -1;
        if (bad_hdr) {
            http_code = 0;
        } else if (strcmp(m, "GET") == 0) {
            r = http_request("GET", url, hdr, NULL, NULL, &http_code, resp, sizeof(resp));
        } else {
            replace_tpl(cfg->webhook_body, rec, title, 1, body, sizeof(body));
            r = http_request("POST", url, hdr, "application/json; charset=utf-8", body,
                             &http_code, resp, sizeof(resp));
        }
        char detail[128];
        if (bad_hdr) snprintf(detail, sizeof(detail), "invalid header/token");
        else if (r != 0 && resp[0]) snprintf(detail, sizeof(detail), "HTTP %d %.60s", http_code, resp);
        else snprintf(detail, sizeof(detail), "HTTP %d", http_code);
        append_status(summary, sumsz, "Webhook", r == 0, detail);
        log_msg("Push Webhook -> %s (%s)", r == 0 ? "OK" : "FAIL", detail);
    }

    if (!any) snprintf(summary, sumsz, "未启用推送渠道");
}

// ---- Auto-retry queue for failed pushes (network drop resilience) ----
#define MAX_RETRY_Q 16
typedef struct {
    int active;
    unsigned long gen;
    sms_record_t rec;
    int attempts;
    long next_try_mono;
    unsigned int failed_mask;
} retry_item_t;

static pthread_mutex_t g_retry_mtx = PTHREAD_MUTEX_INITIALIZER;
static retry_item_t g_retry_q[MAX_RETRY_Q];
static unsigned long g_retry_gen = 0;

static const struct { const char *label; const char *key; } g_ch_map[] = {
    { "QQBot:FAIL",    "qqbot"    },
    { "SMTP:FAIL",     "smtp"     },
    { "Bark:FAIL",     "bark"     },
    { "ntfy:FAIL",     "ntfy"     },
    { "DingTalk:FAIL", "dingtalk" },
    { "WeCom:FAIL",    "wecom"    },
    { "Feishu:FAIL",   "feishu"   },
    { "TG:FAIL",       "tg"       },
    { "PushPlus:FAIL", "pushplus" },
    { "Webhook:FAIL",  "webhook"  },
};

static unsigned int parse_failed_mask(const char *status) {
    unsigned int m = 0;
    for (size_t i = 0; i < sizeof(g_ch_map)/sizeof(g_ch_map[0]); i++) {
        if (strstr(status, g_ch_map[i].label)) m |= (1u << i);
    }
    return m;
}

void retry_enqueue(const sms_record_t *rec) {
    if (!rec) return;
    unsigned int fmask = parse_failed_mask(rec->push_status);
    if (!fmask) return;
    pthread_mutex_lock(&g_retry_mtx);
    int slot = -1;
    for (int i = 0; i < MAX_RETRY_Q; i++) {
        if (g_retry_q[i].active && g_retry_q[i].rec.id == rec->id) { slot = i; break; }
    }
    if (slot < 0) {
        for (int i = 0; i < MAX_RETRY_Q; i++) {
            if (!g_retry_q[i].active) { slot = i; break; }
        }
    }
    if (slot < 0) {
        slot = 0;
        for (int i = 1; i < MAX_RETRY_Q; i++) {
            if (g_retry_q[i].attempts > g_retry_q[slot].attempts) slot = i;
        }
    }
    g_retry_q[slot].active = 1;
    g_retry_q[slot].gen = ++g_retry_gen;
    g_retry_q[slot].rec = *rec;
    g_retry_q[slot].attempts = 0;
    g_retry_q[slot].next_try_mono = mono_sec() + 30;
    g_retry_q[slot].failed_mask = fmask;
    pthread_mutex_unlock(&g_retry_mtx);
    log_msg("Queued SMS #%ld for auto-retry (mask=0x%x)", rec->id, fmask);
}

int retry_pending_count(void) {
    int c = 0;
    pthread_mutex_lock(&g_retry_mtx);
    for (int i = 0; i < MAX_RETRY_Q; i++) if (g_retry_q[i].active) c++;
    pthread_mutex_unlock(&g_retry_mtx);
    return c;
}

void retry_tick(void) {
    if (!wifi_has_default_route()) return;
    long now = mono_sec();

    // Pick at most one due item per tick so watchdog stays responsive
    int idx = -1;
    retry_item_t item;
    pthread_mutex_lock(&g_retry_mtx);
    for (int i = 0; i < MAX_RETRY_Q; i++) {
        if (g_retry_q[i].active && now >= g_retry_q[i].next_try_mono) {
            idx = i;
            item = g_retry_q[i];
            break;
        }
    }
    pthread_mutex_unlock(&g_retry_mtx);
    if (idx < 0) return;

    app_config_t cfg_copy;
    pthread_mutex_lock(&g_cfg_mtx);
    cfg_copy = g_cfg;
    pthread_mutex_unlock(&g_cfg_mtx);

    char merged_status[256] = "";
    unsigned int still_failed = 0;
    for (size_t i = 0; i < sizeof(g_ch_map)/sizeof(g_ch_map[0]); i++) {
        if (!(item.failed_mask & (1u << i))) continue;
        char one[128] = "";
        push_sms_all(&cfg_copy, &item.rec, g_ch_map[i].key, one, sizeof(one));
        if (merged_status[0]) strncat(merged_status, "; ", sizeof(merged_status) - strlen(merged_status) - 1);
        strncat(merged_status, one, sizeof(merged_status) - strlen(merged_status) - 1);
        if (strstr(one, ":FAIL")) still_failed |= (1u << i);
    }

    char final_status[256];
    pthread_mutex_lock(&g_retry_mtx);
    if (!g_retry_q[idx].active || g_retry_q[idx].rec.id != item.rec.id || g_retry_q[idx].gen != item.gen) {
        pthread_mutex_unlock(&g_retry_mtx);
        return;
    }
    if (still_failed == 0) {
        g_retry_q[idx].active = 0;
        pthread_mutex_unlock(&g_retry_mtx);
        snprintf(final_status, sizeof(final_status), "%s (自动补推成功)", merged_status);
        archive_update_push(item.rec.id, final_status);
        log_msg("Auto-retry SMS #%ld succeeded: %s", item.rec.id, merged_status);
    } else {
        g_retry_q[idx].attempts++;
        g_retry_q[idx].failed_mask = still_failed;
        int att = g_retry_q[idx].attempts;
        if (att >= 5) {
            g_retry_q[idx].active = 0;
            pthread_mutex_unlock(&g_retry_mtx);
            snprintf(final_status, sizeof(final_status), "%s (补推5次失败)", merged_status);
            archive_update_push(item.rec.id, final_status);
            log_msg("Auto-retry SMS #%ld gave up after 5 tries", item.rec.id);
        } else {
            long delay = 30L << att;
            if (delay > 600) delay = 600;
            g_retry_q[idx].next_try_mono = mono_sec() + delay;
            pthread_mutex_unlock(&g_retry_mtx);
            snprintf(final_status, sizeof(final_status), "%s (待补推 %d/5)", merged_status, att);
            archive_update_push(item.rec.id, final_status);
        }
    }
}
