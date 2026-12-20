#include "common.h"
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>

static pthread_mutex_t g_at_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_wifi_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_sms_mtx = PTHREAD_MUTEX_INITIALIZER;
static long g_next_sms_id = 0;

// ---- Safe direct execv("/bin/at", "send", cmd) with 8s timeout ----
int at_cmd(const char *cmd, char *out, size_t outsz) {
    if (!cmd || !out || outsz == 0) return -1;
    out[0] = '\0';
    pthread_mutex_lock(&g_at_mtx);

    int pfd[2];
    if (pipe(pfd) != 0) { pthread_mutex_unlock(&g_at_mtx); return -1; }
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        close(pfd[1]);
        char *argv[] = { "/bin/at", "send", (char *)cmd, NULL };
        execv("/bin/at", argv);
        _exit(127);
    }
    close(pfd[1]);
    if (pid < 0) { close(pfd[0]); pthread_mutex_unlock(&g_at_mtx); return -1; }

    fcntl(pfd[0], F_SETFL, O_NONBLOCK);
    size_t pos = 0;
    long start = mono_sec();
    while (pos + 1 < outsz) {
        if (mono_sec() - start >= 8) {
            kill(pid, SIGKILL);
            break;
        }
        struct pollfd fds = { pfd[0], POLLIN, 0 };
        int pr = poll(&fds, 1, 500);
        if (pr > 0 && (fds.revents & (POLLIN | POLLHUP))) {
            ssize_t n = read(pfd[0], out + pos, outsz - 1 - pos);
            if (n > 0) pos += (size_t)n;
            else break;
        }
    }
    out[pos] = '\0';
    close(pfd[0]);
    int st = 0;
    while (waitpid(pid, &st, WNOHANG) == 0) {
        if (mono_sec() - start >= 9) {
            kill(pid, SIGKILL);
            waitpid(pid, &st, 0);
            break;
        }
        usleep(50000);
    }
    pthread_mutex_unlock(&g_at_mtx);
    return (pos > 0) ? 0 : -1;
}

static void run_cmd_capture(const char *cmdline, char *out, size_t outsz) {
    out[0] = '\0';
    FILE *fp = popen(cmdline, "r");
    if (!fp) return;
    size_t n = fread(out, 1, outsz - 1, fp);
    out[n] = '\0';
    pclose(fp);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = '\0';
}

// ---- Multi-part SMS reassembly ----
#define MAX_PARTS 16
typedef struct {
    int  active;
    char sender[64];
    char timestamp[32];
    int  ref;
    int  total;
    int  received_mask;
    time_t first_seen;
    char segs[8][512];
} concat_slot_t;

static concat_slot_t g_concat[MAX_PARTS];

static long next_sms_id(void) {
    if (g_next_sms_id == 0) {
        long now = (long)time(NULL);
        long mx = archive_max_id();
        g_next_sms_id = (now > mx) ? now : mx;
        if (g_next_sms_id < 100000) g_next_sms_id = 100000;
    }
    return ++g_next_sms_id;
}

#define MAX_BATCH_PUSH 16
static sms_record_t g_batch_recs[MAX_BATCH_PUSH];
static int g_batch_count = 0;

// 64-entry FNV-1a PDU dedup ring (prevents repeated pushes when delete_after_read=0)
#define SEEN_RING_SZ 128
static uint64_t g_seen_pdu[SEEN_RING_SZ];
static int g_seen_pos = 0;

static uint64_t fnv1a_str(const char *s) {
    uint64_t h = 1469598103934665603ULL;
    for (; *s; s++) { h ^= (unsigned char)*s; h *= 1099511628211ULL; }
    return h ? h : 1;
}
static int seen_pdu_check_add(const char *hex) {
    uint64_t h = fnv1a_str(hex);
    for (int i = 0; i < SEEN_RING_SZ; i++) {
        if (g_seen_pdu[i] == h) return 1;
    }
    g_seen_pdu[g_seen_pos] = h;
    g_seen_pos = (g_seen_pos + 1) % SEEN_RING_SZ;
    return 0;
}

static void dispatch_complete_sms(const char *sender, const char *ts, const char *content) {
    sms_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.id = next_sms_id();
    snprintf(rec.sender, sizeof(rec.sender), "%s", sender);
    own_phone_get(rec.phone, sizeof(rec.phone));
    snprintf(rec.timestamp, sizeof(rec.timestamp), "%s", ts);
    snprintf(rec.content, sizeof(rec.content), "%s", content);
    extract_otp_code(rec.content, rec.code, sizeof(rec.code));
    snprintf(rec.push_status, sizeof(rec.push_status), "推送中...");

    log_msg("SMS received from %s (code=%s): %.80s", rec.sender, rec.code, rec.content);
    archive_append(&rec);
    if (g_batch_count < MAX_BATCH_PUSH) {
        g_batch_recs[g_batch_count++] = rec;
    }
}

static void feed_pdu_part(const pdu_part_t *p) {
    if (p->total <= 1 || p->total > 8) {
        dispatch_complete_sms(p->sender, p->timestamp, p->text);
        return;
    }
    int idx = -1;
    for (int i = 0; i < MAX_PARTS; i++) {
        if (g_concat[i].active && g_concat[i].ref == p->ref &&
            g_concat[i].total == p->total && strcmp(g_concat[i].sender, p->sender) == 0) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        for (int i = 0; i < MAX_PARTS; i++) {
            if (!g_concat[i].active) { idx = i; break; }
        }
    }
    if (idx < 0) {
        idx = 0;
        for (int i = 1; i < MAX_PARTS; i++) {
            if (g_concat[i].first_seen < g_concat[idx].first_seen) idx = i;
        }
        g_concat[idx].active = 0;
    }

    concat_slot_t *s = &g_concat[idx];
    if (!s->active) {
        memset(s, 0, sizeof(*s));
        s->active = 1;
        snprintf(s->sender, sizeof(s->sender), "%s", p->sender);
        snprintf(s->timestamp, sizeof(s->timestamp), "%s", p->timestamp);
        s->ref = p->ref;
        s->total = p->total;
        s->first_seen = (time_t)mono_sec();
    }
    if (p->seq >= 1 && p->seq <= 8) {
        snprintf(s->segs[p->seq - 1], sizeof(s->segs[0]), "%s", p->text);
        s->received_mask |= (1 << (p->seq - 1));
    }

    int full_mask = (1 << s->total) - 1;
    if ((s->received_mask & full_mask) == full_mask) {
        char merged[2048] = "";
        for (int k = 0; k < s->total; k++) {
            size_t l = strlen(merged);
            snprintf(merged + l, sizeof(merged) - l, "%s", s->segs[k]);
        }
        dispatch_complete_sms(s->sender, s->timestamp, merged);
        s->active = 0;
    }
}

static void flush_timed_out_concat(void) {
    long now = mono_sec();
    for (int i = 0; i < MAX_PARTS; i++) {
        concat_slot_t *s = &g_concat[i];
        if (s->active && now - s->first_seen >= 30) {
            char merged[2048] = "";
            for (int k = 0; k < s->total; k++) {
                if (s->received_mask & (1 << k)) {
                    size_t l = strlen(merged);
                    snprintf(merged + l, sizeof(merged) - l, "%s", s->segs[k]);
                }
            }
            dispatch_complete_sms(s->sender, s->timestamp, merged);
            s->active = 0;
        }
    }
}

static void refresh_own_phone(void) {
    char resp[256];
    if (at_cmd("AT+CNUM", resp, sizeof(resp)) == 0) {
        char *p = strstr(resp, "+CNUM:");
        if (p) {
            // +CNUM: "","+85200000000",145
            char *q1 = strchr(p, '"');
            if (q1) q1 = strchr(q1 + 1, '"');
            if (q1) q1 = strchr(q1 + 1, '"');
            if (q1) {
                char *q2 = strchr(q1 + 1, '"');
                char pbuf[64];
                if (q2 && q2 > q1 + 1 && (size_t)(q2 - q1 - 1) < sizeof(pbuf)) {
                    memcpy(pbuf, q1 + 1, (size_t)(q2 - q1 - 1));
                    pbuf[q2 - q1 - 1] = '\0';
                    own_phone_set(pbuf);
                }
            }
        }
    }
}

void modem_init_once(void) {
    char resp[512];
    app_config_t cfg;
    pthread_mutex_lock(&g_cfg_mtx);
    cfg = g_cfg;
    pthread_mutex_unlock(&g_cfg_mtx);

    // Wait briefly until SIM is ready on cold boot (up to 15s)
    for (int i = 0; i < 15; i++) {
        if (at_cmd("AT+CPIN?", resp, sizeof(resp)) == 0 && strstr(resp, "READY")) break;
        sleep(1);
    }

    int need_cfun = 0;
    if (at_cmd("AT+ZLTEBAND?", resp, sizeof(resp)) == 0 && !strstr(resp, "149,0,0,0,226,1")) {
        at_cmd("AT+ZLTEBAND=149,0,0,0,226,1,0,0,0", resp, sizeof(resp));
        need_cfun = 1;
    }
    if (at_cmd("AT+ZSET=\"VOICE_SUPPORT\"", resp, sizeof(resp)) == 0 && !strstr(resp, ",1")) {
        at_cmd("AT+ZSET=\"VOICE_SUPPORT\",1", resp, sizeof(resp));
        need_cfun = 1;
    }
    if (at_cmd("AT^SYSCONFIG?", resp, sizeof(resp)) == 0 && !strstr(resp, ",1,2")) {
        at_cmd("AT^SYSCONFIG=2,0,1,2", resp, sizeof(resp));
        need_cfun = 1;
    }
    if (need_cfun) {
        log_msg("Modem band/voice updated, bouncing RF (CFUN=0->1)...");
        at_cmd("AT+CFUN=0", resp, sizeof(resp));
        sleep(2);
        at_cmd("AT+CFUN=1", resp, sizeof(resp));
        sleep(4);
    }

    at_cmd("AT+CSMS=1", resp, sizeof(resp));
    at_cmd("AT+CNMI=3,1,0,1,0", resp, sizeof(resp));
    at_cmd("AT+CPMS=\"SM\",\"SM\",\"SM\"", resp, sizeof(resp));
    refresh_own_phone();

    if (cfg.plmn_lock[0]) {
        char ccmd[64];
        snprintf(ccmd, sizeof(ccmd), "AT+COPS=1,2,\"%s\",7", cfg.plmn_lock);
        log_msg("Modem locking PLMN: %s", ccmd);
        at_cmd(ccmd, resp, sizeof(resp));
    }
    if (cfg.disable_mobile_data) {
        int r = system("ifconfig wan1 down 2>/dev/null");
        (void)r;
    }
    char ph[64];
    own_phone_get(ph, sizeof(ph));
    log_msg("Modem init done (phone=%s, plmn_lock=%s)", ph, cfg.plmn_lock);
}

void modem_poll_sms(void) {
    pthread_mutex_lock(&g_sms_mtx);
    char resp[1024];
    char ph[64];
    own_phone_get(ph, sizeof(ph));
    if (!ph[0]) refresh_own_phone();

    if (at_cmd("AT+CPMS?", resp, sizeof(resp)) != 0) { pthread_mutex_unlock(&g_sms_mtx); return; }
    char *p = strstr(resp, "+CPMS:");
    if (!p) { pthread_mutex_unlock(&g_sms_mtx); return; }

    int used = 0, total = 40;
    // +CPMS: "SM",2,40,...
    char *comma = strchr(p, ',');
    if (comma) {
        used = atoi(comma + 1);
        char *comma2 = strchr(comma + 1, ',');
        if (comma2) total = atoi(comma2 + 1);
    }
    if (total <= 0 || total > 100) total = 40;

    if (used > 0) {
        int del_after = 1;
        pthread_mutex_lock(&g_cfg_mtx);
        del_after = g_cfg.delete_after_read;
        pthread_mutex_unlock(&g_cfg_mtx);

        int found = 0;
        for (int idx = 1; idx <= total && found < used; idx++) {
            char cmd[32];
            snprintf(cmd, sizeof(cmd), "AT+CMGR=%d", idx);
            if (at_cmd(cmd, resp, sizeof(resp)) != 0) continue;
            char *hdr = strstr(resp, "+CMGR:");
            if (!hdr) continue;

            // Find the hex PDU line right after +CMGR: ...\n
            char *nl = strchr(hdr, '\n');
            if (!nl) continue;
            while (*nl == '\r' || *nl == '\n') nl++;
            char *end = nl;
            while (*end && isxdigit((unsigned char)*end)) end++;
            if (end - nl < 20) continue;

            char hex[600];
            size_t hlen = (size_t)(end - nl);
            if (hlen >= sizeof(hex)) hlen = sizeof(hex) - 1;
            memcpy(hex, nl, hlen);
            hex[hlen] = '\0';

            found++;
            if (!del_after && seen_pdu_check_add(hex)) {
                continue;
            }
            pdu_part_t part;
            if (pdu_decode(hex, &part) == 0) {
                if (del_after) {
                    snprintf(cmd, sizeof(cmd), "AT+CMGD=%d", idx);
                    char dresp[128];
                    at_cmd(cmd, dresp, sizeof(dresp));
                }
                feed_pdu_part(&part);
            } else {
                log_msg("PDU decode failed at slot %d (len=%zu), archiving raw hex", idx, hlen);
                char raw_msg[700];
                snprintf(raw_msg, sizeof(raw_msg), "[PDU解析失败，原始HEX] %s", hex);
                time_t now = time(NULL);
                struct tm tm; localtime_r(&now, &tm);
                char ts[32];
                snprintf(ts, sizeof(ts), "%04d-%02d-%02d %02d:%02d:%02d",
                         tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
                dispatch_complete_sms("未知发件人", ts, raw_msg);
                if (del_after) {
                    snprintf(cmd, sizeof(cmd), "AT+CMGD=%d", idx);
                    char dresp[128];
                    at_cmd(cmd, dresp, sizeof(dresp));
                }
            }
        }
    }
    flush_timed_out_concat();

    sms_record_t *to_push = NULL;
    int push_n = g_batch_count;
    if (push_n > 0) {
        to_push = malloc((size_t)push_n * sizeof(sms_record_t));
        if (to_push) memcpy(to_push, g_batch_recs, (size_t)push_n * sizeof(sms_record_t));
        g_batch_count = 0;
    }
    pthread_mutex_unlock(&g_sms_mtx);

    if (to_push && push_n > 0) {
        app_config_t cfg_copy;
        pthread_mutex_lock(&g_cfg_mtx);
        cfg_copy = g_cfg;
        pthread_mutex_unlock(&g_cfg_mtx);
        for (int i = 0; i < push_n; i++) {
            push_sms_all(&cfg_copy, &to_push[i], NULL, to_push[i].push_status, sizeof(to_push[i].push_status));
            archive_update_push(to_push[i].id, to_push[i].push_status);
            if (strstr(to_push[i].push_status, ":FAIL")) {
                retry_enqueue(&to_push[i]);
            }
        }
        free(to_push);
    }
}

// Convert UTF-8 string to UCS-2 (UTF-16BE) uppercase hex for goahead SEND_SMS
static void utf8_to_ucs2_hex(const char *in, char *out, size_t outsz) {
    size_t pos = 0;
    const unsigned char *s = (const unsigned char *)in;
    while (*s && pos + 5 < outsz) {
        uint32_t cp = 0;
        if (*s < 0x80) { cp = *s++; }
        else if ((*s & 0xE0) == 0xC0 && s[1]) {
            cp = ((s[0] & 0x1F) << 6) | (s[1] & 0x3F); s += 2;
        } else if ((*s & 0xF0) == 0xE0 && s[1] && s[2]) {
            cp = ((s[0] & 0x0F) << 12) | ((s[1] & 0x3F) << 6) | (s[2] & 0x3F); s += 3;
        } else if ((*s & 0xF8) == 0xF0 && s[1] && s[2] && s[3]) {
            cp = ((s[0] & 0x07) << 18) | ((s[1] & 0x3F) << 12) | ((s[2] & 0x3F) << 6) | (s[3] & 0x3F); s += 4;
        } else { s++; continue; }
        if (cp <= 0xFFFF) {
            pos += (size_t)snprintf(out + pos, outsz - pos, "%04X", cp);
        }
    }
    out[pos] = '\0';
}

// Simple local HTTP helper for 127.0.0.1 goahead (needs Cookie extraction)
static int local_goahead_post(const char *cookie, const char *body,
                              char *out_cookie, size_t csz, char *resp, size_t rsz) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(80);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }

    char req[4096];
    int n = snprintf(req, sizeof(req),
        "POST /goform/goform_set_cmd_process HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Referer: http://127.0.0.1/index.html\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "%s%s%s"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n%s",
        (cookie && *cookie) ? "Cookie: " : "",
        (cookie && *cookie) ? cookie : "",
        (cookie && *cookie) ? "\r\n" : "",
        strlen(body), body);
    if (n < 0 || (size_t)n >= sizeof(req)) { close(fd); return -1; }
    size_t sent = 0;
    while (sent < (size_t)n) {
        ssize_t w = send(fd, req + sent, (size_t)n - sent, 0);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { close(fd); return -1; }
        sent += (size_t)w;
    }

    char raw[4096];
    size_t tot = 0;
    while (tot + 1 < sizeof(raw)) {
        ssize_t r = recv(fd, raw + tot, sizeof(raw) - 1 - tot, 0);
        if (r <= 0) break;
        tot += (size_t)r;
    }
    raw[tot] = '\0';
    close(fd);

    if (out_cookie && csz > 0) {
        out_cookie[0] = '\0';
        char *sc = strstr(raw, "Set-Cookie:");
        if (!sc) sc = strstr(raw, "set-cookie:");
        if (sc) {
            sc += 11;
            while (*sc == ' ') sc++;
            char *end = strpbrk(sc, ";\r\n");
            if (end && (size_t)(end - sc) < csz) {
                memcpy(out_cookie, sc, (size_t)(end - sc));
                out_cookie[end - sc] = '\0';
            }
        }
    }
    char *b = strstr(raw, "\r\n\r\n");
    snprintf(resp, rsz, "%s", b ? b + 4 : raw);
    return 0;
}

int modem_send_sms(const char *number, const char *text, char *err, size_t errsz) {
    if (!number || !*number || !text || !*text) {
        snprintf(err, errsz, "号码和内容不能为空");
        return -1;
    }
    char pw[64] = "admin", pw64[128], cookie[128] = "", resp[512] = "";
    run_cmd_capture("/bin/nv get Password 2>/dev/null", pw, sizeof(pw));
    if (!pw[0]) snprintf(pw, sizeof(pw), "admin");
    b64_encode((const unsigned char *)pw, strlen(pw), pw64, sizeof(pw64));

    char body[2560];
    snprintf(body, sizeof(body), "isTest=false&goformId=LOGIN&password=%s", pw64);
    if (local_goahead_post(NULL, body, cookie, sizeof(cookie), resp, sizeof(resp)) != 0) {
        snprintf(err, errsz, "无法连接本机 goahead (80端口)");
        return -1;
    }

    char hexmsg[2100], num_enc[128];
    utf8_to_ucs2_hex(text, hexmsg, sizeof(hexmsg));
    url_encode(number, num_enc, sizeof(num_enc));
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    char sms_time[48];
    snprintf(sms_time, sizeof(sms_time), "%02d;%02d;%02d;%02d;%02d;%02d;+8",
             (tm.tm_year + 1900) % 100, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec);

    snprintf(body, sizeof(body),
             "isTest=false&goformId=SEND_SMS&notCallback=true&Number=%s&sms_time=%s&MessageBody=%s&ID=-1&encode_type=UNICODE",
             num_enc, sms_time, hexmsg);
    if (local_goahead_post(cookie, body, NULL, 0, resp, sizeof(resp)) != 0) {
        snprintf(err, errsz, "发送请求失败");
        return -1;
    }
    log_msg("SEND_SMS to %s -> %.120s", number, resp);
    if (strstr(resp, "success")) {
        snprintf(err, errsz, "已提交基带发送");
        return 0;
    }
    snprintf(err, errsz, "发送返回: %.100s", resp);
    return -1;
}

void modem_get_status_json(char *out, size_t outsz) {
    char cops[128] = "", cereg[128] = "", creg[128] = "", rssi[128] = "";
    at_cmd("AT+COPS?", cops, sizeof(cops));
    at_cmd("AT+CEREG?", cereg, sizeof(cereg));
    at_cmd("AT+CREG?", creg, sizeof(creg));
    at_cmd("AT+ZRSSI", rssi, sizeof(rssi));

    char plmn[32] = "";
    int act = -1;
    char *p = strstr(cops, "+COPS:");
    if (p) {
        char *q1 = strchr(p, '"');
        if (q1) {
            char *q2 = strchr(q1 + 1, '"');
            if (q2 && (size_t)(q2 - q1 - 1) < sizeof(plmn)) {
                memcpy(plmn, q1 + 1, (size_t)(q2 - q1 - 1));
                plmn[q2 - q1 - 1] = '\0';
                char *c = strchr(q2, ',');
                if (c) act = atoi(c + 1);
            }
        }
    }
    const char *op_name = plmn;
    if (strcmp(plmn, "46001") == 0 || strcmp(plmn, "46009") == 0) op_name = "中国联通 (46001)";
    else if (strcmp(plmn, "46000") == 0 || strcmp(plmn, "46002") == 0 || strcmp(plmn, "46007") == 0) op_name = "中国移动";
    else if (strcmp(plmn, "46011") == 0 || strcmp(plmn, "46003") == 0) op_name = "中国电信";
    else if (strcmp(plmn, "46015") == 0) op_name = "中国广电";
    else if (!plmn[0]) op_name = "未注册";

    int rsrp = 0, sinr = 0;
    p = strstr(rssi, "+ZRSSI:");
    if (p) {
        sscanf(p + 7, " %d,%d", &rsrp, &sinr);
    }

    int creg_st = -1, cereg_st = -1;
    p = strstr(creg, "+CREG:");
    if (p) { char *c = strchr(p, ','); if (c) creg_st = atoi(c + 1); }
    p = strstr(cereg, "+CEREG:");
    if (p) { char *c = strchr(p, ','); if (c) cereg_st = atoi(c + 1); }

    char ph[64], e_op[128], e_ph[128];
    own_phone_get(ph, sizeof(ph));
    json_escape(op_name, e_op, sizeof(e_op));
    json_escape(ph, e_ph, sizeof(e_ph));

    snprintf(out, outsz,
             "{\"phone\":\"%s\",\"plmn\":\"%s\",\"operator\":\"%s\",\"act\":%d,"
             "\"rsrp\":%d,\"sinr\":%d,\"creg\":%d,\"cereg\":%d}",
             e_ph, plmn, e_op, act, rsrp, sinr, creg_st, cereg_st);
}

// ---- WiFi STA via wpa_supplicant Unix ctrl_interface (NO iw needed!) ----
static int wpa_ctrl_cmd(const char *cmd, char *reply, size_t rsz) {
    reply[0] = '\0';
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    struct sockaddr_un local, dest;
    memset(&local, 0, sizeof(local));
    local.sun_family = AF_UNIX;
    snprintf(local.sun_path, sizeof(local.sun_path), "/tmp/wpa_c_%d_%ld", getpid(), (long)pthread_self());
    unlink(local.sun_path);
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0) { close(fd); return -1; }

    memset(&dest, 0, sizeof(dest));
    dest.sun_family = AF_UNIX;
    snprintf(dest.sun_path, sizeof(dest.sun_path), "/tmp/wpa_ctrl/wlan0-vxd");

    struct timeval tv = { 2, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    int ok = -1;
    if (connect(fd, (struct sockaddr *)&dest, sizeof(dest)) == 0) {
        if (send(fd, cmd, strlen(cmd), 0) > 0) {
            ssize_t n = recv(fd, reply, rsz - 1, 0);
            if (n > 0) { reply[n] = '\0'; ok = 0; }
        }
    }
    close(fd);
    unlink(local.sun_path);
    return ok;
}

static int get_iface_ipv4(const char *ifname, char *ipbuf, size_t ipsz) {
    ipbuf[0] = '\0';
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    int r = ioctl(fd, SIOCGIFADDR, &ifr);
    close(fd);
    if (r != 0) return -1;
    struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
    inet_ntop(AF_INET, &sin->sin_addr, ipbuf, (socklen_t)ipsz);
    return 0;
}

static void apply_ap_state(int ap_on) {
    if (!ap_on) {
        int r = system("killall hostapd dnsmasq 2>/dev/null; ifconfig wlan0 down 2>/dev/null");
        (void)r;
    } else {
        int r = system("ifconfig wlan0 up 2>/dev/null; "
                       "ps | grep '[h]ostapd' >/dev/null || /bin/hostapd -B /etc_rw/wifi/hostapd.conf 2>/dev/null; "
                       "ps | grep '[d]nsmasq' >/dev/null || dnsmasq -i br0 -r /etc_rw/resolv.conf 2>/dev/null");
        (void)r;
    }
}

void wifi_apply_config(void) {
    pthread_mutex_lock(&g_wifi_mtx);
    app_config_t cfg;
    pthread_mutex_lock(&g_cfg_mtx);
    cfg = g_cfg;
    pthread_mutex_unlock(&g_cfg_mtx);

    apply_ap_state(cfg.ap_enabled);

    if (cfg.disable_mobile_data) {
        int r = system("ifconfig wan1 down 2>/dev/null");
        (void)r;
    }

    if (!cfg.wifi_ssid[0]) {
        pthread_mutex_unlock(&g_wifi_mtx);
        return;
    }

    FILE *f = fopen("/tmp/wpa_sta.conf", "w");
    if (f) {
        char essid[256], epsk[256];
        json_escape(cfg.wifi_ssid, essid, sizeof(essid));
        json_escape(cfg.wifi_psk, epsk, sizeof(epsk));
        fprintf(f, "ctrl_interface=/tmp/wpa_ctrl\nupdate_config=0\nnetwork={\n    ssid=\"%s\"\n", essid);
        if (cfg.wifi_psk[0]) {
            fprintf(f, "    psk=\"%s\"\n", epsk);
        } else {
            fprintf(f, "    key_mgmt=NONE\n");
        }
        fprintf(f, "    scan_ssid=1\n}\n");
        fclose(f);
    }

    int r = system("killall wpa_supplicant 2>/dev/null; rm -rf /tmp/wpa_ctrl; ifconfig wlan0-vxd up 2>/dev/null");
    (void)r;
    usleep(300000);

    char cmd[256];
    snprintf(cmd, sizeof(cmd), "%s -B -D nl80211 -i wlan0-vxd -c /tmp/wpa_sta.conf", WPA_BIN);
    r = system(cmd);
    (void)r;
    log_msg("WiFi STA started for SSID='%s' (AP=%d)", cfg.wifi_ssid, cfg.ap_enabled);
    pthread_mutex_unlock(&g_wifi_mtx);
}


int wifi_has_default_route(void) {
    char rchk[256] = "";
    run_cmd_capture("ip route 2>/dev/null | grep '^default' | grep wlan0-vxd", rchk, sizeof(rchk));
    return strstr(rchk, "wlan0-vxd") ? 1 : 0;
}

void wifi_watchdog_tick(void) {
    static long last_ntp = -30000;
    app_config_t cfg;
    pthread_mutex_lock(&g_cfg_mtx);
    cfg = g_cfg;
    pthread_mutex_unlock(&g_cfg_mtx);

    if (cfg.disable_mobile_data) {
        char w_ip[32];
        if (get_iface_ipv4("wan1", w_ip, sizeof(w_ip)) == 0) {
            int r = system("ifconfig wan1 down 2>/dev/null");
            (void)r;
        }
    }
    if (!cfg.ap_enabled) {
        char chk[64];
        run_cmd_capture("ps | grep '/bin/[h]ostapd' | head -n 1", chk, sizeof(chk));
        if (chk[0]) {
            pthread_mutex_lock(&g_wifi_mtx);
            apply_ap_state(0);
            pthread_mutex_unlock(&g_wifi_mtx);
        }
    }

    static long last_reg_chk = 0;
    struct timespec mts; clock_gettime(CLOCK_MONOTONIC, &mts);
    long now_m = (long)mts.tv_sec;
    if (cfg.plmn_lock[0] && (now_m - last_reg_chk >= 60)) {
        last_reg_chk = now_m;
        char r1[128] = "";
        if (at_cmd("AT+CEREG?", r1, sizeof(r1)) == 0 && !strstr(r1, ",1") && !strstr(r1, ",5")) {
            char ccmd[64], r2[128];
            at_cmd("AT+ZLTEBAND=149,0,0,0,226,1,0,0,0", r2, sizeof(r2));
            snprintf(ccmd, sizeof(ccmd), "AT+COPS=1,2,\"%s\",7", cfg.plmn_lock);
            log_msg("Modem watchdog re-locking PLMN: %s", ccmd);
            at_cmd(ccmd, r2, sizeof(r2));
        }
    }
    if (!cfg.wifi_ssid[0]) return;

    char st[1024];
    if (wpa_ctrl_cmd("STATUS", st, sizeof(st)) != 0) {
        log_msg("WiFi watchdog: wpa_supplicant not responding, restarting...");
        wifi_apply_config();
        return;
    }

    if (strstr(st, "wpa_state=COMPLETED")) {
        char ip[32];
        char rchk[256];
        run_cmd_capture("ip route 2>/dev/null | grep '^default' | grep wlan0-vxd", rchk, sizeof(rchk));
        if (get_iface_ipv4("wlan0-vxd", ip, sizeof(ip)) != 0 || !strstr(rchk, "wlan0-vxd")) {
            char dcmd[256];
            snprintf(dcmd, sizeof(dcmd), "/sbin/udhcpc -i wlan0-vxd -s %s -q -n -t 3 >/dev/null 2>&1", DHCP_SCRIPT);
            int r = system(dcmd);
            (void)r;
            if (get_iface_ipv4("wlan0-vxd", ip, sizeof(ip)) == 0) {
                log_msg("WiFi DHCP obtained IP: %s", ip);
            }
        }
        if (get_iface_ipv4("wlan0-vxd", ip, sizeof(ip)) == 0) {
            long now_n = mono_sec();
            if (!time_synced_get() || (now_n - last_ntp > 21600)) {
                if (sntp_sync_time() == 0) last_ntp = mono_sec();
            }
        }
    }
}

static void parse_kv_line(const char *buf, const char *key, char *out, size_t outsz) {
    out[0] = '\0';
    size_t kl = strlen(key);
    const char *p = buf;
    while (*p) {
        if (strncmp(p, key, kl) == 0 && p[kl] == '=') {
            const char *v = p + kl + 1;
            const char *e = strpbrk(v, "\r\n");
            size_t len = e ? (size_t)(e - v) : strlen(v);
            if (len >= outsz) len = outsz - 1;
            memcpy(out, v, len);
            out[len] = '\0';
            return;
        }
        p = strchr(p, '\n');
        if (!p) break;
        p++;
    }
}

void wifi_get_status_json(char *out, size_t outsz) {
    char st[1024] = "", sig[512] = "";
    char state[64] = "DISCONNECTED", ssid[128] = "", bssid[32] = "", freq[16] = "", ip[32] = "", rssi[16] = "";
    if (wpa_ctrl_cmd("STATUS", st, sizeof(st)) == 0) {
        parse_kv_line(st, "wpa_state", state, sizeof(state));
        parse_kv_line(st, "ssid", ssid, sizeof(ssid));
        parse_kv_line(st, "bssid", bssid, sizeof(bssid));
        parse_kv_line(st, "freq", freq, sizeof(freq));
    }
    if (wpa_ctrl_cmd("SIGNAL_POLL", sig, sizeof(sig)) == 0) {
        parse_kv_line(sig, "RSSI", rssi, sizeof(rssi));
    }
    get_iface_ipv4("wlan0-vxd", ip, sizeof(ip));
    int ap_running = 0;
    char apchk[64];
    run_cmd_capture("ps | grep '/bin/[h]ostapd' | head -n 1", apchk, sizeof(apchk));
    if (apchk[0]) ap_running = 1;

    char e_ssid[256];
    json_escape(ssid, e_ssid, sizeof(e_ssid));
    snprintf(out, outsz,
             "{\"state\":\"%s\",\"ssid\":\"%s\",\"bssid\":\"%s\",\"freq\":\"%s\","
             "\"rssi\":\"%s\",\"ip\":\"%s\",\"ap_running\":%d}",
             state, e_ssid, bssid, freq, rssi, ip, ap_running);
}

void wifi_scan_json(char *out, size_t outsz) {
    char reply[4096] = "";
    wpa_ctrl_cmd("SCAN", reply, sizeof(reply));
    sleep(2);
    if (wpa_ctrl_cmd("SCAN_RESULTS", reply, sizeof(reply)) != 0) {
        snprintf(out, outsz, "[]");
        return;
    }
    size_t pos = 0;
    pos += (size_t)snprintf(out + pos, outsz - pos, "[");
    int first = 1;
    char *line = strchr(reply, '\n'); // skip header line
    while (line && *line) {
        line++;
        char *next = strchr(line, '\n');
        if (next) *next = '\0';
        // format: bssid \t freq \t signal \t flags \t ssid
        char *t1 = strchr(line, '\t');
        char *t2 = t1 ? strchr(t1 + 1, '\t') : NULL;
        char *t3 = t2 ? strchr(t2 + 1, '\t') : NULL;
        char *t4 = t3 ? strchr(t3 + 1, '\t') : NULL;
        if (t1 && t2 && t3 && t4) {
            *t1 = *t2 = *t3 = *t4 = '\0';
            char *ssid = t4 + 1;
            if (*ssid) {
                char e_ssid[256];
                json_escape(ssid, e_ssid, sizeof(e_ssid));
                if (pos + strlen(e_ssid) + 96 < outsz) {
                    pos += (size_t)snprintf(out + pos, outsz - pos,
                                            "%s{\"ssid\":\"%s\",\"rssi\":%d,\"freq\":%d}",
                                            first ? "" : ",", e_ssid, atoi(t2 + 1), atoi(t1 + 1));
                    first = 0;
                }
            }
        }
        line = next;
    }
    if (pos + 2 < outsz) { out[pos++] = ']'; out[pos] = '\0'; }
}
