#include "common.h"
#include <errno.h>
#include <ctype.h>
#include <netdb.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/md.h"
#include "mbedtls/gcm.h"
#include <fcntl.h>
#include <poll.h>
#include "mbedtls/error.h"

void hmac_sha256_b64(const char *key, const char *msg, char *out, size_t outsz) {
    unsigned char hash[32];
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_hmac(info, (const unsigned char *)key, strlen(key),
                    (const unsigned char *)msg, strlen(msg), hash);
    b64_encode(hash, 32, out, outsz);
}

int sntp_sync_time(void) {
    static const char *servers[] = {
        "ntp.aliyun.com", "ntp.tencent.com", "203.107.6.88", "cn.pool.ntp.org", NULL
    };
    for (int i = 0; servers[i]; i++) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(servers[i], "123", &hints, &res) != 0 || !res) continue;

        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) { freeaddrinfo(res); continue; }
        struct timeval tv = { 3, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        unsigned char pkt[48];
        memset(pkt, 0, sizeof(pkt));
        pkt[0] = 0x1B; // LI=0, VN=3, Mode=3 (client)

        if (sendto(fd, pkt, sizeof(pkt), 0, res->ai_addr, res->ai_addrlen) == 48) {
            ssize_t n = recvfrom(fd, pkt, sizeof(pkt), 0, NULL, NULL);
            if (n >= 48) {
                uint32_t secs = ((uint32_t)pkt[40] << 24) | ((uint32_t)pkt[41] << 16) |
                                ((uint32_t)pkt[42] << 8)  | ((uint32_t)pkt[43]);
                if (secs > 2208988800U + 1700000000U) {
                    struct timeval stv;
                    stv.tv_sec = (time_t)(secs - 2208988800U);
                    stv.tv_usec = 0;
                    settimeofday(&stv, NULL);
                    time_synced_set(1);
                    close(fd);
                    freeaddrinfo(res);
                    log_msg("SNTP synced from %s (epoch=%ld)", servers[i], (long)stv.tv_sec);
                    return 0;
                }
            }
        }
        close(fd);
        freeaddrinfo(res);
    }
    return -1;
}

typedef struct {
    int use_tls;
    int fd;
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    int tls_inited;
} conn_t;

static int tcp_connect_timeout(const char *host, int port, int timeout_sec) {
    struct addrinfo hints, *res = NULL, *rp;
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) return -1;

    int fd = -1;
    for (rp = res; rp; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int rc = connect(fd, rp->ai_addr, rp->ai_addrlen);
        int ok = 0;
        if (rc == 0) {
            ok = 1;
        } else if (errno == EINPROGRESS) {
            struct pollfd pfd = { fd, POLLOUT, 0 };
            if (poll(&pfd, 1, timeout_sec * 1000) > 0 && (pfd.revents & (POLLOUT | POLLERR | POLLHUP))) {
                int soerr = 0;
                socklen_t slen = sizeof(soerr);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0) ok = 1;
            }
        }
        if (ok) {
            if (flags >= 0) fcntl(fd, F_SETFL, flags);
            struct timeval tv = { timeout_sec, 0 };
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static int conn_start_tls(conn_t *c, const char *host) {
    mbedtls_net_init(&c->net);
    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_config_init(&c->conf);
    mbedtls_entropy_init(&c->entropy);
    mbedtls_ctr_drbg_init(&c->ctr_drbg);
    c->tls_inited = 1;

    if (mbedtls_ctr_drbg_seed(&c->ctr_drbg, mbedtls_entropy_func, &c->entropy,
                              (const unsigned char *)"f31sms", 6) != 0) return -1;
    if (mbedtls_ssl_config_defaults(&c->conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) return -1;
    mbedtls_ssl_conf_authmode(&c->conf, MBEDTLS_SSL_VERIFY_NONE);
    mbedtls_ssl_conf_rng(&c->conf, mbedtls_ctr_drbg_random, &c->ctr_drbg);
    mbedtls_ssl_conf_read_timeout(&c->conf, 15000);
    if (mbedtls_ssl_setup(&c->ssl, &c->conf) != 0) return -1;
    mbedtls_ssl_set_hostname(&c->ssl, host);

    c->net.fd = c->fd;
    mbedtls_ssl_set_bio(&c->ssl, &c->net, mbedtls_net_send, mbedtls_net_recv, mbedtls_net_recv_timeout);

    int ret;
    while ((ret = mbedtls_ssl_handshake(&c->ssl)) != 0) {
        if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            return ret;
        }
    }
    c->use_tls = 1;
    return 0;
}

static void conn_close(conn_t *c) {
    if (c->tls_inited) {
        if (c->use_tls) mbedtls_ssl_close_notify(&c->ssl);
        mbedtls_ssl_free(&c->ssl);
        mbedtls_ssl_config_free(&c->conf);
        mbedtls_ctr_drbg_free(&c->ctr_drbg);
        mbedtls_entropy_free(&c->entropy);
        c->tls_inited = 0;
    }
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
}

static int conn_write_all(conn_t *c, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n;
        if (c->use_tls) {
            n = mbedtls_ssl_write(&c->ssl, (const unsigned char *)buf + sent, len - sent);
            if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        } else {
            n = (int)send(c->fd, buf + sent, len - sent, 0);
            if (n < 0 && errno == EINTR) continue;
        }
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int conn_read(conn_t *c, char *buf, size_t len) {
    for (;;) {
        int n;
        if (c->use_tls) {
            n = mbedtls_ssl_read(&c->ssl, (unsigned char *)buf, len);
            if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            if (n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return 0;
        } else {
            n = (int)recv(c->fd, buf, len, 0);
            if (n < 0 && errno == EINTR) continue;
        }
        return n;
    }
}

static int has_ctl_or_angle(const char *s, int forbid_angle) {
    if (!s) return 1;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == 0x7F) return 1;
        if (forbid_angle && (c == '<' || c == '>')) return 1;
    }
    return 0;
}

static int header_is_chunked(const char *hdrs) {
    const char *p = hdrs;
    while (p && *p) {
        const char *eol = strstr(p, "\r\n");
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        if (len >= 18 && strncasecmp(p, "Transfer-Encoding:", 18) == 0) {
            const char *v = p + 18;
            const char *vend = p + len;
            while (v < vend) {
                while (v < vend && (*v == ' ' || *v == '\t' || *v == ',')) v++;
                const char *ts = v;
                while (v < vend && *v != ',' && *v != ';' && *v != ' ' && *v != '\t') v++;
                if ((size_t)(v - ts) == 7 && strncasecmp(ts, "chunked", 7) == 0) return 1;
                while (v < vend && *v != ',') v++;
            }
        }
        if (!eol) break;
        p = eol + 2;
    }
    return 0;
}

static int parse_url(const char *url, int *is_https, char *host, size_t hsz,
                     int *port, char *path, size_t psz) {
    if (!url || has_ctl_or_angle(url, 0)) return -1;
    if (strncmp(url, "https://", 8) == 0) { *is_https = 1; url += 8; *port = 443; }
    else if (strncmp(url, "http://", 7) == 0) { *is_https = 0; url += 7; *port = 80; }
    else return -1;

    const char *slash = strchr(url, '/');
    const char *host_end = slash ? slash : url + strlen(url);
    const char *colon = NULL;
    for (const char *p = url; p < host_end; p++) {
        if (*p == ':') { colon = p; break; }
    }
    size_t hlen = colon ? (size_t)(colon - url) : (size_t)(host_end - url);
    if (hlen == 0 || hlen >= hsz) return -1;
    memcpy(host, url, hlen);
    host[hlen] = '\0';
    if (colon) *port = atoi(colon + 1);
    if (slash) {
        snprintf(path, psz, "%s", slash);
    } else {
        snprintf(path, psz, "/");
    }
    return 0;
}

int http_request(const char *method, const char *url, const char *extra_headers,
                 const char *content_type, const char *body,
                 int *http_code, char *resp, size_t respsz) {
    if (http_code) *http_code = 0;
    if (resp && respsz) resp[0] = '\0';

    int is_https = 0, port = 80;
    char host[192], path[1024];
    if (parse_url(url, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0) {
        snprintf(resp, respsz, "invalid url");
        return -1;
    }

    conn_t c;
    memset(&c, 0, sizeof(c));
    c.fd = tcp_connect_timeout(host, port, 12);
    if (c.fd < 0) {
        snprintf(resp, respsz, "connect %s:%d failed", host, port);
        return -1;
    }
    if (is_https) {
        int r = conn_start_tls(&c, host);
        if (r != 0) {
            snprintf(resp, respsz, "tls handshake failed (-0x%x)", -r);
            conn_close(&c);
            return -1;
        }
    }

    size_t blen = body ? strlen(body) : 0;
    int send_cl = (blen > 0 || strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0);
    char cl_hdr[64] = "";
    if (send_cl) snprintf(cl_hdr, sizeof(cl_hdr), "Content-Length: %zu\r\n", blen);

    char *req = malloc(8192);
    char *raw = malloc(8192);
    if (!req || !raw) { free(req); free(raw); conn_close(&c); return -1; }
    int has_accept = 0;
    if (extra_headers && *extra_headers) {
        const char *hp = extra_headers;
        while (*hp) {
            if (strncasecmp(hp, "Accept:", 7) == 0) { has_accept = 1; break; }
            const char *nl = strchr(hp, '\n');
            if (!nl) break;
            hp = nl + 1;
        }
    }
    int rlen = snprintf(req, 8192,
        "%s %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36\r\n"
        "%s"
        "Connection: close\r\n"
        "%s%s%s"
        "%s"
        "%s\r\n",
        method, path, host,
        has_accept ? "" : "Accept: */*\r\n",
        (content_type && *content_type) ? "Content-Type: " : "",
        (content_type && *content_type) ? content_type : "",
        (content_type && *content_type) ? "\r\n" : "",
        (extra_headers && *extra_headers) ? extra_headers : "",
        cl_hdr);

    if (rlen < 0 || rlen >= 8192 ||
        conn_write_all(&c, req, (size_t)rlen) != 0 ||
        (blen > 0 && conn_write_all(&c, body, blen) != 0)) {
        snprintf(resp, respsz, "write failed");
        free(req); free(raw); conn_close(&c);
        return -1;
    }
    free(req);

    size_t total = 0;
    while (total + 1 < 8192) {
        int n = conn_read(&c, raw + total, 8191 - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    raw[total] = '\0';
    conn_close(&c);

    if (total == 0) {
        snprintf(resp, respsz, "empty response");
        free(raw);
        return -1;
    }

    int code = 0;
    if (strncmp(raw, "HTTP/", 5) == 0) {
        const char *sp = strchr(raw, ' ');
        if (sp) code = atoi(sp + 1);
    }
    if (http_code) *http_code = code;

    char *b = strstr(raw, "\r\n\r\n");
    if (b) {
        *b = '\0';
        int is_chunked = header_is_chunked(raw);
        const char *p = b + 4;
        if (is_chunked && respsz > 0) {
            size_t outp = 0;
            while (*p && outp + 1 < respsz) {
                while (*p == ' ' || *p == '\t') p++;
                if (!isxdigit((unsigned char)*p)) break;
                char *endp = NULL;
                unsigned long clen = strtoul(p, &endp, 16);
                const char *crlf = strstr(endp ? endp : p, "\r\n");
                if (!crlf || clen == 0) break;
                p = crlf + 2;
                size_t avail = strlen(p);
                if (clen > avail) clen = avail;
                size_t cp = (outp + clen < respsz) ? clen : (respsz - 1 - outp);
                memcpy(resp + outp, p, cp);
                outp += cp;
                p += clen;
                if (p[0] == '\r' && p[1] == '\n') p += 2;
            }
            resp[outp] = '\0';
        } else {
            snprintf(resp, respsz, "%s", p);
        }
    } else {
        snprintf(resp, respsz, "%s", raw);
    }
    free(raw);
    return (code >= 200 && code < 300) ? 0 : -1;
}

static int smtp_read_resp(conn_t *c, char *linebuf, size_t sz) {
    size_t pos = 0;
    int code = -1;
    char tmp[512];
    while (pos + 1 < sz) {
        int n = conn_read(c, tmp, sizeof(tmp) - 1);
        if (n <= 0) break;
        tmp[n] = '\0';
        size_t cp = (size_t)n;
        if (pos + cp >= sz) cp = sz - 1 - pos;
        memcpy(linebuf + pos, tmp, cp);
        pos += cp;
        linebuf[pos] = '\0';
        // Check last complete line for "XYZ " (not "XYZ-")
        char *p = linebuf;
        while (*p) {
            char *eol = strstr(p, "\r\n");
            if (!eol) break;
            if (eol - p >= 4 && isdigit((unsigned char)p[0]) &&
                isdigit((unsigned char)p[1]) && isdigit((unsigned char)p[2]) && p[3] == ' ') {
                code = atoi(p);
                return code;
            }
            p = eol + 2;
        }
    }
    return code;
}

static int smtp_cmd(conn_t *c, const char *cmd, char *resp, size_t rsz) {
    if (cmd && conn_write_all(c, cmd, strlen(cmd)) != 0) return -1;
    return smtp_read_resp(c, resp, rsz);
}

int smtp_send_mail(const char *host, int port, const char *user, const char *pass,
                   const char *to, const char *subject, const char *body,
                   char *errbuf, size_t errsz) {
    if (!host || !*host || !user || !*user || !pass || !*pass || !to || !*to) {
        snprintf(errbuf, errsz, "SMTP config incomplete");
        return -1;
    }
    if (has_ctl_or_angle(host, 0) || has_ctl_or_angle(user, 1) || has_ctl_or_angle(to, 1)) {
        snprintf(errbuf, errsz, "SMTP invalid characters");
        return -1;
    }
    if (port <= 0) port = 465;

    conn_t c;
    memset(&c, 0, sizeof(c));
    c.fd = tcp_connect_timeout(host, port, 12);
    if (c.fd < 0) {
        snprintf(errbuf, errsz, "connect %s:%d failed", host, port);
        return -1;
    }

    char resp[1024];
    int code;
    if (port == 465) {
        int r = conn_start_tls(&c, host);
        if (r != 0) {
            snprintf(errbuf, errsz, "SMTPS TLS failed (-0x%x)", -r);
            conn_close(&c);
            return -1;
        }
        code = smtp_read_resp(&c, resp, sizeof(resp));
    } else {
        code = smtp_read_resp(&c, resp, sizeof(resp));
        if (code == 220) {
            code = smtp_cmd(&c, "EHLO f31pro\r\n", resp, sizeof(resp));
            if (code == 250 && strstr(resp, "STARTTLS")) {
                code = smtp_cmd(&c, "STARTTLS\r\n", resp, sizeof(resp));
                if (code == 220) {
                    if (conn_start_tls(&c, host) != 0) {
                        snprintf(errbuf, errsz, "STARTTLS handshake failed");
                        conn_close(&c);
                        return -1;
                    }
                    code = 220;
                } else {
                    snprintf(errbuf, errsz, "STARTTLS rejected (%d)", code);
                    conn_close(&c);
                    return -1;
                }
            } else {
                snprintf(errbuf, errsz, "server lacks STARTTLS");
                conn_close(&c);
                return -1;
            }
        }
    }
    if (code != 220 && code != 250) {
        snprintf(errbuf, errsz, "greeting err %d", code);
        conn_close(&c);
        return -1;
    }

    if (smtp_cmd(&c, "EHLO f31pro\r\n", resp, sizeof(resp)) != 250) {
        snprintf(errbuf, errsz, "EHLO failed");
        conn_close(&c);
        return -1;
    }

    char u64[256], p64[256], cmd[512];
    b64_encode((const unsigned char *)user, strlen(user), u64, sizeof(u64));
    b64_encode((const unsigned char *)pass, strlen(pass), p64, sizeof(p64));

    if (smtp_cmd(&c, "AUTH LOGIN\r\n", resp, sizeof(resp)) != 334) {
        snprintf(errbuf, errsz, "AUTH LOGIN rejected");
        conn_close(&c);
        return -1;
    }
    snprintf(cmd, sizeof(cmd), "%s\r\n", u64);
    if (smtp_cmd(&c, cmd, resp, sizeof(resp)) != 334) {
        snprintf(errbuf, errsz, "AUTH user rejected");
        conn_close(&c);
        return -1;
    }
    snprintf(cmd, sizeof(cmd), "%s\r\n", p64);
    code = smtp_cmd(&c, cmd, resp, sizeof(resp));
    if (code != 235) {
        snprintf(errbuf, errsz, "AUTH pass failed (%d)", code);
        conn_close(&c);
        return -1;
    }

    snprintf(cmd, sizeof(cmd), "MAIL FROM:<%s>\r\n", user);
    if (smtp_cmd(&c, cmd, resp, sizeof(resp)) != 250) {
        snprintf(errbuf, errsz, "MAIL FROM failed");
        conn_close(&c);
        return -1;
    }
    snprintf(cmd, sizeof(cmd), "RCPT TO:<%s>\r\n", to);
    if (smtp_cmd(&c, cmd, resp, sizeof(resp)) != 250) {
        snprintf(errbuf, errsz, "RCPT TO failed");
        conn_close(&c);
        return -1;
    }
    if (smtp_cmd(&c, "DATA\r\n", resp, sizeof(resp)) != 354) {
        snprintf(errbuf, errsz, "DATA rejected");
        conn_close(&c);
        return -1;
    }

    char subj64[512], body64[4096], body64_wrap[4400];
    b64_encode((const unsigned char *)subject, strlen(subject), subj64, sizeof(subj64));
    b64_encode((const unsigned char *)body, strlen(body), body64, sizeof(body64));
    {
        size_t i = 0, o = 0, bl = strlen(body64);
        while (i < bl && o + 4 < sizeof(body64_wrap)) {
            body64_wrap[o++] = body64[i++];
            if (i % 76 == 0 && i < bl) { body64_wrap[o++] = '\r'; body64_wrap[o++] = '\n'; }
        }
        body64_wrap[o] = '\0';
    }

    char *mail = malloc(6144);
    if (!mail) { conn_close(&c); return -1; }
    snprintf(mail, 6144,
        "From: \"F31Pro SMS\" <%s>\r\n"
        "To: <%s>\r\n"
        "Subject: =?UTF-8?B?%s?=\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=UTF-8\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\n"
        "%s\r\n.\r\n",
        user, to, subj64, body64_wrap);

    code = smtp_cmd(&c, mail, resp, sizeof(resp));
    free(mail);
    smtp_cmd(&c, "QUIT\r\n", resp, sizeof(resp));
    conn_close(&c);

    if (code != 250) {
        snprintf(errbuf, errsz, "DATA send failed (%d)", code);
        return -1;
    }
    snprintf(errbuf, errsz, "OK");
    return 0;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

static void memzero_v(void *p, size_t n) {
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) *vp++ = 0;
}

static int b64_decode(const char *in, unsigned char *out, size_t maxout) {
    size_t pos = 0;
    int vals[4];
    int n = 0;
    int pad_cnt = 0;
    for (; *in; in++) {
        if (isspace((unsigned char)*in)) continue;
        if (*in == '=') {
            pad_cnt++;
            if (pad_cnt > 2) return -1;
            continue;
        }
        if (pad_cnt > 0) return -1;
        int v = b64_val((unsigned char)*in);
        if (v < 0) return -1;
        vals[n++] = v;
        if (n == 4) {
            if (pos + 3 > maxout) return -1;
            out[pos++] = (unsigned char)((vals[0] << 2) | (vals[1] >> 4));
            out[pos++] = (unsigned char)(((vals[1] & 0xF) << 4) | (vals[2] >> 2));
            out[pos++] = (unsigned char)(((vals[2] & 0x3) << 6) | vals[3]);
            n = 0;
        }
    }
    if (n == 1) return -1;
    if (pad_cnt > 0 && (n == 0 || n + pad_cnt != 4)) return -1;
    if (n == 2) {
        if ((vals[1] & 0x0F) != 0) return -1;
        if (pos >= maxout) return -1;
        out[pos++] = (unsigned char)((vals[0] << 2) | (vals[1] >> 4));
    } else if (n == 3) {
        if ((vals[2] & 0x03) != 0) return -1;
        if (pos + 2 > maxout) return -1;
        out[pos++] = (unsigned char)((vals[0] << 2) | (vals[1] >> 4));
        out[pos++] = (unsigned char)(((vals[1] & 0xF) << 4) | (vals[2] >> 2));
    }
    return (int)pos;
}

static unsigned char g_bind_key[32];
static char g_bind_task_id[128] = "";
static pthread_mutex_t g_bind_mtx = PTHREAD_MUTEX_INITIALIZER;

static void clear_bind_if_match(const char *tid) {
    pthread_mutex_lock(&g_bind_mtx);
    if (tid && strcmp(g_bind_task_id, tid) == 0) {
        memzero_v(g_bind_key, sizeof(g_bind_key));
        g_bind_task_id[0] = '\0';
    }
    pthread_mutex_unlock(&g_bind_mtx);
}

int qq_bind_start(char *out_json, size_t outsz) {
    unsigned char key[32];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, key, 32) != 32) {
        if (fd >= 0) close(fd);
        snprintf(out_json, outsz, "{\"ok\":false,\"error\":\"urandom failed\"}");
        return -1;
    }
    close(fd);

    char key64[64], req[160], resp[1024];
    b64_encode(key, 32, key64, sizeof(key64));
    snprintf(req, sizeof(req), "{\"key\":\"%s\"}", key64);

    int hc = 0;
    int r = http_request("POST", "https://q.qq.com/lite/create_bind_task",
                         "Accept: application/json\r\n", "application/json", req,
                         &hc, resp, sizeof(resp));
    memzero_v(key64, sizeof(key64));
    memzero_v(req, sizeof(req));

    char tid[128] = "";
    int rc = -1;
    int rc_ok = (json_get_strict_int(resp, "retcode", &rc) == 0 && rc == 0);
    const char *data_obj = rc_ok ? json_find_key_top(resp, "data") : NULL;
    if (r != 0 || !rc_ok || !data_obj || json_get_str(data_obj, "task_id", tid, sizeof(tid)) != 0 || !tid[0]) {
        memzero_v(key, sizeof(key));
        char emsg[128] = "", er[256];
        if (json_get_str(resp, "msg", emsg, sizeof(emsg)) == 0 && emsg[0]) {
            json_escape(emsg, er, sizeof(er));
        } else {
            json_escape(resp, er, sizeof(er));
        }
        snprintf(out_json, outsz, "{\"ok\":false,\"error\":\"HTTP %d %s\"}", hc, er);
        return -1;
    }

    pthread_mutex_lock(&g_bind_mtx);
    memcpy(g_bind_key, key, 32);
    snprintf(g_bind_task_id, sizeof(g_bind_task_id), "%s", tid);
    pthread_mutex_unlock(&g_bind_mtx);
    memzero_v(key, sizeof(key));

    char tid_enc[256], url[512], e_url[768], e_tid[256];
    url_encode(tid, tid_enc, sizeof(tid_enc));
    snprintf(url, sizeof(url), "https://q.qq.com/qqbot/openclaw/connect.html?task_id=%s&source=&_wv=2", tid_enc);
    json_escape(url, e_url, sizeof(e_url));
    json_escape(tid, e_tid, sizeof(e_tid));
    snprintf(out_json, outsz, "{\"ok\":true,\"task_id\":\"%s\",\"url\":\"%s\"}", e_tid, e_url);
    log_msg("QQ QR bind started: task_id=%s", tid);
    return 0;
}

int qq_bind_poll(char *out_json, size_t outsz) {
    char tid[128];
    unsigned char key[32];
    pthread_mutex_lock(&g_bind_mtx);
    snprintf(tid, sizeof(tid), "%s", g_bind_task_id);
    memcpy(key, g_bind_key, 32);
    pthread_mutex_unlock(&g_bind_mtx);

    if (!tid[0]) {
        memzero_v(key, sizeof(key));
        snprintf(out_json, outsz, "{\"ok\":false,\"error\":\"no active bind task\"}");
        return -1;
    }
    char e_tid[256], req[320], resp[2048];
    json_escape(tid, e_tid, sizeof(e_tid));
    snprintf(req, sizeof(req), "{\"task_id\":\"%s\"}", e_tid);
    int hc = 0;
    int r = http_request("POST", "https://q.qq.com/lite/poll_bind_result",
                         "Accept: application/json\r\n", "application/json", req,
                         &hc, resp, sizeof(resp));
    int rc = -1;
    int rc_ok = (json_get_strict_int(resp, "retcode", &rc) == 0 && rc == 0);
    if (r != 0 || !rc_ok) {
        memzero_v(key, sizeof(key));
        char emsg[128] = "", er[256];
        if (json_get_str(resp, "msg", emsg, sizeof(emsg)) == 0 && emsg[0]) {
            json_escape(emsg, er, sizeof(er));
        } else {
            json_escape(resp, er, sizeof(er));
        }
        snprintf(out_json, outsz, "{\"ok\":false,\"error\":\"HTTP %d %s\"}", hc, er);
        return -1;
    }

    const char *data_obj = json_find_key_top(resp, "data");
    int st = 0;
    if (!data_obj || json_get_strict_int(data_obj, "status", &st) != 0) st = 0;
    if (st != 2) {
        memzero_v(key, sizeof(key));
        if (st == 3) clear_bind_if_match(tid);
        snprintf(out_json, outsz, "{\"ok\":true,\"status\":%d}", st);
        return 0;
    }

    char appid[64] = "", enc_sec[512] = "", openid[128] = "";
    json_get_str(data_obj, "bot_appid", appid, sizeof(appid));
    json_get_str(data_obj, "bot_encrypt_secret", enc_sec, sizeof(enc_sec));
    json_get_str(data_obj, "user_openid", openid, sizeof(openid));

    unsigned char raw[384], plain[256];
    int rawlen = (appid[0] && enc_sec[0]) ? b64_decode(enc_sec, raw, sizeof(raw)) : -1;
    if (rawlen <= 28) {
        memzero_v(key, sizeof(key));
        clear_bind_if_match(tid);
        snprintf(out_json, outsz, "{\"ok\":false,\"error\":\"encrypted secret invalid or too short\"}");
        return -1;
    }
    size_t ct_len = (size_t)(rawlen - 28);
    if (ct_len >= sizeof(plain)) {
        memzero_v(key, sizeof(key));
        clear_bind_if_match(tid);
        snprintf(out_json, outsz, "{\"ok\":false,\"error\":\"secret too long\"}");
        return -1;
    }

    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int dr = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (dr == 0) {
        dr = mbedtls_gcm_auth_decrypt(&gcm, ct_len, raw, 12, NULL, 0,
                                      raw + 12 + ct_len, 16, raw + 12, plain);
    }
    mbedtls_gcm_free(&gcm);
    memzero_v(key, sizeof(key));
    if (dr != 0) {
        memzero_v(plain, sizeof(plain));
        clear_bind_if_match(tid);
        snprintf(out_json, outsz, "{\"ok\":false,\"error\":\"AES-GCM decrypt failed (%d)\"}", dr);
        return -1;
    }
    plain[ct_len] = '\0';

    char e_id[128], e_sec[512], e_oid[256];
    json_escape(appid, e_id, sizeof(e_id));
    json_escape((const char *)plain, e_sec, sizeof(e_sec));
    json_escape(openid, e_oid, sizeof(e_oid));
    memzero_v(plain, sizeof(plain));
    snprintf(out_json, outsz,
             "{\"ok\":true,\"status\":2,\"app_id\":\"%s\",\"app_secret\":\"%s\",\"user_openid\":\"%s\"}",
             e_id, e_sec, e_oid);
    memzero_v(e_sec, sizeof(e_sec));
    clear_bind_if_match(tid);
    log_msg("QQ QR bind COMPLETED: app_id=%s, openid=%s", appid, openid);
    return 0;
}
