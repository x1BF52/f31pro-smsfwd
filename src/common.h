#ifndef COMMON_H
#define COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <stdbool.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>

#define BASE_DIR        "/mnt/userdata/smsfwd"
#define CONFIG_PATH     "/mnt/userdata/smsfwd/config.json"
#define ARCHIVE_PATH    "/mnt/userdata/smsfwd/sms_archive.jsonl"
#define LOG_PATH        "/tmp/f31_smsd.log"
#define WPA_BIN         "/mnt/userdata/smsfwd/wpa_supplicant"
#define IW_BIN          "/mnt/userdata/smsfwd/iw"
#define DHCP_SCRIPT     "/mnt/userdata/smsfwd/dhcp.sh"
#define MAX_ARCHIVE     200

typedef struct {
    // WiFi STA & AP
    char wifi_ssid[128];
    char wifi_psk[128];
    int  ap_enabled;          // 0 = off (recommended), 1 = on
    // Modem
    char plmn_lock[32];       // e.g. "46001" or "" for auto
    int  disable_mobile_data; // 1 = keep wan1 down so WiFi owns default route
    int  poll_interval;       // seconds, default 5
    int  delete_after_read;   // 1 = delete from SIM after archive
    char device_name[64];     // e.g. "F31Pro"
    char web_password[64];    // optional 8080 web UI password (empty = no auth)
    // Push: QQ Official Bot
    int  qq_enabled;
    char qq_app_id[64];
    char qq_app_secret[128];
    char qq_scene[16];        // c2c, group, channel, dms
    char qq_target[128];      // openid / group_openid / channel_id / guild_id
    int  qq_sandbox;          // 0=prod, 1=sandbox
    int  qq_markdown;         // 0=plain text, 1=try msg_type:2 Markdown w/ fallback
    // Push: SMTP
    int  smtp_enabled;
    char smtp_host[128];
    int  smtp_port;           // 465 (SMTPS) or 587 (STARTTLS)
    char smtp_user[128];
    char smtp_pass[128];
    char smtp_to[128];
    // Push: Bark
    int  bark_enabled;
    char bark_url[256];
    // Push: ntfy
    int  ntfy_enabled;
    char ntfy_url[256];
    char ntfy_token[128];
    // Push: DingTalk
    int  dingtalk_enabled;
    char dingtalk_url[384];
    char dingtalk_secret[128];
    // Push: WeCom
    int  wecom_enabled;
    char wecom_url[384];
    // Push: Feishu
    int  feishu_enabled;
    char feishu_url[384];
    char feishu_secret[128];
    // Push: Telegram
    int  tg_enabled;
    char tg_api[128];         // default https://api.telegram.org
    char tg_token[128];
    char tg_chat_id[64];
    // Push: PushPlus
    int  pushplus_enabled;
    char pushplus_token[128];
    // Push: Custom Webhook
    int  webhook_enabled;
    char webhook_url[384];
    char webhook_method[16];  // POST or GET
    char webhook_token[256];  // optional Bearer token (sends Authorization: Bearer <token>)
    char webhook_header[256]; // optional "Key: Value"
    char webhook_body[1024];  // template with {{title}} {{sender}} {{content}} {{time}} {{phone}} {{code}}
} app_config_t;

typedef struct {
    long id;
    char sender[64];
    char phone[64];
    char timestamp[32];
    char code[16];
    char content[2048];
    char push_status[256];
} sms_record_t;

extern app_config_t g_cfg;
extern pthread_mutex_t g_cfg_mtx;
extern pthread_mutex_t g_archive_mtx;

void own_phone_get(char *out, size_t outsz);
void own_phone_set(const char *phone);
int  time_synced_get(void);
void time_synced_set(int val);

long mono_sec(void);
void log_msg(const char *fmt, ...);
void config_set_defaults(app_config_t *c);
int  config_load(app_config_t *c);
int  config_save(const app_config_t *c);
void config_to_json(const app_config_t *c, char *out, size_t outsz);
void config_to_json_ex(const app_config_t *c, char *out, size_t outsz, int include_pw);
void config_from_json(const char *json, app_config_t *c);

// JSON helpers
size_t      json_escape(const char *in, char *out, size_t outsz);
const char *json_find_key_top(const char *json, const char *key);
int         json_get_str(const char *json, const char *key, char *out, size_t outsz);
int         json_get_int(const char *json, const char *key, int defval);
int         json_get_strict_int(const char *json, const char *key, int *out);
int         json_is_bool(const char *json, const char *key, int *out_val);
void        url_encode(const char *in, char *out, size_t outsz);
void   b64_encode(const unsigned char *in, size_t inlen, char *out, size_t outsz);

// PDU & SMS
typedef struct {
    char sender[64];
    char timestamp[32];
    char text[1024];
    int  ref;
    int  total;
    int  seq;
} pdu_part_t;

int  pdu_decode(const char *hex, pdu_part_t *out);
void extract_otp_code(const char *text, char *code, size_t codesz);

// Network & TLS
int  sntp_sync_time(void);
int  http_request(const char *method, const char *url, const char *extra_headers,
                  const char *content_type, const char *body,
                  int *http_code, char *resp, size_t respsz);
int  smtp_send_mail(const char *host, int port, const char *user, const char *pass,
                    const char *to, const char *subject, const char *body,
                    char *errbuf, size_t errsz);
int  qq_bind_start(char *out_json, size_t outsz);
int  qq_bind_poll(char *out_json, size_t outsz);
void hmac_sha256_b64(const char *key, const char *msg, char *out, size_t outsz);

// Push
void qq_reset_token_cache(void);
void retry_enqueue(const sms_record_t *rec);
void retry_tick(void);
int  retry_pending_count(void);
int  wifi_has_default_route(void);
void push_sms_all(const app_config_t *cfg, const sms_record_t *rec,
                  const char *only_channel, char *summary, size_t sumsz);

// Modem & WiFi
int  at_cmd(const char *cmd, char *out, size_t outsz);
void modem_init_once(void);
void modem_poll_sms(void);
int  modem_send_sms(const char *number, const char *text, char *err, size_t errsz);
void modem_get_status_json(char *out, size_t outsz);
void wifi_apply_config(void);
void wifi_watchdog_tick(void);
void wifi_get_status_json(char *out, size_t outsz);
void wifi_scan_json(char *out, size_t outsz);

// Archive
int  archive_append(const sms_record_t *rec);
void archive_get_json(char *out, size_t outsz);
void archive_delete(long id); // id <= 0 clears all
int  archive_count(void);
long archive_max_id(void);
int  archive_find_by_id(long id, sms_record_t *out);
int  archive_update_push(long id, const char *push_status);

#endif
