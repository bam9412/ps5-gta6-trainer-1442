/* gta6-trainer-1442.c - GTA VI (PPSA01547 / 01.003.001) trainer payload for PS5 firmware 14.42.
 * Phone web remote: http://<PS5-IP>:9099/
 *
 * Process discovery and address math are copied from the verified read-only probe
 * gta6-probe-1442: live address = kernel_dynlib_mapbase_addr(pid, 0) + VA (raw 01.003.001 VA).
 *
 * Writes: ONLY the clock HOUR int32, and only after the safety guards in guarded_hour_write().
 * Script-native cheats (Never Wanted, Infinite Ammo, Refill Ammo) are staged and disabled until
 * the live 14.42 probe verifies them.
 * Log: stdout + /data/gta6-trainer-1442.txt
 */
#include <ps5/kernel.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "trainer_logic.h"

typedef struct app_info { uint32_t app_id; uint64_t unknown1; uint32_t app_type; char title_id[10]; char unknown2[0x3c]; } app_info_t;
int sceKernelGetAppInfo(pid_t pid, app_info_t *info);

#define LOG_FILE "/data/gta6-trainer-1442.txt"
#define REQ_MAX 8192

static FILE *g_log;
static volatile sig_atomic_t g_stop = 0;

/* freeze state */
static int g_freeze = 0;
static int32_t g_frozen_hour = 0;
static pid_t g_freeze_pid = 0;
static uintptr_t g_freeze_base = 0;

typedef struct {
    int found;
    pid_t pid;
    uint32_t app_id;
    char title[16];
    uintptr_t base;
    int signature_ok;
    int hour_readable;
    int32_t hour;
    int minute_readable;
    int32_t minute;
    int pause_readable;
    uint8_t pause;
    int timer_readable;
    int32_t timer;
    int mode_readable;
    uint64_t mode_ptr;
} gta_state_t;

static void out(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt); vprintf(fmt, ap); va_end(ap);
    if (g_log) { va_start(ap, fmt); vfprintf(g_log, fmt, ap); va_end(ap); fflush(g_log); }
}

/* ---------- discovery (same approach as gta6-probe-1442) ---------- */
static void find_gta(gta_state_t *s) {
    memset(s, 0, sizeof(*s));
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    size_t len = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0) return;
    len += 4096;
    uint8_t *buf = malloc(len);
    if (!buf) return;
    if (sysctl(mib, 4, buf, &len, NULL, 0) != 0) { free(buf); return; }

    for (uint8_t *p = buf; p < buf + len;) {
        struct kinfo_proc *ki = (struct kinfo_proc *)p;
        if (ki->ki_structsize <= 0) break;
        p += ki->ki_structsize;
        if (strcmp(ki->ki_comm, "eboot.bin") != 0) continue;
        pid_t pid = ki->ki_pid;
        app_info_t ai;
        memset(&ai, 0, sizeof(ai));
        sceKernelGetAppInfo(pid, &ai);
        char title[16] = {0};
        memcpy(title, ai.title_id, 10);
        uintptr_t base = (uintptr_t)kernel_dynlib_mapbase_addr(pid, 0);
        if (!base) continue;
        if (!strstr(title, "01547")) continue;

        s->found = 1;
        s->pid = pid;
        s->app_id = ai.app_id;
        memcpy(s->title, title, sizeof(title));
        s->base = base;

        uint8_t sig[17];
        if (kernel_proc_copyout(pid, (intptr_t)tr_addr(base, TR_VA_SCRIPT_CALL), sig, sizeof(sig)) == 0)
            s->signature_ok = tr_signature_match(sig, sizeof(sig));

        int32_t v32;
        if (kernel_proc_copyout(pid, (intptr_t)tr_addr(base, TR_VA_HOUR), &v32, sizeof(v32)) == 0) {
            s->hour_readable = 1; s->hour = v32;
        }
        if (kernel_proc_copyout(pid, (intptr_t)tr_addr(base, TR_VA_MINUTE), &v32, sizeof(v32)) == 0) {
            s->minute_readable = 1; s->minute = v32;
        }
        uint8_t v8;
        if (kernel_proc_copyout(pid, (intptr_t)tr_addr(base, TR_VA_PAUSE), &v8, sizeof(v8)) == 0) {
            s->pause_readable = 1; s->pause = v8;
        }
        if (kernel_proc_copyout(pid, (intptr_t)tr_addr(base, TR_VA_TIMER), &v32, sizeof(v32)) == 0) {
            s->timer_readable = 1; s->timer = v32;
        }
        uint64_t v64;
        if (kernel_proc_copyout(pid, (intptr_t)tr_addr(base, TR_VA_MODE_PTR), &v64, sizeof(v64)) == 0) {
            s->mode_readable = 1; s->mode_ptr = v64;
        }
        break;
    }
    free(buf);
}

/* Safety guard shared by Set Time and Freeze ON.
 * Returns 0 and fills *cur with the verified current state, or an HTTP status and sets *err. */
static int guard_check(gta_state_t *cur, int *status, const char **err) {
    gta_state_t a, b;
    find_gta(&a);
    if (!a.found || a.base == 0) { *status = 409; *err = "GTA VI 01547 not running"; return -1; }
    find_gta(&b); /* re-discover right before any write: PID and base must be unchanged */
    if (!b.found || b.pid != a.pid || b.base != a.base) { *status = 409; *err = "GTA VI process changed, nothing written"; return -1; }
    if (!b.signature_ok) { *status = 409; *err = "script_call signature mismatch (not 01.003.001?), nothing written"; return -1; }
    if (!b.hour_readable) { *status = 409; *err = "current hour not readable, nothing written"; return -1; }
    if (!tr_hour_sane(b.hour)) { *status = 409; *err = "current hour is not 0..23, nothing written"; return -1; }
    *cur = b;
    return 0;
}

/* Write the hour only if every guard passes, then read back. */
static int guarded_hour_write(int32_t hour, gta_state_t *after, int32_t *previous, int *status, const char **err) {
    gta_state_t cur;
    if (guard_check(&cur, status, err) != 0) return -1;
    *previous = cur.hour;
    if (kernel_proc_setint(cur.pid, (intptr_t)tr_addr(cur.base, TR_VA_HOUR), hour) != 0) {
        *status = 500; *err = "write failed"; return -1;
    }
    int32_t back = -1;
    if (kernel_proc_copyout(cur.pid, (intptr_t)tr_addr(cur.base, TR_VA_HOUR), &back, sizeof(back)) != 0 || back != hour) {
        *status = 500; *err = "read-back did not match"; return -1;
    }
    *after = cur;
    out("set hour %d -> %d (pid %d base %#lx)\n", cur.hour, hour, cur.pid, (unsigned long)cur.base);
    return 0;
}

static void freeze_disable(const char *why) {
    if (g_freeze) out("freeze off: %s\n", why);
    g_freeze = 0;
}

static void freeze_tick(void) {
    if (!g_freeze) return;
    gta_state_t s;
    find_gta(&s);
    if (!s.found) { freeze_disable("GTA VI exited"); return; }
    if (s.pid != g_freeze_pid || s.base != g_freeze_base) { freeze_disable("GTA VI PID/base changed"); return; }
    if (!s.signature_ok) { freeze_disable("signature no longer matches"); return; }
    if (!s.hour_readable || !tr_hour_sane(s.hour)) return; /* skip write, keep freeze armed */
    if (!tr_hour_sane(g_frozen_hour)) { freeze_disable("frozen hour invalid"); return; }
    if (s.hour != g_frozen_hour)
        kernel_proc_setint(s.pid, (intptr_t)tr_addr(s.base, TR_VA_HOUR), g_frozen_hour);
}

/* ---------- HTTP ---------- */
static int write_all(int fd, const char *buf, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, buf, n);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        if (w == 0) return -1;
        buf += w; n -= (size_t)w;
    }
    return 0;
}

static void send_response(int fd, int code, const char *reason, const char *ctype, const char *body) {
    char hdr[256];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                     "Cache-Control: no-store\r\nConnection: close\r\n\r\n",
                     code, reason, ctype, strlen(body));
    if (n < 0) return;
    if (write_all(fd, hdr, (size_t)n) == 0) write_all(fd, body, strlen(body));
}

static void send_json(int fd, int code, const char *body) {
    const char *reason = code == 200 ? "OK" : code == 400 ? "Bad Request" : code == 404 ? "Not Found" :
                         code == 405 ? "Method Not Allowed" : code == 409 ? "Conflict" : code == 423 ? "Locked" :
                         code == 500 ? "Internal Server Error" : "Error";
    send_response(fd, code, reason, "application/json", body);
}

static void json_int_or_null(char *dst, size_t n, int ok, long v) {
    if (ok) snprintf(dst, n, "%ld", v); else snprintf(dst, n, "null");
}

static void handle_status(int fd) {
    gta_state_t s;
    char body[2048], title[64], hour[16], minute[16], pause[16], timer[16], frozen[16];
    find_gta(&s);
    tr_json_escape(s.title, title, sizeof(title));
    json_int_or_null(hour, sizeof(hour), s.hour_readable, s.hour);
    json_int_or_null(minute, sizeof(minute), s.minute_readable, s.minute);
    json_int_or_null(pause, sizeof(pause), s.pause_readable, s.pause);
    json_int_or_null(timer, sizeof(timer), s.timer_readable, s.timer);
    json_int_or_null(frozen, sizeof(frozen), g_freeze, g_frozen_hour);
    snprintf(body, sizeof(body),
        "{\"found\":%s,\"pid\":%d,\"app_id\":\"0x%x\",\"title\":\"%s\",\"base\":\"0x%lx\","
        "\"signature_ok\":%s,\"hour\":%s,\"hour_sane\":%s,\"hour_readable\":%s,\"minute\":%s,\"pause\":%s,"
        "\"timer\":%s,\"mode_ptr\":\"0x%llx\",\"freeze\":%s,\"frozen_hour\":%s,\"fw\":\"0x%x\","
        "\"staged\":["
        "{\"name\":\"Never Wanted\",\"status\":\"Pending live 14.42 probe verification\",\"enabled\":false},"
        "{\"name\":\"Infinite Ammo\",\"status\":\"Pending live 14.42 probe verification\",\"enabled\":false},"
        "{\"name\":\"Refill Ammo\",\"status\":\"Pending live 14.42 probe verification\",\"enabled\":false}]}",
        s.found ? "true" : "false", s.pid, s.app_id, title, (unsigned long)s.base,
        s.signature_ok ? "true" : "false", hour, (s.hour_readable && tr_hour_sane(s.hour)) ? "true" : "false",
        s.hour_readable ? "true" : "false", minute, pause, timer,
        (unsigned long long)(s.mode_readable ? s.mode_ptr : 0),
        g_freeze ? "true" : "false", frozen, kernel_get_fw_version());
    send_json(fd, 200, body);
}

static void handle_time(int fd, const char *query) {
    long h;
    char body[256];
    if (!tr_parse_int_param(query, "hour", &h) || h < 0 || h > 23) {
        send_json(fd, 400, "{\"ok\":false,\"error\":\"hour must be an integer 0..23\"}");
        return;
    }
    gta_state_t after;
    int32_t prev = 0;
    int status = 500;
    const char *err = "error";
    if (guarded_hour_write((int32_t)h, &after, &prev, &status, &err) != 0) {
        snprintf(body, sizeof(body), "{\"ok\":false,\"error\":\"%s\"}", err);
        send_json(fd, status, body);
        return;
    }
    if (g_freeze) g_frozen_hour = (int32_t)h;
    snprintf(body, sizeof(body), "{\"ok\":true,\"hour\":%ld,\"previous\":%d,\"freeze\":%s}", h, prev, g_freeze ? "true" : "false");
    send_json(fd, 200, body);
}

static void handle_freeze(int fd, const char *query) {
    long on;
    char body[256];
    if (!tr_parse_int_param(query, "on", &on) || (on != 0 && on != 1)) {
        send_json(fd, 400, "{\"ok\":false,\"error\":\"on must be 0 or 1\"}");
        return;
    }
    if (on == 0) {
        freeze_disable("turned off from remote");
        send_json(fd, 200, "{\"ok\":true,\"freeze\":false}");
        return;
    }
    gta_state_t cur;
    int status = 500;
    const char *err = "error";
    if (guard_check(&cur, &status, &err) != 0) {
        snprintf(body, sizeof(body), "{\"ok\":false,\"error\":\"%s\"}", err);
        send_json(fd, status, body);
        return;
    }
    g_freeze_pid = cur.pid;
    g_freeze_base = cur.base;
    g_frozen_hour = cur.hour;
    g_freeze = 1;
    out("freeze on: hour %d (pid %d base %#lx)\n", cur.hour, cur.pid, (unsigned long)cur.base);
    snprintf(body, sizeof(body), "{\"ok\":true,\"freeze\":true,\"frozen_hour\":%d}", cur.hour);
    send_json(fd, 200, body);
}

static const char HTML_PAGE[] =
"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
"<title>GTA VI Trainer 14.42</title><style>"
"body{background:#0f1115;color:#e6e6e6;font-family:system-ui,-apple-system,sans-serif;margin:0;padding:14px}"
"h1{font-size:20px;margin:4px 0 12px}h2{font-size:16px;margin:0 0 8px;color:#9fd3ff}"
".card{background:#1a1e26;border:1px solid #2a3040;border-radius:12px;padding:12px;margin-bottom:12px}"
".kv{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;font-size:15px}.kv b{color:#9aa4b5;font-weight:500}"
".grid{display:grid;grid-template-columns:repeat(6,1fr);gap:6px}"
"button{font-size:17px;padding:12px 6px;border-radius:10px;border:0;background:#2d6cdf;color:#fff}"
"button:active{opacity:.7}.row{display:flex;gap:8px;margin-top:8px}.row button{flex:1}"
".off{background:#3a3f4b;color:#8a909c}#msg{min-height:20px;margin-top:8px;font-size:14px;color:#ffd479}"
".ok{color:#5ddb7a}.bad{color:#ff6b6b}.note{font-size:13px;color:#8a909c;margin-top:6px}"
".danger{background:#a8323a;width:100%;margin-top:4px}</style></head><body>"
"<h1>GTA VI Trainer <small style=\"color:#8a909c\">FW 14.42</small></h1>"
"<div class=\"card\"><h2>Live status (read-only)</h2><div class=\"kv\" id=\"st\">loading...</div></div>"
"<div class=\"card\"><h2>Time</h2><div class=\"grid\" id=\"hrs\"></div>"
"<div class=\"row\"><button onclick=\"freeze(1)\">Freeze ON</button><button onclick=\"freeze(0)\">Freeze OFF</button></div>"
"<div id=\"msg\"></div></div>"
"<div class=\"card\"><h2>Staged script-native cheats</h2>"
"<div class=\"row\"><button class=\"off\" disabled>Never Wanted</button><button class=\"off\" disabled>Infinite Ammo</button>"
"<button class=\"off\" disabled>Refill Ammo</button></div>"
"<div class=\"note\">Pending live 14.42 probe verification</div></div>"
"<button class=\"danger\" onclick=\"shutdown()\">Shut down trainer</button>"
"<script>"
"var H=document.getElementById('hrs');for(var i=0;i<24;i++){(function(h){var b=document.createElement('button');"
"b.textContent=(h<10?'0':'')+h;b.onclick=function(){post('/api/time?hour='+h)};H.appendChild(b)})(i)}"
"function esc(v){return v===null||v===undefined?'-':String(v)}"
"function refresh(){fetch('/api/status').then(function(r){return r.json()}).then(function(s){"
"var rows=[['GTA VI found',s.found],['PID',s.pid],['AppID',s.app_id],['Title',s.title],['ASLR base',s.base],"
"['Signature OK',s.signature_ok],['Hour',s.hour],['Minute',s.minute],['Pause',s.pause],['Timer',s.timer],"
"['Freeze',s.freeze?(s.frozen_hour!==null?'ON @ '+s.frozen_hour:'ON'):'off'],['Firmware',s.fw]];"
"document.getElementById('st').innerHTML=rows.map(function(r){var v=esc(r[1]);"
"var c=(r[0]=='Signature OK'||r[0]=='GTA VI found')?(r[1]?'ok':'bad'):'';"
"return '<b>'+r[0]+'</b><span class=\"'+c+'\">'+v+'</span>'}).join('')}).catch(function(){"
"document.getElementById('st').textContent='trainer not responding'})}"
"function show(t,ok){var m=document.getElementById('msg');m.textContent=t;m.style.color=ok?'#5ddb7a':'#ffd479'}"
"function post(u){fetch(u,{method:'POST'}).then(function(r){return r.json()}).then(function(j){"
"show(j.ok?('OK '+JSON.stringify(j)):('Refused: '+(j.error||'')),j.ok);refresh()}).catch(function(){show('trainer not responding',false)})}"
"function freeze(on){post('/api/freeze?on='+on)}"
"function shutdown(){if(confirm('Shut down the trainer payload?'))fetch('/api/shutdown',{method:'POST'}).then(function(){show('trainer shut down',true)})}"
"refresh();setInterval(refresh,2000);"
"</script></body></html>";

static void handle_client(int fd) {
    char req[REQ_MAX + 1];
    size_t got = 0;
    struct pollfd p = {fd, POLLIN, 0};
    while (got < REQ_MAX) {
        if (poll(&p, 1, 2000) <= 0) break;
        ssize_t r = read(fd, req + got, REQ_MAX - got);
        if (r <= 0) break;
        got += (size_t)r;
        req[got] = '\0';
        if (strstr(req, "\r\n\r\n") || strstr(req, "\n\n")) break;
    }
    if (got == 0) return;
    req[got] = '\0';

    char method[8] = {0}, target[512] = {0};
    if (sscanf(req, "%7s %511s", method, target) != 2) {
        send_json(fd, 400, "{\"ok\":false,\"error\":\"bad request\"}");
        return;
    }
    char *query = strchr(target, '?');
    if (query) *query++ = '\0'; else query = target + strlen(target);
    int is_get = strcmp(method, "GET") == 0;
    int is_post = strcmp(method, "POST") == 0;

    if (is_get && (strcmp(target, "/") == 0 || strcmp(target, "/index.html") == 0)) {
        send_response(fd, 200, "OK", "text/html; charset=utf-8", HTML_PAGE);
    } else if (is_get && strcmp(target, "/api/status") == 0) {
        handle_status(fd);
    } else if (strcmp(target, "/api/time") == 0) {
        if (is_post) handle_time(fd, query); else send_json(fd, 405, "{\"ok\":false,\"error\":\"POST required\"}");
    } else if (strcmp(target, "/api/freeze") == 0) {
        if (is_post) handle_freeze(fd, query); else send_json(fd, 405, "{\"ok\":false,\"error\":\"POST required\"}");
    } else if (strncmp(target, "/api/cheat", 10) == 0) {
        send_json(fd, 423, "{\"ok\":false,\"error\":\"Pending live 14.42 probe verification\"}");
    } else if (strcmp(target, "/api/shutdown") == 0) {
        if (!is_post) { send_json(fd, 405, "{\"ok\":false,\"error\":\"POST required\"}"); return; }
        send_json(fd, 200, "{\"ok\":true,\"message\":\"trainer shutting down\"}");
        out("shutdown requested from remote\n");
        g_stop = 1;
    } else {
        send_json(fd, 404, "{\"ok\":false,\"error\":\"not found\"}");
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    g_log = fopen(LOG_FILE, "a");
    out("gta6-trainer-1442: starting, firmware %#x, port %d\n", kernel_get_fw_version(), TR_PORT);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { out("socket failed: %s\n", strerror(errno)); return 1; }
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(TR_PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { out("bind %d failed: %s\n", TR_PORT, strerror(errno)); close(srv); return 1; }
    if (listen(srv, 8) < 0) { out("listen failed: %s\n", strerror(errno)); close(srv); return 1; }
    out("gta6-trainer-1442: web remote listening on port %d\n", TR_PORT);

    struct timespec last = {0, 0};
    while (!g_stop) {
        struct pollfd p = {srv, POLLIN, 0};
        int rc = poll(&p, 1, 250);
        if (rc > 0 && (p.revents & POLLIN)) {
            int c = accept(srv, NULL, NULL);
            if (c >= 0) {
                struct timeval tv = {3, 0};
                setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                handle_client(c);
                close(c);
            }
        } else if (rc < 0 && errno != EINTR) {
            break;
        }
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long ms = (now.tv_sec - last.tv_sec) * 1000 + (now.tv_nsec - last.tv_nsec) / 1000000;
        if (ms >= 500) { last = now; freeze_tick(); }
    }
    freeze_disable("trainer shutting down");
    close(srv);
    out("gta6-trainer-1442: exited cleanly\n");
    if (g_log) fclose(g_log);
    return 0;
}
