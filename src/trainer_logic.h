#ifndef TRAINER_LOGIC_H
#define TRAINER_LOGIC_H
/* Portable helpers for gta6-trainer-1442 (no PS5 headers) so they can be unit-tested on the HP. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>

#define TR_PORT 9099

/* 01.003.001 virtual addresses, added to the live ASLR base exactly like gta6-probe-1442
 * (kernel_proc_copyout(pid, base + va, ...)). Do NOT subtract 0x400000. */
#define TR_VA_HOUR        0x0dc08a30u /* int32 */
#define TR_VA_MINUTE      0x0dc08a34u /* int32 */
#define TR_VA_SECOND      0x0dc08a38u /* int32 */
#define TR_VA_PAUSE       0x0c2b8650u /* byte  */
#define TR_VA_TIMER       0x0e6b5d30u /* int32 */
#define TR_VA_MODE_PTR    0x0dc09138u /* uint64 */
#define TR_VA_SCRIPT_CALL 0x01a58bb0u /* 17-byte anchor */

/* staged script natives: listed read-only, never called or patched by this payload */
#define TR_VA_GET_GAME_TIMER            0x06ae6170u
#define TR_VA_CLEAR_PLAYER_WANTED_LEVEL 0x06adcc50u
#define TR_VA_SET_MAX_WANTED_LEVEL      0x06addd30u
#define TR_VA_GET_PLAYER_WANTED_LEVEL   0x06adb5f0u
#define TR_VA_RAISE_WANTED              0x06adba10u
#define TR_VA_SET_PED_INFINITE_AMMO_CLIP 0x06c9f1c0u
#define TR_VA_SET_PED_AMMO_BY_TYPE      0x06c96340u
#define TR_VA_PLAYER_PED_ID             0x06b98eb0u
#define TR_VA_CAVE                      0x08eca000u

static const uint8_t TR_SC_BYTES[17] = {0x55,0x48,0x89,0xE5,0x41,0x57,0x41,0x56,0x41,
                                        0x55,0x41,0x54,0x53,0x48,0x83,0xEC,0x18};

static inline uintptr_t tr_addr(uintptr_t base, uint32_t va) {
    return base + (uintptr_t)va;
}

static inline int tr_hour_sane(int32_t h) {
    return h >= 0 && h <= 23;
}

/* Find key=value in "a=1&hour=13". key must begin the query or follow '&', and be followed by '='.
 * Value: optional '-', then digits, ended by '&', space or end. Returns 1 on success. */
static inline int tr_parse_int_param(const char *query, const char *key, long *out) {
    size_t klen;
    const char *p = query;
    if (!query || !key || !out) return 0;
    klen = strlen(key);
    if (klen == 0) return 0;
    while (p && *p) {
        if ((p == query || p[-1] == '&') && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *v = p + klen + 1;
            const char *d = (*v == '-') ? v + 1 : v;
            char *end = NULL;
            long val;
            if (!isdigit((unsigned char)*d)) return 0;
            val = strtol(v, &end, 10);
            if (end == v) return 0;
            if (*end != '\0' && *end != '&' && *end != ' ') return 0;
            *out = val;
            return 1;
        }
        p = strchr(p, '&');
        if (p) p++;
    }
    return 0;
}

static inline int tr_signature_match(const uint8_t *b, size_t n) {
    return b && n == sizeof(TR_SC_BYTES) && memcmp(b, TR_SC_BYTES, n) == 0;
}

static inline size_t tr_json_escape(const char *in, char *out, size_t outsz) {
    size_t j = 0;
    if (!outsz) return 0;
    for (; in && *in; in++) {
        unsigned char c = (unsigned char)*in;
        const char *esc = NULL;
        if (c == '"') esc = "\\\"";
        else if (c == '\\') esc = "\\\\";
        else if (c == '\n') esc = "\\n";
        else if (c == '\r') esc = "\\r";
        else if (c == '\t') esc = "\\t";
        if (esc) {
            if (j + 2 >= outsz) break;
            out[j++] = esc[0];
            out[j++] = esc[1];
        } else if (c < 0x20) {
            continue;
        } else {
            if (j + 1 >= outsz) break;
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
    return j;
}

#endif
