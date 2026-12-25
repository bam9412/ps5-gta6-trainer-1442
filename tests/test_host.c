#include <assert.h>
#include "trainer_logic.h"

int main(void) {
    long v = -99;
    assert(tr_addr(0x5a6fc000u, 0x0dc08a30u) == (uintptr_t)0x5a6fc000u + 0x0dc08a30u);
    assert(tr_addr(0x400000u, TR_VA_HOUR) == 0x400000u + 0x0dc08a30u);

    assert(!tr_hour_sane(-1));
    assert(tr_hour_sane(0));
    assert(tr_hour_sane(23));
    assert(!tr_hour_sane(24));
    assert(!tr_hour_sane(0x7fffffff));
    assert(!tr_hour_sane(-2147483647 - 1));

    assert(tr_parse_int_param("hour=13", "hour", &v) && v == 13);
    assert(tr_parse_int_param("x=1&hour=7", "hour", &v) && v == 7);
    assert(tr_parse_int_param("hour=0", "hour", &v) && v == 0);
    assert(tr_parse_int_param("hour=23&on=1", "hour", &v) && v == 23);
    assert(!tr_parse_int_param("hour=", "hour", &v));
    assert(!tr_parse_int_param("hour=3x", "hour", &v));
    assert(!tr_parse_int_param("hourly=2", "hour", &v));
    assert(!tr_parse_int_param("xhour=2", "hour", &v));
    assert(!tr_parse_int_param("on=1", "hour", &v));
    assert(!tr_parse_int_param("", "hour", &v));
    assert(!tr_parse_int_param(NULL, "hour", &v));
    assert(tr_parse_int_param("on=1", "on", &v) && v == 1);
    assert(tr_parse_int_param("on=0", "on", &v) && v == 0);
    assert(tr_parse_int_param("hour=-1", "hour", &v) && v == -1);

    uint8_t sig[17] = {0x55,0x48,0x89,0xE5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,0x48,0x83,0xEC,0x18};
    assert(tr_signature_match(sig, 17));
    sig[3] ^= 0xff;
    assert(!tr_signature_match(sig, 17));
    sig[3] ^= 0xff;
    assert(!tr_signature_match(sig, 16));

    char buf[32];
    tr_json_escape("a\"b\\c", buf, sizeof(buf));
    assert(strcmp(buf, "a\\\"b\\\\c") == 0);
    tr_json_escape("PPSA01547", buf, sizeof(buf));
    assert(strcmp(buf, "PPSA01547") == 0);

    puts("host tests passed");
    return 0;
}
