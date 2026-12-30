/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Pure-C freestanding RFC 1952 gzip + RFC 1951 DEFLATE inflater for WoaChainload.efi.
 * Zero heap allocations, zero external dependencies.
 */
#ifndef WOA_GUNZIP_H
#define WOA_GUNZIP_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *in;
    size_t         in_len;
    size_t         in_pos;
    uint32_t       bit_buf;
    int            bit_cnt;
    uint8_t       *out;
    size_t         out_cap;
    size_t         out_pos;
} WoaInfState;

typedef struct {
    uint16_t count[16];
    uint16_t sym[288];
} WoaHuff;

static inline int woa_inf_bits(WoaInfState *s, int n, uint32_t *val) {
    while (s->bit_cnt < n) {
        if (s->in_pos >= s->in_len) return -1;
        s->bit_buf |= ((uint32_t)s->in[s->in_pos++]) << s->bit_cnt;
        s->bit_cnt += 8;
    }
    *val = s->bit_buf & ((1u << n) - 1u);
    s->bit_buf >>= n;
    s->bit_cnt -= n;
    return 0;
}

static inline int woa_huff_build(WoaHuff *h, const uint8_t *lengths, int num) {
    uint16_t offs[16];
    for (int i = 0; i < 16; ++i) h->count[i] = 0;
    for (int i = 0; i < num; ++i) {
        if (lengths[i] >= 16) return -1;
        h->count[lengths[i]]++;
    }
    if (h->count[0] == num) return 0;
    int left = 1;
    for (int len = 1; len <= 15; ++len) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0) return -1;
    }
    offs[1] = 0;
    for (int len = 1; len < 15; ++len) offs[len + 1] = (uint16_t)(offs[len] + h->count[len]);
    for (int sym = 0; sym < num; ++sym) {
        if (lengths[sym] != 0) h->sym[offs[lengths[sym]]++] = (uint16_t)sym;
    }
    return 0;
}

static inline int woa_huff_decode(WoaInfState *s, const WoaHuff *h, int *out_sym) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= 15; ++len) {
        uint32_t bit = 0;
        if (woa_inf_bits(s, 1, &bit) != 0) return -1;
        code |= (int)bit;
        int count = h->count[len];
        if (code - count < first) {
            *out_sym = h->sym[index + (code - first)];
            return 0;
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

static inline int woa_inf_codes(WoaInfState *s, const WoaHuff *lcode, const WoaHuff *dcode) {
    static const uint16_t lens[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const uint8_t lext[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const uint16_t dists[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const uint8_t dext[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };
    for (;;) {
        int sym = 0;
        if (woa_huff_decode(s, lcode, &sym) != 0) return -1;
        if (sym < 256) {
            if (s->out_pos >= s->out_cap) return -2;
            s->out[s->out_pos++] = (uint8_t)sym;
        } else if (sym == 256) {
            return 0;
        } else {
            sym -= 257;
            if (sym < 0 || sym >= 29) return -1;
            uint32_t extra = 0;
            if (lext[sym] && woa_inf_bits(s, lext[sym], &extra) != 0) return -1;
            size_t len = (size_t)lens[sym] + extra;
            int dsym = 0;
            if (woa_huff_decode(s, dcode, &dsym) != 0 || dsym < 0 || dsym >= 30) return -1;
            if (dext[dsym] && woa_inf_bits(s, dext[dsym], &extra) != 0) return -1;
            size_t dist = (size_t)dists[dsym] + extra;
            if (dist == 0 || dist > s->out_pos || s->out_pos + len > s->out_cap) return -2;
            for (size_t i = 0; i < len; ++i) {
                s->out[s->out_pos] = s->out[s->out_pos - dist];
                s->out_pos++;
            }
        }
    }
}

static inline int woa_inf_stored(WoaInfState *s) {
    s->bit_buf = 0;
    s->bit_cnt = 0;
    if (s->in_pos + 4 > s->in_len) return -1;
    uint16_t len  = (uint16_t)s->in[s->in_pos] | ((uint16_t)s->in[s->in_pos + 1] << 8);
    uint16_t nlen = (uint16_t)s->in[s->in_pos + 2] | ((uint16_t)s->in[s->in_pos + 3] << 8);
    s->in_pos += 4;
    if ((uint16_t)(len ^ nlen) != 0xFFFFu) return -1;
    if (s->in_pos + len > s->in_len || s->out_pos + len > s->out_cap) return -2;
    for (uint16_t i = 0; i < len; ++i) s->out[s->out_pos++] = s->in[s->in_pos++];
    return 0;
}

static inline int woa_inf_fixed(WoaInfState *s) {
    uint8_t lens[320];
    int i;
    for (i = 0; i < 144; ++i) lens[i] = 8;
    for (; i < 256; ++i) lens[i] = 9;
    for (; i < 280; ++i) lens[i] = 7;
    for (; i < 288; ++i) lens[i] = 8;
    WoaHuff lcode, dcode;
    if (woa_huff_build(&lcode, lens, 288) != 0) return -1;
    for (i = 0; i < 32; ++i) lens[i] = 5;
    if (woa_huff_build(&dcode, lens, 32) != 0) return -1;
    return woa_inf_codes(s, &lcode, &dcode);
}

static inline int woa_inf_dynamic(WoaInfState *s) {
    static const uint8_t order[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    uint32_t v = 0;
    if (woa_inf_bits(s, 5, &v) != 0) return -1;
    int nlen = (int)v + 257;
    if (woa_inf_bits(s, 5, &v) != 0) return -1;
    int ndist = (int)v + 1;
    if (woa_inf_bits(s, 4, &v) != 0) return -1;
    int ncode = (int)v + 4;
    if (nlen > 286 || ndist > 30) return -1;
    uint8_t lengths[320];
    for (int i = 0; i < 19; ++i) lengths[i] = 0;
    for (int i = 0; i < ncode; ++i) {
        if (woa_inf_bits(s, 3, &v) != 0) return -1;
        lengths[order[i]] = (uint8_t)v;
    }
    WoaHuff clcode;
    if (woa_huff_build(&clcode, lengths, 19) != 0) return -1;
    int idx = 0;
    while (idx < nlen + ndist) {
        int sym = 0;
        if (woa_huff_decode(s, &clcode, &sym) != 0) return -1;
        if (sym < 16) {
            lengths[idx++] = (uint8_t)sym;
        } else {
            int len = 0;
            uint8_t val = 0;
            if (sym == 16) {
                if (idx == 0 || woa_inf_bits(s, 2, &v) != 0) return -1;
                val = lengths[idx - 1]; len = (int)v + 3;
            } else if (sym == 17) {
                if (woa_inf_bits(s, 3, &v) != 0) return -1;
                len = (int)v + 3;
            } else {
                if (woa_inf_bits(s, 7, &v) != 0) return -1;
                len = (int)v + 11;
            }
            if (idx + len > nlen + ndist) return -1;
            while (len-- > 0) lengths[idx++] = val;
        }
    }
    WoaHuff lcode, dcode;
    if (woa_huff_build(&lcode, lengths, nlen) != 0) return -1;
    if (woa_huff_build(&dcode, lengths + nlen, ndist) != 0) return -1;
    return woa_inf_codes(s, &lcode, &dcode);
}

/* Inflate an RFC 1952 gzip buffer into out[0..out_cap]. Returns 0 on success. */
static inline int woa_gunzip(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (in == NULL || out == NULL || in_len < 18u) return -1;
    if (in[0] != 0x1fu || in[1] != 0x8bu || in[2] != 8u) return -1;
    uint8_t flg = in[3];
    size_t pos = 10u;
    if (flg & 0x04u) {
        if (pos + 2u > in_len) return -1;
        uint16_t xlen = (uint16_t)in[pos] | ((uint16_t)in[pos + 1] << 8);
        pos += 2u + xlen;
    }
    if (flg & 0x08u) {
        while (pos < in_len && in[pos] != 0) pos++;
        pos++;
    }
    if (flg & 0x10u) {
        while (pos < in_len && in[pos] != 0) pos++;
        pos++;
    }
    if (flg & 0x02u) pos += 2u;
    if (pos + 8u > in_len) return -1;

    WoaInfState s;
    s.in = in; s.in_len = in_len - 8u; s.in_pos = pos;
    s.bit_buf = 0; s.bit_cnt = 0;
    s.out = out; s.out_cap = out_cap; s.out_pos = 0;

    uint32_t last = 0;
    do {
        uint32_t btype = 0;
        if (woa_inf_bits(&s, 1, &last) != 0) return -1;
        if (woa_inf_bits(&s, 2, &btype) != 0) return -1;
        int rc = (btype == 0u) ? woa_inf_stored(&s)
               : (btype == 1u) ? woa_inf_fixed(&s)
               : (btype == 2u) ? woa_inf_dynamic(&s) : -1;
        if (rc != 0) return rc;
    } while (!last);

    if (out_len) *out_len = s.out_pos;
    return 0;
}

#endif /* WOA_GUNZIP_H */
