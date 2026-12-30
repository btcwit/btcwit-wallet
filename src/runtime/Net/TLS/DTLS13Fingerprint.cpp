//
//  DTLS13Fingerprint.cpp
//
//  JA3 ClientHello fingerprinting.
//

#include "DTLS13Fingerprint.h"
#include "Crypt/Hash/DDigest.h"

namespace
{

// GREASE check (RFC 8701 §3): the 16 reserved values 0x0A0A, 0x1A1A, ...,
// 0xFAFA — high byte equals low byte AND low nibble of each byte is 0xA.
// JA3 reference impl excludes these.
static DBool is_grease(DUInt16 v)
{
    return ((v & 0x0F0F) == 0x0A0A) && (((v >> 8) & 0xFF) == (v & 0xFF));
}

// Append decimal representation of v to buf (no leading zeros, no NUL).
// Returns bytes written, or -1 on overflow.
static DInt32 append_decimal(DUInt32 v, DByte* buf, DInt32 cap)
{
    DByte tmp[12];
    DInt32 t = 0;
    if (v == 0)
    {
        if (cap < 1) return -1;
        buf[0] = '0';
        return 1;
    }
    while (v > 0)
    {
        if (t >= 12) return -1;
        tmp[t++] = (DByte)('0' + (v % 10));
        v /= 10;
    }
    if (cap < t) return -1;
    for (DInt32 i = 0; i < t; i++)
        buf[i] = tmp[t - 1 - i];
    return t;
}

// Append "-"-joined uint16 list to buf, skipping GREASE values.
// joined = decimal of each value, separated by '-'. Returns bytes written.
static DInt32 append_dash_list(const DUInt16* vals, DInt32 n, DByte* buf, DInt32 cap)
{
    DInt32 pos = 0;
    DBool first = true;
    for (DInt32 i = 0; i < n; i++)
    {
        if (is_grease(vals[i])) continue;
        if (!first)
        {
            if (pos >= cap) return -1;
            buf[pos++] = '-';
        }
        DInt32 d = append_decimal(vals[i], buf + pos, cap - pos);
        if (d < 0) return -1;
        pos += d;
        first = false;
    }
    return pos;
}

}  // namespace

DBool DTLS13Fingerprint::ComputeJA3String(const DByte* ch_body, DInt32 ch_body_len, DByte* out_buf, DInt32 out_cap,
                                          DInt32* out_len_out)
{
    if (!ch_body || ch_body_len < 38 || !out_buf || out_cap <= 0 || !out_len_out) return false;

    // Walk the CH body to extract the 5 lists.
    // Layout: legacy_version(2) random(32) sid_len(1) sid cipher_suites_len(2)
    //         cipher_suites(N) compression_len(1) compression(M) ext_total(2) extensions
    DInt32 pos = 0;
    DUInt16 legacy_ver = ((DUInt16)ch_body[pos] << 8) | ch_body[pos + 1];
    pos += 2;
    pos += 32;  // random
    if (pos + 1 > ch_body_len) return false;
    DInt32 sid_len = ch_body[pos++];
    if (pos + sid_len > ch_body_len) return false;
    pos += sid_len;

    if (pos + 2 > ch_body_len) return false;
    DInt32 cs_len = ((DInt32)ch_body[pos] << 8) | ch_body[pos + 1];
    pos += 2;
    if (cs_len % 2 != 0 || pos + cs_len > ch_body_len) return false;
    DInt32 cs_count = cs_len / 2;

    DUInt16 cs[128];
    if (cs_count > 128) return false;
    for (DInt32 i = 0; i < cs_count; i++)
    {
        cs[i] = ((DUInt16)ch_body[pos] << 8) | ch_body[pos + 1];
        pos += 2;
    }

    if (pos + 1 > ch_body_len) return false;
    DInt32 comp_len = ch_body[pos++];
    if (pos + comp_len > ch_body_len) return false;
    pos += comp_len;  // skip compression methods

    DInt32 ext_total = 0;
    if (pos + 2 <= ch_body_len)
    {
        ext_total = ((DInt32)ch_body[pos] << 8) | ch_body[pos + 1];
        pos += 2;
        if (pos + ext_total > ch_body_len) return false;
    }
    DInt32 ext_end = pos + ext_total;

    DUInt16 ext_types[64];
    DInt32 ext_n = 0;
    DUInt16 sup_groups[64];
    DInt32 sg_n = 0;
    DUInt16 ec_pf[16];
    DInt32 ec_pf_n = 0;
    while (pos + 4 <= ext_end)
    {
        DUInt16 et = ((DUInt16)ch_body[pos] << 8) | ch_body[pos + 1];
        DInt32 edl = ((DInt32)ch_body[pos + 2] << 8) | ch_body[pos + 3];
        pos += 4;
        if (pos + edl > ext_end) return false;

        if (ext_n < 64) ext_types[ext_n++] = et;

        if (et == 10)
        {  // supported_groups
            if (edl >= 2)
            {
                DInt32 sg_total = ((DInt32)ch_body[pos] << 8) | ch_body[pos + 1];
                if (sg_total % 2 == 0 && 2 + sg_total <= edl)
                {
                    DInt32 ng = sg_total / 2;
                    for (DInt32 i = 0; i < ng && sg_n < 64; i++)
                    {
                        sup_groups[sg_n++] = ((DUInt16)ch_body[pos + 2 + i * 2] << 8) | ch_body[pos + 3 + i * 2];
                    }
                }
            }
        }
        else if (et == 11)
        {  // ec_point_formats
            if (edl >= 1)
            {
                DInt32 pl = ch_body[pos];
                for (DInt32 i = 0; i < pl && ec_pf_n < 16 && 1 + i < edl; i++)
                {
                    ec_pf[ec_pf_n++] = ch_body[pos + 1 + i];
                }
            }
        }
        pos += edl;
    }

    // Build JA3 string: ver,cs,exts,sup_groups,ec_pf
    DInt32 op = 0;

    // legacy_version (decimal)
    DInt32 d = append_decimal(legacy_ver, out_buf + op, out_cap - op);
    if (d < 0) return false;
    op += d;
    if (op >= out_cap) return false;
    out_buf[op++] = ',';

    // cipher suites
    d = append_dash_list(cs, cs_count, out_buf + op, out_cap - op);
    if (d < 0) return false;
    op += d;
    if (op >= out_cap) return false;
    out_buf[op++] = ',';

    // extension types
    d = append_dash_list(ext_types, ext_n, out_buf + op, out_cap - op);
    if (d < 0) return false;
    op += d;
    if (op >= out_cap) return false;
    out_buf[op++] = ',';

    // supported groups
    d = append_dash_list(sup_groups, sg_n, out_buf + op, out_cap - op);
    if (d < 0) return false;
    op += d;
    if (op >= out_cap) return false;
    out_buf[op++] = ',';

    // ec point formats
    d = append_dash_list(ec_pf, ec_pf_n, out_buf + op, out_cap - op);
    if (d < 0) return false;
    op += d;

    *out_len_out = op;
    return true;
}

DBool DTLS13Fingerprint::ComputeJA3Hash(const DByte* ch_body, DInt32 ch_body_len, DByte hash_out[16])
{
    if (!ch_body || ch_body_len < 38 || !hash_out) return false;
    DByte str_buf[2048];
    DInt32 str_len = 0;
    if (!ComputeJA3String(ch_body, ch_body_len, str_buf, sizeof(str_buf), &str_len))
    {
        return false;
    }
    DUInt32 h[4];
    DDigest::md5_hash(str_buf, str_len, h);
    // MD5 output: little-endian within each 32-bit word per RFC 1321
    // DDigest::md5_hash produces words in native order; serialize LE.
    for (DInt32 w = 0; w < 4; w++)
    {
        DUInt32 v = h[w];
        hash_out[w * 4 + 0] = (DByte)(v & 0xFF);
        hash_out[w * 4 + 1] = (DByte)((v >> 8) & 0xFF);
        hash_out[w * 4 + 2] = (DByte)((v >> 16) & 0xFF);
        hash_out[w * 4 + 3] = (DByte)((v >> 24) & 0xFF);
    }
    return true;
}

// ============================================================================
// PR-44: JA4
// ============================================================================

namespace
{

static DVoid sort_u16(DUInt16* arr, DInt32 n)
{
    for (DInt32 i = 1; i < n; i++)
    {
        DUInt16 v = arr[i];
        DInt32 j = i - 1;
        while (j >= 0 && arr[j] > v)
        {
            arr[j + 1] = arr[j];
            j--;
        }
        arr[j + 1] = v;
    }
}

static DInt32 append_hex4(DUInt16 v, DByte* buf, DInt32 cap)
{
    if (cap < 4) return -1;
    static const DByte tbl[] = "0123456789abcdef";
    buf[0] = tbl[(v >> 12) & 0xF];
    buf[1] = tbl[(v >> 8) & 0xF];
    buf[2] = tbl[(v >> 4) & 0xF];
    buf[3] = tbl[v & 0xF];
    return 4;
}

static DVoid sha256_first_12_hex(const DByte* msg, DInt32 msgLen, DByte out[12])
{
    DUInt32 h[8];
    DDigest::sha256_hash((DByte*)msg, msgLen, h);
    const DByte* src = (const DByte*)h;
    static const DByte tbl[] = "0123456789abcdef";
    for (DInt32 i = 0; i < 6; i++)
    {
        out[2 * i] = tbl[(src[i] >> 4) & 0xF];
        out[2 * i + 1] = tbl[src[i] & 0xF];
    }
}

static DBool is_grease_local(DUInt16 v)
{
    return ((v & 0x0F0F) == 0x0A0A) && (((v >> 8) & 0xFF) == (v & 0xFF));
}

}  // namespace

DBool DTLS13Fingerprint::ComputeJA4String(const DByte* ch_body, DInt32 ch_body_len, DByte* out_buf, DInt32 out_cap,
                                          DInt32* out_len_out)
{
    if (!ch_body || ch_body_len < 38 || !out_buf || !out_len_out) return false;
    if (out_cap < 36) return false;

    DInt32 pos = 0;
    pos += 2 + 32;
    if (pos + 1 > ch_body_len) return false;
    DInt32 sid_len = ch_body[pos++];
    if (pos + sid_len > ch_body_len) return false;
    pos += sid_len;

    if (pos + 2 > ch_body_len) return false;
    DInt32 cs_len = ((DInt32)ch_body[pos] << 8) | ch_body[pos + 1];
    pos += 2;
    if (cs_len % 2 != 0 || pos + cs_len > ch_body_len) return false;
    DInt32 cs_count_total = cs_len / 2;

    DUInt16 cs_filtered[128];
    DInt32 cs_n = 0;
    for (DInt32 i = 0; i < cs_count_total; i++)
    {
        DUInt16 v = ((DUInt16)ch_body[pos] << 8) | ch_body[pos + 1];
        pos += 2;
        if (!is_grease_local(v) && cs_n < 128) cs_filtered[cs_n++] = v;
    }

    if (pos + 1 > ch_body_len) return false;
    DInt32 comp_len = ch_body[pos++];
    if (pos + comp_len > ch_body_len) return false;
    pos += comp_len;

    DInt32 ext_total = 0;
    if (pos + 2 <= ch_body_len)
    {
        ext_total = ((DInt32)ch_body[pos] << 8) | ch_body[pos + 1];
        pos += 2;
        if (pos + ext_total > ch_body_len) return false;
    }
    DInt32 ext_end = pos + ext_total;

    DInt32 ext_n_total = 0;
    DUInt16 ext_for_ja4c[64];
    DInt32 ext_n_c = 0;
    DUInt16 sig_algos[32];
    DInt32 sig_algos_n = 0;
    DBool has_sni = false;
    DByte first_alpn_first = 0, first_alpn_last = 0;
    DBool has_alpn = false;

    while (pos + 4 <= ext_end)
    {
        DUInt16 et = ((DUInt16)ch_body[pos] << 8) | ch_body[pos + 1];
        DInt32 edl = ((DInt32)ch_body[pos + 2] << 8) | ch_body[pos + 3];
        pos += 4;
        if (pos + edl > ext_end) return false;
        const DByte* ed = ch_body + pos;
        pos += edl;

        if (is_grease_local(et)) continue;
        ext_n_total++;

        if (et != 0 && et != 16)
        {
            if (ext_n_c < 64) ext_for_ja4c[ext_n_c++] = et;
        }
        if (et == 0) has_sni = true;
        if (et == 16 && !has_alpn && edl >= 3)
        {
            DInt32 lt = ((DInt32)ed[0] << 8) | ed[1];
            if (lt >= 1 && 2 + lt <= edl)
            {
                DInt32 first_len = ed[2];
                if (first_len > 0 && 3 + first_len <= edl)
                {
                    first_alpn_first = ed[3];
                    first_alpn_last = ed[3 + first_len - 1];
                    has_alpn = true;
                }
            }
        }
        if (et == 13 && edl >= 2)
        {
            DInt32 lt = ((DInt32)ed[0] << 8) | ed[1];
            if (lt % 2 == 0 && 2 + lt <= edl)
            {
                for (DInt32 i = 0; i < lt; i += 2)
                {
                    if (sig_algos_n >= 32) break;
                    sig_algos[sig_algos_n++] = ((DUInt16)ed[2 + i] << 8) | ed[3 + i];
                }
            }
        }
    }

    DInt32 op = 0;
    out_buf[op++] = 't';
    out_buf[op++] = '1';
    out_buf[op++] = '3';
    out_buf[op++] = (DByte)(has_sni ? 'd' : 'i');

    DInt32 cs_count_clamped = (cs_n > 99) ? 99 : cs_n;
    out_buf[op++] = (DByte)('0' + (cs_count_clamped / 10));
    out_buf[op++] = (DByte)('0' + (cs_count_clamped % 10));

    DInt32 ext_count_clamped = (ext_n_total > 99) ? 99 : ext_n_total;
    out_buf[op++] = (DByte)('0' + (ext_count_clamped / 10));
    out_buf[op++] = (DByte)('0' + (ext_count_clamped % 10));

    if (has_alpn)
    {
        out_buf[op++] = first_alpn_first;
        out_buf[op++] = first_alpn_last;
    }
    else
    {
        out_buf[op++] = '0';
        out_buf[op++] = '0';
    }
    out_buf[op++] = '_';

    DUInt16 cs_sorted[128];
    for (DInt32 i = 0; i < cs_n; i++)
        cs_sorted[i] = cs_filtered[i];
    sort_u16(cs_sorted, cs_n);

    DByte ja4b_in[1024];
    DInt32 ja4b_pos = 0;
    for (DInt32 i = 0; i < cs_n; i++)
    {
        if (i > 0) ja4b_in[ja4b_pos++] = ',';
        DInt32 d = append_hex4(cs_sorted[i], ja4b_in + ja4b_pos, (DInt32)sizeof(ja4b_in) - ja4b_pos);
        if (d < 0) return false;
        ja4b_pos += d;
    }
    DByte ja4b_hex[12];
    sha256_first_12_hex(ja4b_in, ja4b_pos, ja4b_hex);
    for (DInt32 i = 0; i < 12; i++)
        out_buf[op++] = ja4b_hex[i];
    out_buf[op++] = '_';

    DUInt16 ext_sorted[64];
    for (DInt32 i = 0; i < ext_n_c; i++)
        ext_sorted[i] = ext_for_ja4c[i];
    sort_u16(ext_sorted, ext_n_c);

    DByte ja4c_in[1024];
    DInt32 ja4c_pos = 0;
    for (DInt32 i = 0; i < ext_n_c; i++)
    {
        if (i > 0) ja4c_in[ja4c_pos++] = ',';
        DInt32 d = append_hex4(ext_sorted[i], ja4c_in + ja4c_pos, (DInt32)sizeof(ja4c_in) - ja4c_pos);
        if (d < 0) return false;
        ja4c_pos += d;
    }
    ja4c_in[ja4c_pos++] = '_';
    for (DInt32 i = 0; i < sig_algos_n; i++)
    {
        if (i > 0) ja4c_in[ja4c_pos++] = ',';
        DInt32 d = append_hex4(sig_algos[i], ja4c_in + ja4c_pos, (DInt32)sizeof(ja4c_in) - ja4c_pos);
        if (d < 0) return false;
        ja4c_pos += d;
    }
    DByte ja4c_hex[12];
    sha256_first_12_hex(ja4c_in, ja4c_pos, ja4c_hex);
    for (DInt32 i = 0; i < 12; i++)
        out_buf[op++] = ja4c_hex[i];

    *out_len_out = op;
    return true;
}
