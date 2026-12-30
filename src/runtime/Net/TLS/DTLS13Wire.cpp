//
//  DTLS13Wire.cpp
//
//  TLS 1.3 wire format marshaling/parsing (RFC 8446 §4).
//

#include "DTLS13Wire.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"

namespace
{

static DVoid put_u8(DByte*& p, DByte v)
{
    *p++ = v;
}
static DVoid put_u16(DByte*& p, DUInt16 v)
{
    *p++ = (DByte)(v >> 8);
    *p++ = (DByte)v;
}
static DVoid put_u24(DByte*& p, DUInt32 v)
{
    DByteOrder::StoreBE24(p, v);
    p += 3;
}
static DVoid put_bytes(DByte*& p, const DByte* src, DInt32 n)
{
    for (DInt32 i = 0; i < n; i++)
        *p++ = src[i];
}

static DUInt16 get_u16(const DByte*& p)
{
    DUInt16 v = ((DUInt16)p[0] << 8) | p[1];
    p += 2;
    return v;
}
[[maybe_unused]] static DUInt32 get_u24(const DByte*& p)
{
    DUInt32 v = DByteOrder::LoadBE24(p);
    p += 3;
    return v;
}

}  // namespace

// ============================================================================
// Handshake header
// ============================================================================

DInt32 DTLS13Wire::BuildHsHeader(DByte msg_type, DInt32 bodyLen, DByte out[4])
{
    if (!out || bodyLen < 0 || bodyLen >= (1 << 24)) return -1;
    DByte* p = out;
    put_u8(p, msg_type);
    put_u24(p, (DUInt32)bodyLen);
    return 4;
}

DBool DTLS13Wire::ParseHsHeader(const DByte* msg, DInt32 msgLen, DByte* type_out, DInt32* bodyLen_out)
{
    if (!msg || msgLen < 4 || !type_out || !bodyLen_out) return false;
    *type_out = msg[0];
    *bodyLen_out = (DInt32)(((DUInt32)msg[1] << 16) | ((DUInt32)msg[2] << 8) | msg[3]);
    return true;
}

// ============================================================================
// PR-37: handshake message stream reassembly
// ============================================================================

DBool DTLS13Wire::TryReadOneHandshakeMessage(const DByte* buf, DInt32 buf_len, DInt32* msg_len_out,
                                             DInt32* need_more_out)
{
    if (!buf || !msg_len_out || !need_more_out) return false;
    if (buf_len < 4)
    {
        *need_more_out = 4 - buf_len;
        return false;
    }
    DInt32 body_len = ((DInt32)buf[1] << 16) | ((DInt32)buf[2] << 8) | buf[3];
    DInt32 total = 4 + body_len;
    if (buf_len < total)
    {
        *need_more_out = total - buf_len;
        return false;
    }
    *msg_len_out = total;
    *need_more_out = 0;
    return true;
}

// ============================================================================
// ClientHello
// ============================================================================

DInt32 DTLS13Wire::BuildClientHelloBody(const DByte random[32], const DUInt16* cipher_suites, DInt32 nCipher,
                                        DUInt16 keyshare_group, const DByte* keyshare_pubkey, DInt32 pkLen,
                                        const DUInt16* sig_algos, DInt32 nSig, DByte* out, DInt32 outCap,
                                        const char* sni, DInt32 sniLen, const DByte* extra_exts, DInt32 extra_len)
{
    if (!random || !cipher_suites || nCipher <= 0 || nCipher > 256 || !keyshare_pubkey || pkLen <= 0 || pkLen > 8192 ||
        !sig_algos || nSig <= 0 || nSig > 256 || !out)
        return -1;
    if (sni == NULL) sniLen = 0;
    if (sniLen < 0 || sniLen > 255) return -1;
    if (extra_len < 0 || extra_len > 65535 || (extra_len > 0 && extra_exts == NULL)) return -1;

    // Estimate max size: 2(ver) + 32(random) + 1(sid_len)
    //                  + 2(cs_len) + 2*nCipher + 2(comp = {01 00})
    //                  + 2(ext_len) + sum(extensions)
    // Extensions: supported_versions ~7, supported_groups ~10, key_share ~10+pk,
    //             signature_algorithms ~6+2*nSig
    DInt32 needed = 2 + 32 + 1 + 2 + 2 * nCipher + 2 + 2 + 7 + 8 + 8 + pkLen + 8 + 2 * nSig +
                    (sniLen > 0 ? 9 + sniLen : 0) + extra_len;
    if (outCap < needed) return -1;

    DByte* p = out;

    // legacy_version
    put_u16(p, 0x0303);

    // random
    put_bytes(p, random, 32);

    // legacy_session_id (empty)
    put_u8(p, 0);

    // cipher_suites: 2 byte length + 2 bytes per entry
    put_u16(p, (DUInt16)(nCipher * 2));
    for (DInt32 i = 0; i < nCipher; i++)
        put_u16(p, cipher_suites[i]);

    // legacy_compression_methods = { 0x00 } (no compression)
    put_u8(p, 1);
    put_u8(p, 0);

    // Extensions: write into placeholder, fix length later
    DByte* ext_len_pos = p;
    p += 2;  // placeholder for total ext length
    DByte* ext_start = p;

    // ---- supported_versions extension ----
    //   ExtensionType = 43, data = 1 byte version_count + 2 bytes per version
    put_u16(p, DTLS13_EXT_SUPPORTED_VERSIONS);
    put_u16(p, 3);       // ext data length: 1 + 2 = 3 bytes
    put_u8(p, 2);        // ProtocolVersion list length (1 entry × 2 bytes)
    put_u16(p, 0x0304);  // TLS 1.3

    // ---- supported_groups extension ----
    //   ExtensionType = 10, data = 2 byte length + 2 bytes per group
    put_u16(p, DTLS13_EXT_SUPPORTED_GROUPS);
    put_u16(p, 4);  // 2 + 2
    put_u16(p, 2);  // group list length
    put_u16(p, keyshare_group);

    // ---- signature_algorithms extension ----
    put_u16(p, DTLS13_EXT_SIGNATURE_ALGORITHMS);
    put_u16(p, (DUInt16)(2 + 2 * nSig));
    put_u16(p, (DUInt16)(2 * nSig));
    for (DInt32 i = 0; i < nSig; i++)
        put_u16(p, sig_algos[i]);

    // ---- key_share extension ----
    //   ExtensionType = 51, data = 2 byte client_shares_length + entries
    //   Each entry: 2 byte group + 2 byte key_exchange_length + key bytes
    DInt32 ks_entry_len = 2 + 2 + pkLen;
    put_u16(p, DTLS13_EXT_KEY_SHARE);
    put_u16(p, (DUInt16)(2 + ks_entry_len));  // ext data length
    put_u16(p, (DUInt16)ks_entry_len);        // client_shares list length
    put_u16(p, keyshare_group);
    put_u16(p, (DUInt16)pkLen);
    put_bytes(p, keyshare_pubkey, pkLen);

    // ---- server_name (SNI) extension (RFC 6066) ----
    //   真实站点 (如 baidu) 必需: 服务器据此选证书/虚拟主机, 缺失则回 alert.
    //   ExtensionType = 0, data = server_name_list:
    //     2 byte list_len + 1 byte name_type(host_name=0) + 2 byte name_len + name
    if (sniLen > 0)
    {
        put_u16(p, 0x0000);                 // ExtensionType = server_name
        put_u16(p, (DUInt16)(5 + sniLen));  // ext data length = 2 + 1 + 2 + name
        put_u16(p, (DUInt16)(3 + sniLen));  // server_name_list length = 1 + 2 + name
        put_u8(p, 0);                       // name_type = host_name(0)
        put_u16(p, (DUInt16)sniLen);        // host_name length
        put_bytes(p, (const DByte*)sni, sniLen);
    }

    // ---- extra extensions blob (raw, pre-encoded ext records, e.g. ALPN) ----
    if (extra_exts && extra_len > 0)
    {
        put_bytes(p, extra_exts, extra_len);
    }

    // Fill ext total length
    DInt32 ext_total = (DInt32)(p - ext_start);
    if (ext_total > 65535) return -1;
    ext_len_pos[0] = (DByte)((ext_total >> 8) & 0xFF);
    ext_len_pos[1] = (DByte)(ext_total & 0xFF);

    return (DInt32)(p - out);
}

// ----------------------------------------------------------------------------
// Multi-curve ClientHello body (two key_shares + two supported_groups)
// ----------------------------------------------------------------------------

DInt32 DTLS13Wire::BuildClientHelloBodyN(const DByte random[32], const DUInt16* cipher_suites, DInt32 nCipher,
                                         const DUInt16* groups, const DByte* const* pubkeys, const DInt32* pkLens,
                                         DInt32 nGroups, const DUInt16* sig_algos, DInt32 nSig, DByte* out,
                                         DInt32 outCap, const char* sni, DInt32 sniLen, const DByte* extra_exts,
                                         DInt32 extra_len)
{
    if (!random || !cipher_suites || nCipher <= 0 || nCipher > 256 || !groups || !pubkeys || !pkLens || nGroups <= 0 ||
        !sig_algos || nSig <= 0 || nSig > 256 || !out)
        return -1;
    if (nGroups > 8) return -1;
    DInt32 pkTotal = 0;
    DInt32 nShares = 0;
    for (DInt32 i = 0; i < nGroups; ++i)
    {
        // pubkeys[i] == NULL && pkLens[i] == 0: 仅在 supported_groups 中声明该组, 不预发 key_share (按需 HRR)
        if (pubkeys[i] == NULL && pkLens[i] == 0) continue;
        if (pubkeys[i] == NULL || pkLens[i] <= 0 || pkLens[i] > 8192) return -1;
        pkTotal += pkLens[i];
        nShares++;
    }
    if (nShares <= 0) return -1;
    if (sni == NULL) sniLen = 0;
    if (sniLen < 0 || sniLen > 255) return -1;
    if (extra_len < 0 || extra_len > 65535 || (extra_len > 0 && extra_exts == NULL)) return -1;

    DInt32 needed = 2 + 32 + 1 + 2 + 2 * nCipher + 2 + 2 + 7 + (6 + 2 * nGroups) + (6 + 4 * nShares + pkTotal) + 8 +
                    2 * nSig + (sniLen > 0 ? 9 + sniLen : 0) + extra_len;
    if (outCap < needed) return -1;

    DByte* p = out;
    put_u16(p, 0x0303);  // legacy_version
    put_bytes(p, random, 32);
    *p++ = 0;  // legacy_session_id (空)
    put_u16(p, (DUInt16)(2 * nCipher));
    for (DInt32 i = 0; i < nCipher; ++i)
        put_u16(p, cipher_suites[i]);
    *p++ = 1;  // compression methods
    *p++ = 0;

    DByte* extLenPos = p;
    p += 2;

    // supported_versions
    put_u16(p, DTLS13_EXT_SUPPORTED_VERSIONS);
    put_u16(p, 3);
    *p++ = 2;
    put_u16(p, 0x0304);

    // supported_groups —— 顺序即优先序
    put_u16(p, DTLS13_EXT_SUPPORTED_GROUPS);
    put_u16(p, (DUInt16)(2 + 2 * nGroups));
    put_u16(p, (DUInt16)(2 * nGroups));
    for (DInt32 i = 0; i < nGroups; ++i)
        put_u16(p, groups[i]);

    // signature_algorithms
    put_u16(p, DTLS13_EXT_SIGNATURE_ALGORITHMS);
    put_u16(p, (DUInt16)(2 + 2 * nSig));
    put_u16(p, (DUInt16)(2 * nSig));
    for (DInt32 i = 0; i < nSig; ++i)
        put_u16(p, sig_algos[i]);

    // key_share —— 按 supported_groups 相对顺序写出带有预生成 share 的组 (RFC 8446 §4.2.8)
    DInt32 shares_len = 0;
    for (DInt32 i = 0; i < nGroups; ++i)
        if (pubkeys[i] != NULL && pkLens[i] > 0) shares_len += 2 + 2 + pkLens[i];
    put_u16(p, DTLS13_EXT_KEY_SHARE);
    put_u16(p, (DUInt16)(2 + shares_len));
    put_u16(p, (DUInt16)shares_len);
    for (DInt32 i = 0; i < nGroups; ++i)
    {
        if (pubkeys[i] == NULL || pkLens[i] <= 0) continue;
        put_u16(p, groups[i]);
        put_u16(p, (DUInt16)pkLens[i]);
        put_bytes(p, pubkeys[i], pkLens[i]);
    }

    // server_name (SNI)
    if (sniLen > 0)
    {
        put_u16(p, DTLS13_EXT_SERVER_NAME);
        put_u16(p, (DUInt16)(5 + sniLen));
        put_u16(p, (DUInt16)(3 + sniLen));
        *p++ = 0;  // host_name
        put_u16(p, (DUInt16)sniLen);
        put_bytes(p, (const DByte*)sni, sniLen);
    }

    if (extra_len > 0) put_bytes(p, extra_exts, extra_len);

    DInt32 extLen = (DInt32)(p - extLenPos - 2);
    if (extLen > 65535) return -1;
    extLenPos[0] = (DByte)(extLen >> 8);
    extLenPos[1] = (DByte)(extLen & 0xFF);
    return (DInt32)(p - out);
}

DInt32 DTLS13Wire::BuildClientHelloBody2(const DByte random[32], const DUInt16* cipher_suites, DInt32 nCipher,
                                         DUInt16 group0, const DByte* pubkey0, DInt32 pk0Len, DUInt16 group1,
                                         const DByte* pubkey1, DInt32 pk1Len, const DUInt16* sig_algos, DInt32 nSig,
                                         DByte* out, DInt32 outCap, const char* sni, DInt32 sniLen,
                                         const DByte* extra_exts, DInt32 extra_len)
{
    // 两组的老入口 —— 现在是 N 组版的薄壳。
    const DUInt16 groups[2] = { group0, group1 };
    const DByte* pks[2] = { pubkey0, pubkey1 };
    const DInt32 lens[2] = { pk0Len, pk1Len };
    return BuildClientHelloBodyN(random, cipher_suites, nCipher, groups, pks, lens, 2, sig_algos, nSig, out, outCap,
                                 sni, sniLen, extra_exts, extra_len);
}

// ============================================================================
// ServerHello
// ============================================================================

DBool DTLS13Wire::ParseServerHelloBody(const DByte* body, DInt32 bodyLen, DByte random_out[32],
                                       DUInt16* selected_cs_out, DUInt16* selected_group_out, DByte* server_pubkey,
                                       DInt32 pubkeyCap, DInt32* pkLen_out, DUInt16* negotiated_version_out)
{
    if (!body || bodyLen < 38 || !random_out || !selected_cs_out || !selected_group_out || !server_pubkey ||
        pubkeyCap <= 0 || !pkLen_out || !negotiated_version_out)
        return false;

    const DByte* p = body;
    const DByte* end = body + bodyLen;

    // legacy_version
    if (end - p < 2) return false;
    DUInt16 legacy_ver = get_u16(p);
    (DVoid) legacy_ver;  // 0x0303 — informational

    // random
    if (end - p < 32) return false;
    for (DInt32 i = 0; i < 32; i++)
        random_out[i] = p[i];
    p += 32;

    // legacy_session_id_echo
    if (end - p < 1) return false;
    DInt32 sid_len = *p++;
    if (sid_len < 0 || sid_len > 32 || end - p < sid_len) return false;
    p += sid_len;  // skip echo content

    // cipher_suite (2 bytes)
    if (end - p < 2) return false;
    *selected_cs_out = get_u16(p);

    // legacy_compression_method (1 byte, must be 0)
    if (end - p < 1) return false;
    if (*p++ != 0) return false;

    // extensions
    if (end - p < 2) return false;
    DInt32 ext_total = get_u16(p);
    if (end - p < ext_total) return false;
    const DByte* ext_end = p + ext_total;

    *negotiated_version_out = 0;
    *selected_group_out = 0;
    *pkLen_out = 0;

    while (p < ext_end)
    {
        if (ext_end - p < 4) return false;
        DUInt16 ext_type = get_u16(p);
        DUInt16 ext_data_len = get_u16(p);
        if (ext_end - p < ext_data_len) return false;
        const DByte* ext_data = p;
        p += ext_data_len;

        if (ext_type == DTLS13_EXT_SUPPORTED_VERSIONS)
        {
            // ServerHello supported_versions: just 2 bytes (selected version)
            if (ext_data_len != 2) return false;
            *negotiated_version_out = ((DUInt16)ext_data[0] << 8) | ext_data[1];
        }
        else if (ext_type == DTLS13_EXT_KEY_SHARE)
        {
            // ServerHello key_share: server_share = group(2) + key_len(2) + key
            if (ext_data_len < 4) return false;
            *selected_group_out = ((DUInt16)ext_data[0] << 8) | ext_data[1];
            DUInt16 key_len = ((DUInt16)ext_data[2] << 8) | ext_data[3];
            if (4 + key_len != ext_data_len) return false;
            // key_len 是对端给的 16 位数; 不比 cap 就直接拷 = 远程栈溢出。
            if (pubkeyCap <= 0 || (DInt32)key_len > pubkeyCap) return false;
            for (DInt32 i = 0; i < key_len; i++)
                server_pubkey[i] = ext_data[4 + i];
            *pkLen_out = key_len;
        }
        // Other extensions ignored
    }

    return *negotiated_version_out == 0x0304 && *pkLen_out > 0;
}

// ============================================================================
// PR-22: PSK extension wire format
// ============================================================================

DInt32 DTLS13Wire::BuildPSKKeyExchangeModesExtension(const DByte* modes, DInt32 nModes, DByte* out, DInt32 outCap)
{
    if (!modes || nModes <= 0 || nModes > 255 || !out) return -1;
    DInt32 total = 2 + 2 + 1 + nModes;
    if (outCap < total) return -1;

    DByte* p = out;
    put_u16(p, 45);  // psk_key_exchange_modes = 45
    put_u16(p, (DUInt16)(1 + nModes));
    *p++ = (DByte)nModes;
    for (DInt32 i = 0; i < nModes; i++)
        *p++ = modes[i];
    return (DInt32)(p - out);
}

DInt32 DTLS13Wire::BuildPreSharedKeyExtensionPlaceholder(const DByte* const* identities, const DInt32* identity_lens,
                                                         const DUInt32* obfuscated_ages, DInt32 n, DInt32 binder_len,
                                                         DByte* out, DInt32 outCap, DInt32* binder_offset_out)
{
    if (!identities || !identity_lens || !obfuscated_ages || n <= 0 || n > 256) return -1;
    if (!out || !binder_offset_out) return -1;
    if (binder_len < 32 || binder_len > 64) return -1;

    DInt32 ids_total = 0;
    for (DInt32 i = 0; i < n; i++)
    {
        if (identities[i] == NULL || identity_lens[i] <= 0 || identity_lens[i] > 65535 - 6) return -1;
        if (ids_total > 65535 - (2 + identity_lens[i] + 4)) return -1;
        ids_total += 2 + identity_lens[i] + 4;
    }
    DInt32 binders_total = n * (1 + binder_len);
    DInt32 ext_data_len = 2 + ids_total + 2 + binders_total;
    if (ext_data_len > 65535) return -1;
    DInt32 total = 2 + 2 + ext_data_len;
    if (outCap < total) return -1;

    DByte* p = out;
    put_u16(p, 41);  // pre_shared_key = 41
    put_u16(p, (DUInt16)ext_data_len);

    put_u16(p, (DUInt16)ids_total);
    for (DInt32 i = 0; i < n; i++)
    {
        put_u16(p, (DUInt16)identity_lens[i]);
        put_bytes(p, identities[i], identity_lens[i]);
        DUInt32 age = obfuscated_ages[i];
        *p++ = (DByte)(age >> 24);
        *p++ = (DByte)(age >> 16);
        *p++ = (DByte)(age >> 8);
        *p++ = (DByte)age;
    }

    put_u16(p, (DUInt16)binders_total);
    *binder_offset_out = (DInt32)(p - out);
    for (DInt32 i = 0; i < n; i++)
    {
        *p++ = (DByte)binder_len;
        for (DInt32 j = 0; j < binder_len; j++)
            *p++ = 0;
    }

    return (DInt32)(p - out);
}

// ============================================================================
// PR-23: CertificateRequest wire format
// ============================================================================

DInt32 DTLS13Wire::BuildCertificateRequestBody(const DByte* ctx, DInt32 ctxLen, const DUInt16* sig_algos, DInt32 nSig,
                                               DByte* out, DInt32 outCap)
{
    if (ctxLen < 0 || ctxLen > 255) return -1;
    if (!sig_algos || nSig <= 0 || nSig > 16384 || !out) return -1;
    if (ctxLen > 0 && !ctx) return -1;

    // Body = ctx_len(1) + ctx + ext_total(2) + sig_algorithms extension
    // signature_algorithms ext = type(2) + ext_data_len(2) + list_len(2) + 2*nSig
    DInt32 sig_ext_total = 2 + 2 + 2 + 2 * nSig;
    DInt32 ext_total = sig_ext_total;
    DInt32 total = 1 + ctxLen + 2 + ext_total;
    if (outCap < total) return -1;

    DByte* p = out;
    *p++ = (DByte)ctxLen;
    for (DInt32 i = 0; i < ctxLen; i++)
        *p++ = ctx[i];

    put_u16(p, (DUInt16)ext_total);

    // signature_algorithms extension
    put_u16(p, DTLS13_EXT_SIGNATURE_ALGORITHMS);
    put_u16(p, (DUInt16)(2 + 2 * nSig));
    put_u16(p, (DUInt16)(2 * nSig));
    for (DInt32 i = 0; i < nSig; i++)
        put_u16(p, sig_algos[i]);

    return (DInt32)(p - out);
}

DInt32 DTLS13Wire::BuildCertificateBody(const DByte* ctx, DInt32 ctxLen, const DByte* const* certs,
                                        const DInt32* cert_lens, DInt32 n, DByte* out, DInt32 outCap)
{
    if (ctxLen < 0 || ctxLen > 255 || !out || n <= 0) return -1;
    if (ctxLen > 0 && !ctx) return -1;
    if (!certs || !cert_lens) return -1;

    // Compute total list bytes
    DInt32 list_total = 0;
    for (DInt32 i = 0; i < n; i++)
    {
        if (certs[i] == NULL || cert_lens[i] <= 0 || cert_lens[i] > 0xFFFFFF - 5) return -1;
        DInt32 entry_len = 3 + cert_lens[i] + 2;  // cert_len(3) + cert + ext_len(2)
        if (list_total > 0xFFFFFF - entry_len) return -1;
        list_total += entry_len;
    }
    DInt32 total = 1 + ctxLen + 3 + list_total;
    if (outCap < total) return -1;

    DByte* p = out;
    *p++ = (DByte)ctxLen;
    for (DInt32 i = 0; i < ctxLen; i++)
        *p++ = ctx[i];

    *p++ = (DByte)((list_total >> 16) & 0xFF);
    *p++ = (DByte)((list_total >> 8) & 0xFF);
    *p++ = (DByte)(list_total & 0xFF);

    for (DInt32 i = 0; i < n; i++)
    {
        DInt32 cl = cert_lens[i];
        *p++ = (DByte)((cl >> 16) & 0xFF);
        *p++ = (DByte)((cl >> 8) & 0xFF);
        *p++ = (DByte)(cl & 0xFF);
        for (DInt32 j = 0; j < cl; j++)
            *p++ = certs[i][j];
        *p++ = 0;
        *p++ = 0;  // empty extensions list
    }
    return (DInt32)(p - out);
}

DInt32 DTLS13Wire::BuildCertificateVerifyBody(DUInt16 sig_alg, const DByte* sig, DInt32 sig_len, DByte* out,
                                              DInt32 outCap)
{
    if (!sig || sig_len <= 0 || sig_len > 65535 || !out) return -1;
    DInt32 total = 4 + sig_len;
    if (outCap < total) return -1;

    DByte* p = out;
    put_u16(p, sig_alg);
    put_u16(p, (DUInt16)sig_len);
    for (DInt32 i = 0; i < sig_len; i++)
        *p++ = sig[i];
    return (DInt32)(p - out);
}

DInt32 DTLS13Wire::BuildServerNameExtension(const DByte* hostname, DInt32 hostname_len, DByte* out, DInt32 outCap)
{
    if (!hostname || hostname_len <= 0 || hostname_len > 65530 || !out) return -1;

    DInt32 list_total = 3 + hostname_len;
    DInt32 ext_data_len = 2 + list_total;
    DInt32 total = 2 + 2 + ext_data_len;
    if (outCap < total) return -1;

    DByte* p = out;
    put_u16(p, DTLS13_EXT_SERVER_NAME);  // type = 0
    put_u16(p, (DUInt16)ext_data_len);
    put_u16(p, (DUInt16)list_total);
    *p++ = 0;  // name_type = host_name
    put_u16(p, (DUInt16)hostname_len);
    for (DInt32 i = 0; i < hostname_len; i++)
        *p++ = hostname[i];
    return (DInt32)(p - out);
}

static DBool _IsValidSniHostName(const DByte* name, DInt32 name_len)
{
    if (!name || name_len <= 0 || name_len > 255) return false;
    if (name[0] == '.') return false;
    for (DInt32 i = 0; i < name_len; i++)
    {
        DByte c = name[i];
        DBool ok = ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.');
        if (!ok) return false;
        if (c == '.' && i > 0 && name[i - 1] == '.') return false;
    }
    return true;
}

DBool DTLS13Wire::ParseServerNameExtensionData(const DByte* ext_data, DInt32 ext_data_len, const DByte** hostname_out,
                                               DInt32* hostname_len_out)
{
    if (!ext_data || ext_data_len < 5 || !hostname_out || !hostname_len_out) return false;

    DInt32 list_total = ((DInt32)ext_data[0] << 8) | ext_data[1];
    if (2 + list_total != ext_data_len) return false;

    // Walk entire list: reject duplicate host_name entries and validate every host_name (RFC 6066 §3).
    DInt32 pos = 2;
    const DByte* found_host = NULL;
    DInt32 found_len = 0;
    while (pos < ext_data_len)
    {
        if (ext_data_len - pos < 3) return false;
        DByte name_type = ext_data[pos];
        pos += 1;
        DInt32 name_len = ((DInt32)ext_data[pos] << 8) | ext_data[pos + 1];
        pos += 2;
        if (name_len > ext_data_len - pos) return false;
        if (name_type == 0)
        {
            if (found_host != NULL) return false;  // RFC 6066 §3: at most one entry per name_type
            if (!_IsValidSniHostName(ext_data + pos, name_len)) return false;
            found_host = ext_data + pos;
            found_len = name_len;
        }
        pos += name_len;
    }
    if (found_host == NULL) return false;
    *hostname_out = found_host;
    *hostname_len_out = found_len;
    return true;
}

DInt32 DTLS13Wire::BuildALPNExtension(const DByte* const* protos, const DInt32* proto_lens, DInt32 n, DByte* out,
                                      DInt32 outCap)
{
    if (!protos || !proto_lens || n <= 0 || n > 256 || !out) return -1;
    DInt32 list_total = 0;
    for (DInt32 i = 0; i < n; i++)
    {
        if (proto_lens[i] <= 0 || proto_lens[i] > 255 || !protos[i]) return -1;
        if (list_total > 65533 - (1 + proto_lens[i])) return -1;
        list_total += 1 + proto_lens[i];
    }
    DInt32 ext_data_len = 2 + list_total;
    DInt32 total = 2 + 2 + ext_data_len;
    if (outCap < total) return -1;

    DByte* p = out;
    put_u16(p, 16);  // ALPN ext type = 16
    put_u16(p, (DUInt16)ext_data_len);
    put_u16(p, (DUInt16)list_total);
    for (DInt32 i = 0; i < n; i++)
    {
        *p++ = (DByte)proto_lens[i];
        for (DInt32 j = 0; j < proto_lens[i]; j++)
            *p++ = protos[i][j];
    }
    return (DInt32)(p - out);
}

DBool DTLS13Wire::ParseALPNExtensionFirst(const DByte* ext_data, DInt32 ext_data_len, const DByte** proto_out,
                                          DInt32* proto_len_out)
{
    if (!ext_data || ext_data_len < 3 || !proto_out || !proto_len_out) return false;
    DInt32 list_total = ((DInt32)ext_data[0] << 8) | ext_data[1];
    if (2 + list_total != ext_data_len) return false;
    if (list_total < 2) return false;

    DByte plen = ext_data[2];
    if (plen == 0) return false;
    if (3 + plen > ext_data_len) return false;
    *proto_out = ext_data + 3;
    *proto_len_out = plen;
    return true;
}

// ---- PR-30: OCSP stapling + SCT ----

DInt32 DTLS13Wire::BuildStatusRequestExtension(DByte* out, DInt32 outCap)
{
    if (!out || outCap < 9) return -1;
    DByte* p = out;
    put_u16(p, 5);  // status_request type
    put_u16(p, 5);  // ext_data_len = 5
    *p++ = 1;       // status_type = ocsp(1)
    put_u16(p, 0);  // empty responder_id_list
    put_u16(p, 0);  // empty extensions
    return (DInt32)(p - out);
}

DBool DTLS13Wire::ParseCertificateStatusOCSP(const DByte* ext_data, DInt32 ext_data_len, const DByte** ocsp_out,
                                             DInt32* ocsp_len_out)
{
    if (!ext_data || ext_data_len < 4 || !ocsp_out || !ocsp_len_out) return false;

    // CertificateStatus body inside extension data (RFC 6066):
    //   uint8  status_type = ocsp(1)
    //   uint24 ocsp_response_len
    //   opaque ocsp_response[ocsp_response_len]
    DByte status_type = ext_data[0];
    if (status_type != 1) return false;

    DInt32 ocsp_len = ((DInt32)ext_data[1] << 16) | ((DInt32)ext_data[2] << 8) | ext_data[3];
    if (4 + ocsp_len != ext_data_len) return false;
    *ocsp_out = ext_data + 4;
    *ocsp_len_out = ocsp_len;
    return true;
}

DInt32 DTLS13Wire::BuildSCTListExtension(const DByte* const* sct_blobs, const DInt32* sct_lens, DInt32 n, DByte* out,
                                         DInt32 outCap)
{
    if (!sct_blobs || !sct_lens || n <= 0 || n > 256 || !out) return -1;
    DInt32 list_total = 0;
    for (DInt32 i = 0; i < n; i++)
    {
        if (sct_lens[i] <= 0 || sct_lens[i] > 65531 || !sct_blobs[i]) return -1;
        if (list_total > 65533 - (2 + sct_lens[i])) return -1;
        list_total += 2 + sct_lens[i];
    }
    DInt32 ext_data_len = 2 + list_total;
    DInt32 total = 2 + 2 + ext_data_len;
    if (outCap < total) return -1;

    DByte* p = out;
    put_u16(p, 18);  // SCT extension type 18
    put_u16(p, (DUInt16)ext_data_len);
    put_u16(p, (DUInt16)list_total);
    for (DInt32 i = 0; i < n; i++)
    {
        put_u16(p, (DUInt16)sct_lens[i]);
        for (DInt32 j = 0; j < sct_lens[i]; j++)
            *p++ = sct_blobs[i][j];
    }
    return (DInt32)(p - out);
}

DBool DTLS13Wire::ParseSCTListExtensionFirst(const DByte* ext_data, DInt32 ext_data_len, const DByte** sct_out,
                                             DInt32* sct_len_out)
{
    if (!ext_data || ext_data_len < 4 || !sct_out || !sct_len_out) return false;
    DInt32 list_total = ((DInt32)ext_data[0] << 8) | ext_data[1];
    if (2 + list_total != ext_data_len) return false;
    if (list_total < 2) return false;

    DInt32 first_len = ((DInt32)ext_data[2] << 8) | ext_data[3];
    if (4 + first_len > ext_data_len) return false;
    *sct_out = ext_data + 4;
    *sct_len_out = first_len;
    return true;
}

DInt32 DTLS13Wire::BuildAlert(DByte level, DByte description, DByte* out, DInt32 outCap)
{
    if (!out || outCap < 2) return -1;
    if (level != DTLS13_ALERT_WARNING && level != DTLS13_ALERT_FATAL) return -1;
    out[0] = level;
    out[1] = description;
    return 2;
}

DBool DTLS13Wire::ParseAlert(const DByte* body, DInt32 bodyLen, DByte* level_out, DByte* description_out)
{
    if (!body || bodyLen != 2 || !level_out || !description_out) return false;
    DByte level = body[0];
    if (level != DTLS13_ALERT_WARNING && level != DTLS13_ALERT_FATAL) return false;
    *level_out = level;
    *description_out = body[1];
    return true;
}

DInt32 DTLS13Wire::BuildKeyUpdateBody(DByte request_update, DByte* out, DInt32 outCap)
{
    if (!out || outCap < 1) return -1;
    if (request_update != 0 && request_update != 1) return -1;
    out[0] = request_update;
    return 1;
}

DBool DTLS13Wire::ParseKeyUpdateBody(const DByte* body, DInt32 bodyLen, DByte* request_update_out)
{
    if (!body || bodyLen != 1 || !request_update_out) return false;
    if (body[0] != 0 && body[0] != 1) return false;
    *request_update_out = body[0];
    return true;
}

DBool DTLS13Wire::ParseNewSessionTicketBody(const DByte* body, DInt32 bodyLen, DUInt32* lifetime_out,
                                            DUInt32* age_add_out, const DByte** nonce_out, DInt32* nonce_len_out,
                                            const DByte** ticket_out, DInt32* ticket_len_out)
{
    if (!body || bodyLen < 11 || !lifetime_out || !age_add_out) return false;
    if (!nonce_out || !nonce_len_out || !ticket_out || !ticket_len_out) return false;

    DInt32 pos = 0;
    // ticket_lifetime uint32 BE
    *lifetime_out =
        ((DUInt32)body[pos] << 24) | ((DUInt32)body[pos + 1] << 16) | ((DUInt32)body[pos + 2] << 8) | body[pos + 3];
    pos += 4;
    // ticket_age_add uint32 BE
    *age_add_out =
        ((DUInt32)body[pos] << 24) | ((DUInt32)body[pos + 1] << 16) | ((DUInt32)body[pos + 2] << 8) | body[pos + 3];
    pos += 4;

    // ticket_nonce<0..255>
    DInt32 nonce_len = body[pos];
    pos += 1;
    if (nonce_len < 0 || nonce_len > 255) return false;
    if (nonce_len > bodyLen - pos) return false;
    *nonce_out = body + pos;
    *nonce_len_out = nonce_len;
    pos += nonce_len;

    // ticket<1..2^16-1>
    if (bodyLen - pos < 2) return false;
    DInt32 ticket_len = ((DInt32)body[pos] << 8) | body[pos + 1];
    pos += 2;
    if (ticket_len < 1) return false;
    if (ticket_len > bodyLen - pos) return false;
    *ticket_out = body + pos;
    *ticket_len_out = ticket_len;
    pos += ticket_len;

    // extensions<0..2^16-2>
    if (bodyLen - pos < 2) return false;
    DInt32 ext_total = ((DInt32)body[pos] << 8) | body[pos + 1];
    pos += 2;
    if (ext_total != bodyLen - pos) return false;
    return true;
}

DBool DTLS13Wire::ParseCertificateRequestBody(const DByte* body, DInt32 bodyLen, const DByte** ctx_out,
                                              DInt32* ctx_len_out, const DByte** sig_algos_out,
                                              DInt32* sig_algos_count_out)
{
    if (!body || bodyLen < 1 || !ctx_out || !ctx_len_out) return false;
    if (!sig_algos_out || !sig_algos_count_out) return false;

    DInt32 ctx_len = body[0];
    if (ctx_len < 0 || ctx_len > 255) return false;
    if (bodyLen - 1 < ctx_len + 2) return false;
    *ctx_out = body + 1;
    *ctx_len_out = ctx_len;

    DInt32 ext_pos = 1 + ctx_len;
    DInt32 ext_total = ((DInt32)body[ext_pos] << 8) | body[ext_pos + 1];
    if (ext_total != bodyLen - ext_pos - 2) return false;  // strict trailing

    DInt32 ep = ext_pos + 2;
    DInt32 ep_end = ep + ext_total;

    *sig_algos_out = NULL;
    *sig_algos_count_out = 0;

    while (ep_end - ep >= 4)
    {
        DUInt16 ext_type = ((DUInt16)body[ep] << 8) | body[ep + 1];
        DUInt16 ext_dlen = ((DUInt16)body[ep + 2] << 8) | body[ep + 3];
        if ((DInt32)ext_dlen > ep_end - ep - 4) return false;
        if (ext_type == DTLS13_EXT_SIGNATURE_ALGORITHMS)
        {
            if (ext_dlen < 2) return false;
            DInt32 list_len = ((DInt32)body[ep + 4] << 8) | body[ep + 5];
            if (list_len + 2 != ext_dlen) return false;
            if (list_len % 2 != 0) return false;
            *sig_algos_out = body + ep + 6;
            *sig_algos_count_out = list_len / 2;
        }
        ep += 4 + ext_dlen;
    }
    if (ep != ep_end) return false;

    return *sig_algos_count_out > 0;
}

// ============================================================================
// 2026-09 (R2.2 / R2.3): 扩展查找 + 会话恢复
// ============================================================================

DBool DTLS13Wire::FindExtension(const DByte* exts, DInt32 exts_len, DUInt16 type, const DByte** data_out,
                                DInt32* len_out)
{
    if (!exts || exts_len < 0 || !data_out || !len_out) return false;
    DInt32 p = 0;
    while (exts_len - p >= 4)
    {
        DUInt16 t = (DUInt16)(((DUInt16)exts[p] << 8) | exts[p + 1]);
        DInt32 dl = ((DInt32)exts[p + 2] << 8) | exts[p + 3];
        p += 4;
        if (dl > exts_len - p) return false;
        if (t == type)
        {
            *data_out = exts + p;
            *len_out = dl;
            return true;
        }
        p += dl;
    }
    return false;
}

DBool DTLS13Wire::FindServerHelloExtension(const DByte* body, DInt32 bodyLen, DUInt16 type, const DByte** data_out,
                                           DInt32* len_out)
{
    // legacy_version(2) random(32) session_id<0..32> cipher_suite(2) compression(1) extensions<...>
    if (!body || bodyLen < 2 + 32 + 1) return false;
    DInt32 p = 2 + 32;
    DInt32 sid = body[p];
    p += 1;
    if (sid > 32 || bodyLen - p < sid + 2 + 1 + 2) return false;
    p += sid + 2 + 1;
    DInt32 el = ((DInt32)body[p] << 8) | body[p + 1];
    p += 2;
    if (el > bodyLen - p) return false;
    return FindExtension(body + p, el, type, data_out, len_out);
}

DBool DTLS13Wire::FindClientHelloExtension(const DByte* body, DInt32 bodyLen, DUInt16 type, const DByte** data_out,
                                           DInt32* len_out)
{
    // legacy_version(2) random(32) session_id<0..32> cipher_suites<2..> compression<1..> extensions<...>
    if (!body || bodyLen < 2 + 32 + 1) return false;
    DInt32 p = 2 + 32;
    DInt32 sid = body[p];
    p += 1;
    if (sid > 32 || bodyLen - p < sid + 2) return false;
    p += sid;
    DInt32 csl = ((DInt32)body[p] << 8) | body[p + 1];
    p += 2;
    if (bodyLen - p < csl + 1) return false;
    p += csl;
    DInt32 cml = body[p];
    p += 1;
    if (bodyLen - p < cml + 2) return false;
    p += cml;
    DInt32 el = ((DInt32)body[p] << 8) | body[p + 1];
    p += 2;
    if (el > bodyLen - p) return false;
    return FindExtension(body + p, el, type, data_out, len_out);
}

DBool DTLS13Wire::ParsePreSharedKeyFirst(const DByte* ext_data, DInt32 ext_data_len, const DByte** identity_out,
                                         DInt32* identity_len_out, DUInt32* obfuscated_age_out,
                                         const DByte** binder_out, DInt32* binder_len_out, DInt32* binders_offset_out)
{
    if (!ext_data || ext_data_len < 2 + 2 + 1 + 4 + 2 + 1 + 32) return false;
    if (!identity_out || !identity_len_out || !obfuscated_age_out || !binder_out || !binder_len_out ||
        !binders_offset_out)
        return false;
    DInt32 ids_total = ((DInt32)ext_data[0] << 8) | ext_data[1];
    if (2 + ids_total + 2 > ext_data_len) return false;
    DInt32 idl = ((DInt32)ext_data[2] << 8) | ext_data[3];
    if (idl <= 0 || 2 + idl + 4 > ids_total) return false;
    *identity_out = ext_data + 4;
    *identity_len_out = idl;
    const DByte* a = ext_data + 4 + idl;
    *obfuscated_age_out = ((DUInt32)a[0] << 24) | ((DUInt32)a[1] << 16) | ((DUInt32)a[2] << 8) | a[3];
    DInt32 bo = 2 + ids_total;
    DInt32 bt = ((DInt32)ext_data[bo] << 8) | ext_data[bo + 1];
    if (bo + 2 + bt != ext_data_len) return false;
    DInt32 bl = ext_data[bo + 2];
    if (bl < 32 || bo + 3 + bl > ext_data_len) return false;
    *binder_out = ext_data + bo + 3;
    *binder_len_out = bl;
    *binders_offset_out = bo;
    return true;
}

DInt32 DTLS13Wire::BuildNewSessionTicketBody(DUInt32 lifetime, DUInt32 age_add, const DByte* nonce, DInt32 nonce_len,
                                             const DByte* ticket, DInt32 ticket_len, DByte* out, DInt32 outCap)
{
    if (!out || nonce_len < 0 || nonce_len > 255 || !ticket || ticket_len <= 0 || ticket_len > 65535) return -1;
    if (nonce_len > 0 && !nonce) return -1;
    DInt32 total = 4 + 4 + 1 + nonce_len + 2 + ticket_len + 2;
    if (outCap < total) return -1;
    DByte* p = out;
    *p++ = (DByte)(lifetime >> 24);
    *p++ = (DByte)(lifetime >> 16);
    *p++ = (DByte)(lifetime >> 8);
    *p++ = (DByte)lifetime;
    *p++ = (DByte)(age_add >> 24);
    *p++ = (DByte)(age_add >> 16);
    *p++ = (DByte)(age_add >> 8);
    *p++ = (DByte)age_add;
    *p++ = (DByte)nonce_len;
    for (DInt32 i = 0; i < nonce_len; i++)
        *p++ = nonce[i];
    put_u16(p, (DUInt16)ticket_len);
    put_bytes(p, ticket, ticket_len);
    put_u16(p, 0);  // extensions 空
    return (DInt32)(p - out);
}

DCStr DTLS13Wire::AlertDescriptionName(DUInt8 ad)
{
    switch (ad)
    {
        case DTLS13_AD_CLOSE_NOTIFY:
            return "close_notify";
        case DTLS13_AD_UNEXPECTED_MESSAGE:
            return "unexpected_message";
        case DTLS13_AD_BAD_RECORD_MAC:
            return "bad_record_mac";
        case DTLS13_AD_RECORD_OVERFLOW:
            return "record_overflow";
        case DTLS13_AD_HANDSHAKE_FAILURE:
            return "handshake_failure";
        case DTLS13_AD_BAD_CERTIFICATE:
            return "bad_certificate";
        case DTLS13_AD_UNSUPPORTED_CERTIFICATE:
            return "unsupported_certificate";
        case DTLS13_AD_CERTIFICATE_REVOKED:
            return "certificate_revoked";
        case DTLS13_AD_CERTIFICATE_EXPIRED:
            return "certificate_expired";
        case DTLS13_AD_CERTIFICATE_UNKNOWN:
            return "certificate_unknown";
        case DTLS13_AD_ILLEGAL_PARAMETER:
            return "illegal_parameter";
        case DTLS13_AD_UNKNOWN_CA:
            return "unknown_ca";
        case DTLS13_AD_ACCESS_DENIED:
            return "access_denied";
        case DTLS13_AD_DECODE_ERROR:
            return "decode_error";
        case DTLS13_AD_DECRYPT_ERROR:
            return "decrypt_error";
        case DTLS13_AD_PROTOCOL_VERSION:
            return "protocol_version";
        case DTLS13_AD_INSUFFICIENT_SECURITY:
            return "insufficient_security";
        case DTLS13_AD_INTERNAL_ERROR:
            return "internal_error";
        case DTLS13_AD_INAPPROPRIATE_FALLBACK:
            return "inappropriate_fallback";
        case DTLS13_AD_USER_CANCELED:
            return "user_canceled";
        case DTLS13_AD_MISSING_EXTENSION:
            return "missing_extension";
        case DTLS13_AD_UNSUPPORTED_EXTENSION:
            return "unsupported_extension";
        case DTLS13_AD_UNRECOGNIZED_NAME:
            return "unrecognized_name";
        case DTLS13_AD_BAD_CERTIFICATE_STATUS_RESPONSE:
            return "bad_certificate_status_response";
        case DTLS13_AD_UNKNOWN_PSK_IDENTITY:
            return "unknown_psk_identity";
        case DTLS13_AD_CERTIFICATE_REQUIRED:
            return "certificate_required";
        case DTLS13_AD_NO_APPLICATION_PROTOCOL:
            return "no_application_protocol";
        default:
            return "unknown";
    }
}

DCStr DTLS13Wire::HandshakeTypeName(DUInt8 hs)
{
    switch (hs)
    {
        case DTLS13_HS_CLIENT_HELLO:
            return "ClientHello";
        case DTLS13_HS_SERVER_HELLO:
            return "ServerHello";
        case DTLS13_HS_NEW_SESSION_TICKET:
            return "NewSessionTicket";
        case DTLS13_HS_END_OF_EARLY_DATA:
            return "EndOfEarlyData";
        case DTLS13_HS_ENCRYPTED_EXTENSIONS:
            return "EncryptedExtensions";
        case DTLS13_HS_CERTIFICATE:
            return "Certificate";
        case DTLS13_HS_CERTIFICATE_REQUEST:
            return "CertificateRequest";
        case DTLS13_HS_CERTIFICATE_VERIFY:
            return "CertificateVerify";
        case DTLS13_HS_FINISHED:
            return "Finished";
        case DTLS13_HS_KEY_UPDATE:
            return "KeyUpdate";
        default:
            return "Unknown";
    }
}

DCStr DTLS13Wire::CipherSuiteName(DUInt16 cs)
{
    switch (cs)
    {
        case DTLS13_CS_AES_128_GCM_SHA256:
            return "TLS_AES_128_GCM_SHA256";
        case DTLS13_CS_AES_256_GCM_SHA384:
            return "TLS_AES_256_GCM_SHA384";
        case DTLS13_CS_CHACHA20_POLY1305_SHA256:
            return "TLS_CHACHA20_POLY1305_SHA256";
        default:
            return "UNKNOWN";
    }
}

DCStr DTLS13Wire::ExtensionTypeName(DUInt16 ext)
{
    switch (ext)
    {
        case DTLS13_EXT_SERVER_NAME:
            return "server_name";
        case DTLS13_EXT_STATUS_REQUEST:
            return "status_request";
        case DTLS13_EXT_SUPPORTED_GROUPS:
            return "supported_groups";
        case DTLS13_EXT_SIGNATURE_ALGORITHMS:
            return "signature_algorithms";
        case DTLS13_EXT_ALPN:
            return "application_layer_protocol_negotiation";
        case DTLS13_EXT_PRE_SHARED_KEY:
            return "pre_shared_key";
        case DTLS13_EXT_EARLY_DATA:
            return "early_data";
        case DTLS13_EXT_SUPPORTED_VERSIONS:
            return "supported_versions";
        case DTLS13_EXT_PSK_KEY_EXCHANGE_MODES:
            return "psk_key_exchange_modes";
        case DTLS13_EXT_KEY_SHARE:
            return "key_share";
        default:
            return "unknown";
    }
}
