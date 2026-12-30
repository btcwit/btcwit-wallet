//
//  DTLS13Rec.cpp
//
//  TLS 1.3 record layer encrypt/decrypt (RFC 8446 §5).
//

#include "DTLS13Rec.h"
#include "Crypt/Cipher/Sym/DAESGCM.h"
#include "Crypt/Cipher/Sym/DChaChaPoly.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"

DBool DTLS13Rec::TryParseRecord(const DByte* buf, DInt32 buf_len, DInt32* record_len_out, DInt32* need_more_out)
{
    if (!buf || !record_len_out || !need_more_out) return false;
    if (buf_len < DTLS13_REC_HDR_SIZE)
    {
        *need_more_out = DTLS13_REC_HDR_SIZE - buf_len;
        return false;
    }
    // TLSCiphertext header: opaque_type(1) | version(2) | length(2)
    DInt32 ct_len = ((DInt32)buf[3] << 8) | buf[4];
    DInt32 total = DTLS13_REC_HDR_SIZE + ct_len;
    if (buf_len < total)
    {
        *need_more_out = total - buf_len;
        return false;
    }
    *record_len_out = total;
    *need_more_out = 0;
    return true;
}

DVoid DTLS13Rec::BuildNonce(const DByte iv[12], DUInt64 seq, DByte nonce[12])
{
    if (iv == NULL || nonce == NULL) return;
    // nonce = iv XOR (00000000 || seq_num_be8)
    for (DInt32 i = 0; i < 12; i++)
        nonce[i] = iv[i];
    // XOR seq into rightmost 8 bytes (BE)
    nonce[4] ^= (DByte)((seq >> 56) & 0xFF);
    nonce[5] ^= (DByte)((seq >> 48) & 0xFF);
    nonce[6] ^= (DByte)((seq >> 40) & 0xFF);
    nonce[7] ^= (DByte)((seq >> 32) & 0xFF);
    nonce[8] ^= (DByte)((seq >> 24) & 0xFF);
    nonce[9] ^= (DByte)((seq >> 16) & 0xFF);
    nonce[10] ^= (DByte)((seq >> 8) & 0xFF);
    nonce[11] ^= (DByte)(seq & 0xFF);
}

namespace
{

// inner_plaintext = content || content_type (1 byte) || padding(0)
// We use zero padding length here (TLS allows but we don't pad).
// AAD = TLSCiphertext header (5 bytes): opaque_type=23 | version=0x0303 | uint16 length
// length = ptLen + 1 (content_type byte) + 16 (tag)

static DBool encrypt_generic(DInt32 keyLen, const DByte* key, const DByte iv[12], DUInt64 seq, DByte content_type,
                             const DByte* plaintext, DInt32 ptLen, DByte* record_out, DInt32* recordLen_out)
{
    if (key == NULL || iv == NULL || record_out == NULL || recordLen_out == NULL || (ptLen > 0 && plaintext == NULL))
        return false;
    if (seq == 0xFFFFFFFFFFFFFFFFULL) return false;  // RFC 8446 §5.3: sequence number MUST NOT wrap
    if (keyLen != 16 && keyLen != 32) return false;
    if (ptLen < 0 || ptLen > 16384) return false;  // RFC 8446 max plaintext size

    DInt32 inner_len = ptLen + 1;    // content + type byte
    DInt32 ct_len = inner_len + 16;  // + AEAD tag
    DInt32 record_len = 5 + ct_len;

    // Build inner plaintext
    // 堆上临时 (ptLen 上面已限 ≤ 2^14). 2026-09 曾改成 16K 栈数组省掉每 record 一次 malloc, 但本函数跑在
    // DAsyncSSL 的协程里 (默认 64K 协程栈), 加密+解密两层 16K 帧直接把协程栈压穿 —— mac CI 撞 guard page
    // Bus error, Linux 只是碰巧没撞到. 大缓冲不能上协程栈; 零分配版要走 AEAD 原地加密 (见 Optimization.md).
    DByte* inner = (DByte*)DALLOC((DSizeT)inner_len);
    if (inner == NULL) return false;
    if (ptLen > 0) DStdLib::memcpy(inner, plaintext, (DSizeT)ptLen);
    inner[ptLen] = content_type;

    // Build TLSCiphertext header
    record_out[0] = DTLS13_CT_APPDATA;  // opaque_type = 23
    record_out[1] = 0x03;               // legacy_record_version = 0x0303
    record_out[2] = 0x03;
    record_out[3] = (DByte)((ct_len >> 8) & 0xFF);
    record_out[4] = (DByte)(ct_len & 0xFF);

    // Build nonce
    DByte nonce[12];
    DTLS13Rec::BuildNonce(iv, seq, nonce);

    // Encrypt
    DByte tag[16];
    if (keyLen == 16)
    {
        DAESGCM::Seal128(key, nonce, record_out, 5, inner, inner_len, record_out + 5, tag);
    }
    else
    {
        DAESGCM::Seal256(key, nonce, record_out, 5, inner, inner_len, record_out + 5, tag);
    }
    DStdLib::memcpy(record_out + 5 + inner_len, tag, 16);
    DSecureZero(nonce, sizeof(nonce));
    DSecureZero(tag, sizeof(tag));
    DSecureZero(inner, (DSizeT)inner_len);
    DFREE(inner);

    *recordLen_out = record_len;
    return true;
}

static inline DBool _IsValidTLS13ContentType(DByte ct)
{
    return ct == DTLS13_CT_ALERT || ct == DTLS13_CT_HANDSHAKE || ct == DTLS13_CT_APPDATA;
}

static DBool decrypt_generic(DInt32 keyLen, const DByte* key, const DByte iv[12], DUInt64 seq, const DByte* record,
                             DInt32 recLen, DByte* plaintext_out, DInt32* ptLen_out, DByte* content_type_out)
{
    if (key == NULL || iv == NULL || record == NULL || plaintext_out == NULL || ptLen_out == NULL ||
        content_type_out == NULL)
        return false;
    if (seq == 0xFFFFFFFFFFFFFFFFULL) return false;  // RFC 8446 §5.3: sequence number MUST NOT wrap
    if (keyLen != 16 && keyLen != 32) return false;
    if (recLen < 5 + 16 + 1) return false;

    // Parse header
    DByte opaque_type = record[0];
    if (opaque_type != DTLS13_CT_APPDATA) return false;
    // legacy_record_version is informational; skip strict check
    DInt32 ct_len = ((DInt32)record[3] << 8) | record[4];
    if (5 + ct_len != recLen) return false;
    if (ct_len < 17) return false;  // need at least 1 byte content + 16 tag

    DInt32 inner_len = ct_len - 16;
    // RFC 8446 §5.2: TLSCiphertext.length ≤ 2^14 + 256, 超了就是 record_overflow, 直接拒 (2026-09;
    // 之前没查, 按对端给的长度分配).
    if (ct_len > 16384 + 256) return false;

    DByte* inner = (DByte*)DALLOC((DSizeT)inner_len);  // 堆上: 协程栈 64K, 16K 数组会压穿 (见 encrypt 注释)
    if (inner == NULL) return false;

    // Build nonce
    DByte nonce[12];
    DTLS13Rec::BuildNonce(iv, seq, nonce);

    DByte tag[16];
    DStdLib::memcpy(tag, record + 5 + inner_len, 16);

    DBool ok;
    if (keyLen == 16)
    {
        ok = DAESGCM::Open128(key, nonce, record, 5, record + 5, inner_len, tag, inner);
    }
    else
    {
        ok = DAESGCM::Open256(key, nonce, record, 5, record + 5, inner_len, tag, inner);
    }
    DSecureZero(nonce, sizeof(nonce));
    DSecureZero(tag, sizeof(tag));
    DBool result = false;
    if (ok)
    {
        // Strip trailing zero padding to find ContentType byte
        DInt32 last = inner_len - 1;
        while (last >= 0 && inner[last] == 0)
            last--;
        if (last >= 0)
        {
            DByte ct = inner[last];
            // RFC 8446 §5.2: Plaintext MUST NOT exceed 2^14 bytes; §5.4 valid ContentType check.
            if (last <= 16384 && _IsValidTLS13ContentType(ct))
            {
                *content_type_out = ct;
                *ptLen_out = last;
                if (last > 0) DStdLib::memcpy(plaintext_out, inner, (DSizeT)last);
                result = true;
            }
        }
    }
    DSecureZero(inner, (DSizeT)inner_len);
    DFREE(inner);
    return result;
}

}  // namespace

DBool DTLS13Rec::Encrypt_AES128_GCM(const DByte key[16], const DByte iv[12], DUInt64 seq, DByte content_type,
                                    const DByte* plaintext, DInt32 ptLen, DByte* record_out, DInt32* recordLen_out)
{
    return encrypt_generic(16, key, iv, seq, content_type, plaintext, ptLen, record_out, recordLen_out);
}

DBool DTLS13Rec::Decrypt_AES128_GCM(const DByte key[16], const DByte iv[12], DUInt64 seq, const DByte* record,
                                    DInt32 recLen, DByte* plaintext_out, DInt32* ptLen_out, DByte* content_type_out)
{
    return decrypt_generic(16, key, iv, seq, record, recLen, plaintext_out, ptLen_out, content_type_out);
}

DBool DTLS13Rec::Encrypt_AES256_GCM(const DByte key[32], const DByte iv[12], DUInt64 seq, DByte content_type,
                                    const DByte* plaintext, DInt32 ptLen, DByte* record_out, DInt32* recordLen_out)
{
    return encrypt_generic(32, key, iv, seq, content_type, plaintext, ptLen, record_out, recordLen_out);
}

DBool DTLS13Rec::Decrypt_AES256_GCM(const DByte key[32], const DByte iv[12], DUInt64 seq, const DByte* record,
                                    DInt32 recLen, DByte* plaintext_out, DInt32* ptLen_out, DByte* content_type_out)
{
    return decrypt_generic(32, key, iv, seq, record, recLen, plaintext_out, ptLen_out, content_type_out);
}

// ============================================================================
// ChaCha20-Poly1305 record layer
// ============================================================================

DBool DTLS13Rec::Encrypt_ChaCha20_Poly1305(const DByte key[32], const DByte iv[12], DUInt64 seq, DByte content_type,
                                           const DByte* plaintext, DInt32 ptLen, DByte* record_out,
                                           DInt32* recordLen_out)
{
    if (key == NULL || iv == NULL || record_out == NULL || recordLen_out == NULL || (ptLen > 0 && plaintext == NULL))
        return false;
    if (seq == 0xFFFFFFFFFFFFFFFFULL) return false;  // RFC 8446 §5.3: sequence number MUST NOT wrap
    if (ptLen < 0 || ptLen > 16384) return false;

    DInt32 inner_len = ptLen + 1;
    DInt32 ct_len = inner_len + 16;
    DInt32 record_len = 5 + ct_len;

    // 堆上临时 (ptLen 上面已限 ≤ 2^14). 2026-09 曾改成 16K 栈数组省掉每 record 一次 malloc, 但本函数跑在
    // DAsyncSSL 的协程里 (默认 64K 协程栈), 加密+解密两层 16K 帧直接把协程栈压穿 —— mac CI 撞 guard page
    // Bus error, Linux 只是碰巧没撞到. 大缓冲不能上协程栈; 零分配版要走 AEAD 原地加密 (见 Optimization.md).
    DByte* inner = (DByte*)DALLOC((DSizeT)inner_len);
    if (inner == NULL) return false;
    if (ptLen > 0) DStdLib::memcpy(inner, plaintext, (DSizeT)ptLen);
    inner[ptLen] = content_type;

    record_out[0] = DTLS13_CT_APPDATA;
    record_out[1] = 0x03;
    record_out[2] = 0x03;
    record_out[3] = (DByte)((ct_len >> 8) & 0xFF);
    record_out[4] = (DByte)(ct_len & 0xFF);

    DByte nonce[12];
    DTLS13Rec::BuildNonce(iv, seq, nonce);

    DByte tag[16];
    DChaChaPoly::Seal(key, nonce, record_out, 5, inner, inner_len, record_out + 5, tag);
    DStdLib::memcpy(record_out + 5 + inner_len, tag, 16);
    DSecureZero(nonce, sizeof(nonce));
    DSecureZero(tag, sizeof(tag));
    DSecureZero(inner, (DSizeT)inner_len);
    DFREE(inner);

    *recordLen_out = record_len;
    return true;
}

DBool DTLS13Rec::Decrypt_ChaCha20_Poly1305(const DByte key[32], const DByte iv[12], DUInt64 seq, const DByte* record,
                                           DInt32 recLen, DByte* plaintext_out, DInt32* ptLen_out,
                                           DByte* content_type_out)
{
    if (key == NULL || iv == NULL || record == NULL || plaintext_out == NULL || ptLen_out == NULL ||
        content_type_out == NULL)
        return false;
    if (seq == 0xFFFFFFFFFFFFFFFFULL) return false;  // RFC 8446 §5.3: sequence number MUST NOT wrap
    if (recLen < 5 + 16 + 1) return false;

    DByte opaque_type = record[0];
    if (opaque_type != DTLS13_CT_APPDATA) return false;
    DInt32 ct_len = ((DInt32)record[3] << 8) | record[4];
    if (5 + ct_len != recLen) return false;
    if (ct_len < 17) return false;

    DInt32 inner_len = ct_len - 16;
    // RFC 8446 §5.2: TLSCiphertext.length ≤ 2^14 + 256, 超了就是 record_overflow, 直接拒 (2026-09;
    // 之前没查, 按对端给的长度分配).
    if (ct_len > 16384 + 256) return false;

    DByte* inner = (DByte*)DALLOC((DSizeT)inner_len);  // 堆上: 协程栈 64K, 16K 数组会压穿 (见 encrypt 注释)
    if (inner == NULL) return false;

    DByte nonce[12];
    DTLS13Rec::BuildNonce(iv, seq, nonce);

    DByte tag[16];
    DStdLib::memcpy(tag, record + 5 + inner_len, 16);

    DBool ok = DChaChaPoly::Open(key, nonce, record, 5, record + 5, inner_len, tag, inner);
    DSecureZero(nonce, sizeof(nonce));
    DSecureZero(tag, sizeof(tag));
    DBool result = false;
    if (ok)
    {
        // Strip trailing zero padding to find ContentType byte
        DInt32 last = inner_len - 1;
        while (last >= 0 && inner[last] == 0)
            last--;
        if (last >= 0)
        {
            DByte ct = inner[last];
            // RFC 8446 §5.2: Plaintext MUST NOT exceed 2^14 bytes; §5.4 valid ContentType check.
            if (last <= 16384 && _IsValidTLS13ContentType(ct))
            {
                *content_type_out = ct;
                *ptLen_out = last;
                if (last > 0) DStdLib::memcpy(plaintext_out, inner, (DSizeT)last);
                result = true;
            }
        }
    }
    DSecureZero(inner, (DSizeT)inner_len);
    DFREE(inner);
    return result;
}
