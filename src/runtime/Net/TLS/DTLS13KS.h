//
//  DTLS13KS.h
//
//  TLS 1.3 Key Schedule (RFC 8446 §7.1) — derives all secrets from initial
//  PSK + (EC)DHE shared, plus the transcript hash chain.
//
//  Schedule (SHA-256 variant; SHA-384 analog supported separately):
//
//             0
//             |
//             v
//   PSK ->  HKDF-Extract = Early Secret
//             |
//             +-----> Derive-Secret(., "ext binder", "")
//             +-----> Derive-Secret(., "c e traffic", ClientHello)
//             +-----> Derive-Secret(., "e exp master", ClientHello)
//             v
//       Derive-Secret(., "derived", "")
//             |
//             v
//   (EC)DHE -> HKDF-Extract = Handshake Secret
//             |
//             +-----> Derive-Secret(., "c hs traffic", CH..SH)
//             +-----> Derive-Secret(., "s hs traffic", CH..SH)
//             v
//       Derive-Secret(., "derived", "")
//             |
//             v
//   0 -> HKDF-Extract = Master Secret
//             |
//             +-----> Derive-Secret(., "c ap traffic", CH..ServerFinished)
//             +-----> Derive-Secret(., "s ap traffic", CH..ServerFinished)
//             +-----> Derive-Secret(., "exp master", CH..ServerFinished)
//             +-----> Derive-Secret(., "res master", CH..ClientFinished)
//
//  Per traffic secret, derive write-key + write-iv + finished key:
//      key      = HKDF-Expand-Label(secret, "key", "", key_length)
//      iv       = HKDF-Expand-Label(secret, "iv",  "", iv_length)
//      finished = HKDF-Expand-Label(secret, "finished", "", hash_length)
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

#define DTLS13_HASH_SHA256 0
#define DTLS13_HASH_SHA384 1
#define DTLS13_IV_LEN 12  // AEAD nonce length

class DAPI DTLS13KS
{
public:
    // ---- Derive-Secret(secret, label, transcript_hash) ----
    static DBool DeriveSecret_SHA256(const DByte secret[32], DCStr label, const DByte* tHash, DInt32 tHashLen,
                                     DByte out[32]);
    static DBool DeriveSecret_SHA384(const DByte secret[48], DCStr label, const DByte* tHash, DInt32 tHashLen,
                                     DByte out[48]);

    // ---- Stage transitions ----
    static DVoid EarlySecret_SHA256(const DByte* psk, DInt32 pskLen, DByte early[32]);
    static DVoid EarlySecret_SHA384(const DByte* psk, DInt32 pskLen, DByte early[48]);

    static DVoid HandshakeSecret_SHA256(const DByte early[32], const DByte* dhe, DInt32 dheLen, DByte hs[32]);
    static DVoid HandshakeSecret_SHA384(const DByte early[48], const DByte* dhe, DInt32 dheLen, DByte hs[48]);

    static DVoid MasterSecret_SHA256(const DByte hs[32], DByte ms[32]);
    static DVoid MasterSecret_SHA384(const DByte hs[48], DByte ms[48]);

    // ---- Per-traffic-secret key/iv/finished ----
    static DBool TrafficKeyIV_SHA256(const DByte secret[32], DInt32 keyLen, DByte* key, DByte iv[12]);
    static DBool TrafficKeyIV_SHA384(const DByte secret[48], DInt32 keyLen, DByte* key, DByte iv[12]);

    static DBool FinishedKey_SHA256(const DByte secret[32], DByte fk[32]);
    static DBool FinishedKey_SHA384(const DByte secret[48], DByte fk[48]);

    // ---- PR-25: traffic secret rotation (RFC 8446 §7.2) ----
    //
    // After a key_update the next-generation application traffic secret is:
    //   N+1 = HKDF-Expand-Label(N, "traffic upd", "", Hash.length)
    //
    // Caller then re-derives key/iv via TrafficKeyIV_SHA256/384 from the
    // new secret and resets the per-key sequence number to 0.
    static DBool TrafficSecretUpdate_SHA256(const DByte secret_n[32], DByte secret_n1[32]);
    static DBool TrafficSecretUpdate_SHA384(const DByte secret_n[48], DByte secret_n1[48]);

    // ---- Net 5 batch helper: 同 secret 一次性 derive 多个 key/iv ----
    //
    // TLS 1.3 handshake 内同 traffic_secret 反复调 HKDF-ExpandLabel ("key",
    // "iv", "finished" 等). 每次 ExpandLabel → 新建 HMAC ctx, 重复 K' 派
    // 生 + ipad compress + opad XOR. 批量 API 复用同 secret 的 HMAC 状态
    // 跨多 label, 类似 DHKDF::Expand 内部已做的迭代复用, 但跨多 (label,
    // out) 对.
    //
    // 用法:
    //   const char* labels[] = {"key", "iv", "finished"};
    //   DByte* outs[] = {key, iv, fin};
    //   DInt32 lens[] = {16, 12, 32};
    //   DTLS13KS::BatchExpandLabel_SHA256(secret, NULL, 0, labels, outs, lens, 3);
    //
    // 返 true 全成功. 任一失败返 false (部分 output 可能已写).
    static DBool BatchExpandLabel_SHA256(const DByte secret[32], const DByte* context, DInt32 contextLen,
                                         const DCStr* labels, DByte* const* outs, const DInt32* outLens, DInt32 count);

private:
    D_DISALLOW_ALL_DEFAULT(DTLS13KS);
};
