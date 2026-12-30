//
//  DHKDF.h
//
//  HKDF (RFC 5869) & TLS 1.3 Key Schedule Helpers (RFC 8446 §7.1).
//  Supports HMAC-SHA-256, HMAC-SHA-384, HMAC-SHA-512, and legacy HMAC-SHA-1:
//    - Zero-heap-allocation streaming Expand & ExpandLabel with precomputed
//      HMAC dual-midstates (ipad/opad)
//    - Safe in-place buffer aliasing (okm overlapping prk / salt / ikm / info)
//    - Strict fail-closed validation on negative lengths and (NULL, len > 0)
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Crypt/MAC/DHMAC.h"
#include "Base/DBuffer.h"

#define HKDF_SHA1_PRK_LEN HMAC_SHA1_LEN              // 20 bytes (legacy)
#define HKDF_SHA1_MAX_OKM (255 * HMAC_SHA1_LEN)      // 5100 bytes
#define HKDF_SHA256_PRK_LEN HMAC_SHA256_LEN          // 32 bytes
#define HKDF_SHA256_MAX_OKM (255 * HMAC_SHA256_LEN)  // 8160 bytes
#define HKDF_SHA384_PRK_LEN HMAC_SHA384_LEN          // 48 bytes
#define HKDF_SHA384_MAX_OKM (255 * HMAC_SHA384_LEN)  // 12240 bytes
#define HKDF_SHA512_PRK_LEN HMAC_SHA512_LEN          // 64 bytes
#define HKDF_SHA512_MAX_OKM (255 * HMAC_SHA512_LEN)  // 16320 bytes

class DAPI DHKDF
{
public:
    // ---------------- SHA-256 (RFC 5869 / RFC 8446) ----------------
    static DVoid Extract_SHA256(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                DByte prk[HKDF_SHA256_PRK_LEN]);
    static DBool TryExtract_SHA256(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                   DByte prk[HKDF_SHA256_PRK_LEN]);

    static DInt32 Expand_SHA256(const DByte prk[HKDF_SHA256_PRK_LEN], const DByte* info, DInt32 infoLen, DByte* okm,
                                DInt32 okmLen);

    static DInt32 ExtractAndExpand_SHA256(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                          const DByte* info, DInt32 infoLen, DByte* okm, DInt32 okmLen);

    // DBool-returning one-shot Extract+Expand helper
    static DBool Derive256(const DByte* ikm, DInt32 ikmLen, const DByte* salt, DInt32 saltLen, const DByte* info,
                           DInt32 infoLen, DByte* okm, DInt32 okmLen);

    // RFC 8446 §7.1 TLS 1.3 HKDF-Expand-Label (zero heap allocation)
    static DInt32 ExpandLabel_SHA256(const DByte secret[HKDF_SHA256_PRK_LEN], DCStr label, const DByte* context,
                                     DInt32 contextLen, DByte* out, DInt32 outLen);

    // ---------------- SHA-384 ----------------
    static DVoid Extract_SHA384(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                DByte prk[HKDF_SHA384_PRK_LEN]);
    static DBool TryExtract_SHA384(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                   DByte prk[HKDF_SHA384_PRK_LEN]);
    static DInt32 Expand_SHA384(const DByte prk[HKDF_SHA384_PRK_LEN], const DByte* info, DInt32 infoLen, DByte* okm,
                                DInt32 okmLen);
    static DInt32 ExtractAndExpand_SHA384(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                          const DByte* info, DInt32 infoLen, DByte* okm, DInt32 okmLen);
    static DBool Derive384(const DByte* ikm, DInt32 ikmLen, const DByte* salt, DInt32 saltLen, const DByte* info,
                           DInt32 infoLen, DByte* okm, DInt32 okmLen);

    // ---------------- SHA-512 ----------------
    static DVoid Extract_SHA512(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                DByte prk[HKDF_SHA512_PRK_LEN]);
    static DBool TryExtract_SHA512(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                   DByte prk[HKDF_SHA512_PRK_LEN]);
    static DInt32 Expand_SHA512(const DByte prk[HKDF_SHA512_PRK_LEN], const DByte* info, DInt32 infoLen, DByte* okm,
                                DInt32 okmLen);
    static DInt32 ExtractAndExpand_SHA512(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                          const DByte* info, DInt32 infoLen, DByte* okm, DInt32 okmLen);
    static DBool Derive512(const DByte* ikm, DInt32 ikmLen, const DByte* salt, DInt32 saltLen, const DByte* info,
                           DInt32 infoLen, DByte* okm, DInt32 okmLen);

    // ---------------- TLS 1.3 SHA-384 / SHA-512 Expand-Label & Derive-Secret ----------------
    static DInt32 ExpandLabel_SHA384(const DByte secret[HKDF_SHA384_PRK_LEN], DCStr label, const DByte* context,
                                     DInt32 contextLen, DByte* out, DInt32 outLen);
    static DInt32 ExpandLabel_SHA512(const DByte secret[HKDF_SHA512_PRK_LEN], DCStr label, const DByte* context,
                                     DInt32 contextLen, DByte* out, DInt32 outLen);

    static DInt32 DeriveSecret_SHA256(const DByte secret[HKDF_SHA256_PRK_LEN], DCStr label, const DByte* messages,
                                      DInt32 msgsLen, DByte out[HKDF_SHA256_PRK_LEN]);
    static DInt32 DeriveSecret_SHA384(const DByte secret[HKDF_SHA384_PRK_LEN], DCStr label, const DByte* messages,
                                      DInt32 msgsLen, DByte out[HKDF_SHA384_PRK_LEN]);
    static DInt32 DeriveSecret_SHA512(const DByte secret[HKDF_SHA512_PRK_LEN], DCStr label, const DByte* messages,
                                      DInt32 msgsLen, DByte out[HKDF_SHA512_PRK_LEN]);

    // ---------------- Legacy HKDF-SHA-1 ----------------
    static DVoid Extract_SHA1(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                              DByte prk[HKDF_SHA1_PRK_LEN]);
    static DBool TryExtract_SHA1(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                 DByte prk[HKDF_SHA1_PRK_LEN]);
    static DInt32 Expand_SHA1(const DByte prk[HKDF_SHA1_PRK_LEN], const DByte* info, DInt32 infoLen, DByte* okm,
                              DInt32 okmLen);
    static DInt32 ExtractAndExpand_SHA1(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                        const DByte* info, DInt32 infoLen, DByte* okm, DInt32 okmLen);

    // ---------------- Modern DBuffer Helpers & Verification ----------------
    static DBuffer Extract_SHA256(const DBuffer& salt, const DBuffer& ikm);
    static DBuffer Expand_SHA256(const DBuffer& prk, const DBuffer& info, DInt32 okmLen);
    static DBuffer ExtractAndExpand_SHA256(const DBuffer& salt, const DBuffer& ikm, const DBuffer& info, DInt32 okmLen);
    static DBuffer Derive256(const DBuffer& ikm, const DBuffer& salt, const DBuffer& info, DInt32 okmLen);
    static DBuffer ExpandLabel_SHA256(const DBuffer& secret, DCStr label, const DBuffer& context, DInt32 outLen);
    static DBuffer DeriveSecret_SHA256(const DBuffer& secret, DCStr label, const DBuffer& messages);

    static DBuffer Extract_SHA384(const DBuffer& salt, const DBuffer& ikm);
    static DBuffer Expand_SHA384(const DBuffer& prk, const DBuffer& info, DInt32 okmLen);
    static DBuffer ExtractAndExpand_SHA384(const DBuffer& salt, const DBuffer& ikm, const DBuffer& info, DInt32 okmLen);
    static DBuffer Derive384(const DBuffer& ikm, const DBuffer& salt, const DBuffer& info, DInt32 okmLen);
    static DBuffer ExpandLabel_SHA384(const DBuffer& secret, DCStr label, const DBuffer& context, DInt32 outLen);
    static DBuffer DeriveSecret_SHA384(const DBuffer& secret, DCStr label, const DBuffer& messages);

    static DBuffer Extract_SHA512(const DBuffer& salt, const DBuffer& ikm);
    static DBuffer Expand_SHA512(const DBuffer& prk, const DBuffer& info, DInt32 okmLen);
    static DBuffer ExtractAndExpand_SHA512(const DBuffer& salt, const DBuffer& ikm, const DBuffer& info, DInt32 okmLen);
    static DBuffer Derive512(const DBuffer& ikm, const DBuffer& salt, const DBuffer& info, DInt32 okmLen);
    static DBuffer ExpandLabel_SHA512(const DBuffer& secret, DCStr label, const DBuffer& context, DInt32 outLen);
    static DBuffer DeriveSecret_SHA512(const DBuffer& secret, DCStr label, const DBuffer& messages);

    static DBool Verify(const DByte* okm, const DByte* expected, DInt32 len) noexcept;
    static DBool Verify(const DBuffer& okm, const DBuffer& expected) noexcept;
};
