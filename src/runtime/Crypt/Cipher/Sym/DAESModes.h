//
//  DAESModes.h
//
//  AES standard block & feedback modes (NIST SP 800-38A + RFC 5652 PKCS#7):
//    - ECB, CBC, CFB-128, OFB for AES-128 / AES-192 / AES-256
//    - Constant-time PKCS#7 pad/unpad (zero Vaudenay padding-oracle timing leak)
//    - Streaming CFB-128 / OFB byte-offset (*ivOffset) overloads
//    - High-level DBuffer CBC+PKCS#7 helpers
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

class DAPI DAESModes
{
public:
    // =========================================================================
    // NIST SP 800-38A §6.3: CFB-128
    // iv[16] is updated on exit (including partial tail blocks). Supports in == out.
    // =========================================================================
    static DVoid CFB128_Encrypt128(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid CFB128_Decrypt128(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid CFB128_Encrypt192(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid CFB128_Decrypt192(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid CFB128_Encrypt256(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid CFB128_Decrypt256(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out);

    // Byte-granular streaming CFB-128 overloads (*ivOffset in 0..15, init to 0 before first chunk)
    static DVoid CFB128_Encrypt128(const DByte key[16], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                   DByte* out);
    static DVoid CFB128_Decrypt128(const DByte key[16], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                   DByte* out);
    static DVoid CFB128_Encrypt192(const DByte key[24], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                   DByte* out);
    static DVoid CFB128_Decrypt192(const DByte key[24], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                   DByte* out);
    static DVoid CFB128_Encrypt256(const DByte key[32], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                   DByte* out);
    static DVoid CFB128_Decrypt256(const DByte key[32], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                   DByte* out);

    // =========================================================================
    // NIST SP 800-38A §6.4: OFB (symmetric encrypt/decrypt)
    // =========================================================================
    static DVoid OFB_Encrypt128(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid OFB_Encrypt192(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid OFB_Encrypt256(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out);

    static DVoid OFB_Encrypt128(const DByte key[16], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                DByte* out);
    static DVoid OFB_Encrypt192(const DByte key[24], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                DByte* out);
    static DVoid OFB_Encrypt256(const DByte key[32], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                DByte* out);

    static DVoid OFB_Decrypt128(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
    {
        OFB_Encrypt128(key, iv, in, len, out);
    }
    static DVoid OFB_Decrypt192(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
    {
        OFB_Encrypt192(key, iv, in, len, out);
    }
    static DVoid OFB_Decrypt256(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
    {
        OFB_Encrypt256(key, iv, in, len, out);
    }

    static DVoid OFB_Decrypt128(const DByte key[16], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                DByte* out)
    {
        OFB_Encrypt128(key, iv, ivOffset, in, len, out);
    }
    static DVoid OFB_Decrypt192(const DByte key[24], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                DByte* out)
    {
        OFB_Encrypt192(key, iv, ivOffset, in, len, out);
    }
    static DVoid OFB_Decrypt256(const DByte key[32], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                DByte* out)
    {
        OFB_Encrypt256(key, iv, ivOffset, in, len, out);
    }

    // =========================================================================
    // NIST SP 800-38A §6.1: Electronic Codebook (ECB) mode (len % 16 == 0)
    // =========================================================================
    static DVoid ECB_Encrypt128(const DByte key[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid ECB_Decrypt128(const DByte key[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid ECB_Encrypt192(const DByte key[24], const DByte* in, DInt32 len, DByte* out);
    static DVoid ECB_Decrypt192(const DByte key[24], const DByte* in, DInt32 len, DByte* out);
    static DVoid ECB_Encrypt256(const DByte key[32], const DByte* in, DInt32 len, DByte* out);
    static DVoid ECB_Decrypt256(const DByte key[32], const DByte* in, DInt32 len, DByte* out);

    // =========================================================================
    // NIST SP 800-38A §6.2: Cipher Block Chaining (CBC) mode (len % 16 == 0)
    // =========================================================================
    static DVoid CBC_Encrypt128(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid CBC_Decrypt128(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid CBC_Encrypt192(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid CBC_Decrypt192(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid CBC_Encrypt256(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid CBC_Decrypt256(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out);

    // =========================================================================
    // Constant-time RFC 5652 §6.3 PKCS#7 Padding & CBC+PKCS#7 Helpers
    // =========================================================================
    static DBuffer PKCS7_Pad(const DByte* in, DInt32 len, DInt32 blockSize = 16);
    static DBuffer PKCS7_Pad(const DBuffer& in, DInt32 blockSize = 16);
    // Evaluates pad byte in [1..blockSize] and all trailing blockSize bytes in constant time.
    static DBool PKCS7_Unpad(const DByte* in, DInt32 len, DInt32* outUnpaddedLen, DInt32 blockSize = 16);
    static DBool PKCS7_Unpad(const DBuffer& in, DBuffer& out, DInt32 blockSize = 16);

    static DBuffer CBC_PKCS7_Encrypt128(const DBuffer& key, const DByte iv[16], const DBuffer& pt);
    static DBool CBC_PKCS7_Decrypt128(const DBuffer& key, const DByte iv[16], const DBuffer& ct, DBuffer& ptOut);
    static DBuffer CBC_PKCS7_Encrypt192(const DBuffer& key, const DByte iv[16], const DBuffer& pt);
    static DBool CBC_PKCS7_Decrypt192(const DBuffer& key, const DByte iv[16], const DBuffer& ct, DBuffer& ptOut);
    static DBuffer CBC_PKCS7_Encrypt256(const DBuffer& key, const DByte iv[16], const DBuffer& pt);
    static DBool CBC_PKCS7_Decrypt256(const DBuffer& key, const DByte iv[16], const DBuffer& ct, DBuffer& ptOut);
};
