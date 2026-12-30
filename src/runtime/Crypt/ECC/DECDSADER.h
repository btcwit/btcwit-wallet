//
//  DECDSADER.h
//
//  Strict ASN.1 X.690 DER encoder / decoder for ECDSA-Sig-Value:
//    ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
//
//  Supports P-256 / secp256k1 / SM2 (32B scalars), P-384 (48B scalars),
//  P-521 (66B scalars, 0x81 long-form SEQUENCE length), and arbitrary
//  scalar widths in [1, 124]. Strictly rejects r == 0, s == 0, negative
//  integers, non-minimal lengths/encodings, indefinite lengths, and trailing bytes.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

#define DECDSA_DER_MAX(intLen) (3 + 2 * (3 + (intLen)))
#define DECDSA_DER_MAX_P256 72
#define DECDSA_DER_MAX_P384 104
#define DECDSA_DER_MAX_P521 141

class DAPI DECDSADER
{
public:
    // Encode two `intLen`-byte big-endian positive integers (r > 0, s > 0) into strict DER.
    // Returns DER byte length (> 0) on success, or 0 on invalid arguments / zero r or s.
    static DInt32 Encode(const DByte* r, const DByte* s, DInt32 intLen, DByte* out);

    // Encode concatenated raw (r[scalarLen] || s[scalarLen]) into DER.
    static DInt32 EncodeRaw(const DByte* raw, DInt32 scalarLen, DByte* out);

    // Curve-width convenience encoders:
    //   - Encode64:         P-256 / secp256k1 / SM2 (32B + 32B = 64B raw -> <= 72B DER)
    //   - Encode48/Encode96: P-384 (48B + 48B = 96B raw -> <= 104B DER)
    //   - Encode66/Encode132: P-521 (66B + 66B = 132B raw -> <= 141B DER)
    static DInt32 Encode64(const DByte raw[64], DByte out[DECDSA_DER_MAX_P256]);
    static DInt32 Encode48(const DByte raw[96], DByte out[DECDSA_DER_MAX_P384]);
    static DInt32 Encode96(const DByte raw[96], DByte out[DECDSA_DER_MAX_P384]);
    static DInt32 Encode66(const DByte raw[132], DByte out[DECDSA_DER_MAX_P521]);
    static DInt32 Encode132(const DByte raw[132], DByte out[DECDSA_DER_MAX_P521]);

    // Decode strict X.690 DER into two `intLen`-byte big-endian integers (r > 0, s > 0).
    static DBool Decode(const DByte* der, DInt32 derLen, DByte* r, DByte* s, DInt32 intLen);

    // Decode strict DER into concatenated raw (r[scalarLen] || s[scalarLen]).
    static DBool DecodeRaw(const DByte* der, DInt32 derLen, DInt32 scalarLen, DByte* rawOut);

    // Curve-width convenience decoders:
    static DBool Decode64(const DByte* der, DInt32 derLen, DByte raw[64]);
    static DBool Decode48(const DByte* der, DInt32 derLen, DByte raw[96]);
    static DBool Decode96(const DByte* der, DInt32 derLen, DByte raw[96]);
    static DBool Decode66(const DByte* der, DInt32 derLen, DByte raw[132]);
    static DBool Decode132(const DByte* der, DInt32 derLen, DByte raw[132]);

    // Modern DBuffer Overloads
    static DBuffer Encode(const DBuffer& rawSig, DInt32 scalarLen);
    static DBuffer Decode(const DBuffer& der, DInt32 scalarLen);
};
