//
//  DRFC6979.h
//
//  RFC 6979 §3 — Deterministic Usage of the Digital Signature Algorithm (DSA
//  and ECDSA), plus §3.6 Hedged Deterministic Nonce Generation (additional_data).
//
//  Derives a per-signature nonce k in [1, q - 1] from (curveOrder q, privKey x,
//  msgHash h, optional personalization/entropy pers) using an inline midstate-
//  cached HMAC-DRBG without trailing wasted HMAC updates on accepted candidates:
//
//    octets = int2octets(x) || bits2octets(h) [|| pers]
//    K = 0x00 * hlen,  V = 0x01 * hlen
//    K = HMAC_K(V || 0x00 || octets);  V = HMAC_K(V)
//    K = HMAC_K(V || 0x01 || octets);  V = HMAC_K(V)
//    loop:
//        T = empty
//        while bitlen(T) < qlen:
//            V = HMAC_K(V);  T = T || V
//        k = bits2int(T)
//        if 1 <= k <= q - 1: return k
//        K = HMAC_K(V || 0x00);  V = HMAC_K(V)
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Crypt/DRBG/DHMACDRBG.h"

class DAPI DRFC6979
{
public:
    // Deterministic RFC 6979 §3.2 nonce derivation.
    //
    //   hashType:   DHMACDRBG::Hash_SHA256 / Hash_SHA384 / Hash_SHA512
    //   q:          canonical big-endian group order (q > 1, qlenBytes == ceil(bitlen(q)/8), <= 72)
    //   qlenBytes:  byte length of q (e.g. 32 for P-256/secp256k1, 48 for P-384, 66 for P-521)
    //   x, xLen:    big-endian private key scalar (1 <= x < q; leading bytes beyond qlenBytes must be 0x00)
    //   h, hLen:    message digest bytes (raw byte-aligned hash; bits2int truncates/shifts to qlen bits)
    //   k:          output buffer of qlenBytes big-endian bytes
    static DBool DeriveK(DInt32 hashType, const DByte* q, DInt32 qlenBytes, const DByte* x, DInt32 xLen, const DByte* h,
                         DInt32 hLen, DByte* k);

    // Hedged RFC 6979 §3.6 nonce derivation with caller-supplied additional_data (pers):
    //   Appends pers[0..persLen-1] after bits2octets(h) during internal_octet_string instantiation
    //   (protecting against differential fault attacks while preserving RFC 6979 determinism for fixed pers).
    //   When pers == NULL and persLen == 0, reduces identically to pure RFC 6979 §3.2 DeriveK.
    static DBool GenerateK_Hedged(DInt32 hashType, const DByte* q, DInt32 qlenBytes, const DByte* x, DInt32 xLen,
                                  const DByte* h, DInt32 hLen, const DByte* pers, DInt32 persLen, DByte* k);

    // CSPRNG-hedged RFC 6979 §3.6 convenience overload (draws 32 fresh OS CSPRNG bytes for pers).
    static DBool GenerateK_Hedged(DInt32 hashType, const DByte* q, DInt32 qlenBytes, const DByte* x, DInt32 xLen,
                                  const DByte* h, DInt32 hLen, DByte* k);

    // Modern DBuffer overloads
    static DBool DeriveK(DInt32 hashType, const DBuffer& q, const DBuffer& x, const DBuffer& h, DBuffer& outK);
    static DBool GenerateK_Hedged(DInt32 hashType, const DBuffer& q, const DBuffer& x, const DBuffer& h,
                                  const DBuffer& pers, DBuffer& outK);
    static DBool GenerateK_Hedged(DInt32 hashType, const DBuffer& q, const DBuffer& x, const DBuffer& h, DBuffer& outK);
};
