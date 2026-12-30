//
//  DASymCrypt.h
//
//  Created by BTCWit Contributors on 20/05/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Math/BigNum/DBigNumHD.h"

class DAPI DRSAKey
{
public:
    DBigNumHD modulus;
    DBigNumHD exponent;

    DVoid Clear()
    {
        modulus.Free();
        exponent.Free();
    }
};

class DAPI DRSAKeyScope
{
public:
    explicit DRSAKeyScope(DRSAKey* key) : m_key(key) {}
    ~DRSAKeyScope()
    {
        if (m_key) m_key->Clear();
    }

private:
    DRSAKey* m_key;

    D_DISALLOW_COPY_AND_ASSIGN(DRSAKeyScope)
};

// T2.2: RSA private key in CRT (Chinese Remainder Theorem) form. Speeds up
// the private-key operation (decrypt / sign) ~4× over the naive
//   m = c^d mod n
// path by exploiting n = p*q. The two half-sized exponentiations
//   m1 = c^dp mod p     (where dp = d mod (p-1))
//   m2 = c^dq mod q     (where dq = d mod (q-1))
// each cost ~1/8 of c^d mod n (ModPow is O(n³) in operand width and CRT
// halves both modulus and exponent → 1/2³ = 1/8), so 2 of them is ~1/4.
//
// Recombination via Garner's formula:
//   h = qInv * (m1 - m2)  mod p,    where qInv = q⁻¹ mod p
//   m = m2 + h * q
//
// Standard form for X.509 / PKCS#1 v2.2 §A.1.2 RSAPrivateKey ASN.1.
class DAPI DRSAPrivateKeyCRT
{
public:
    DBigNumHD p;        // first prime
    DBigNumHD q;        // second prime (n = p*q)
    DBigNumHD dp;       // d mod (p-1)
    DBigNumHD dq;       // d mod (q-1)
    DBigNumHD qInv;     // q⁻¹ mod p
    DBigNumHD modulus;  // n = p*q (kept for output-length sizing)
    // T2.3: public exponent kept here so rsa_private_op_crt can apply
    // multiplicative blinding (Kocher 1996 anti-timing). Without it, the
    // ModPow timing leaks bit pattern of d via cache footprint; blinding
    // re-randomizes the operand each call so attacker sees noise.
    DBigNumHD e;

    DVoid Clear()
    {
        p.Free();
        q.Free();
        dp.Free();
        dq.Free();
        qInv.Free();
        modulus.Free();
        e.Free();
    }
};

using DRSACRTKey = DRSAPrivateKeyCRT;

class DAPI DRSAPrivateKeyCRTScope
{
public:
    explicit DRSAPrivateKeyCRTScope(DRSAPrivateKeyCRT* key) : m_key(key) {}
    ~DRSAPrivateKeyCRTScope()
    {
        if (m_key) m_key->Clear();
    }

private:
    DRSAPrivateKeyCRT* m_key;

    D_DISALLOW_COPY_AND_ASSIGN(DRSAPrivateKeyCRTScope)
};

class DAPI DDHKey
{
public:
    DBigNumHD p;
    DBigNumHD g;
    DBigNumHD Y;  // Ys for server or Yc for client

    DVoid Clear()
    {
        p.Free();
        g.Free();
        Y.Free();
    }
};

class DAPI DASymCrypt
{
public:
    //RSA
    static DInt32 rsa_encrypt(DByte* input, DUInt32 len, DByte** output, DRSAKey& public_key);
    static DInt32 rsa_decrypt(DByte* input, DUInt32 len, DByte** output, DRSAKey& private_key);
    static DInt32 rsa_decrypt_crt(DByte* input, DUInt32 len, DByte** output, const DRSAPrivateKeyCRT& private_key);

    // Marvin-proof Implicit Rejection PKCS#1 v1.5 decryption (RFC 8017 / Kario draft-irtf-cfrg-rsa-guidance):
    // Always fills out[0..expectedOutLen-1] in constant time (selecting real plaintext iff PKCS#1 v1.5 padding
    // is valid and message length == expectedOutLen, otherwise deterministic HMAC-SHA256 pseudorandom fallback).
    static DBool rsa_decrypt_implicit_reject(const DByte* input, DUInt32 len, DByte* out, DUInt32 expectedOutLen,
                                             DRSAKey& private_key);
    static DBool rsa_decrypt_crt_implicit_reject(const DByte* input, DUInt32 len, DByte* out, DUInt32 expectedOutLen,
                                                 const DRSAPrivateKeyCRT& private_key);

    //RSA Digital Sign & Verify (Legacy raw Type-01 block primitive; prefer DRSAPSS / DRSAPKCS1 for signatures)
    static DInt32 rsa_sign(DByte* input, DUInt32 len, DByte** output, DRSAKey& private_key);
    static DInt32 rsa_sign_crt(DByte* input, DUInt32 len, DByte** output, const DRSAPrivateKeyCRT& private_key);
    static DInt32 rsa_verify(DByte* sig, DUInt32 sig_len, DByte** output, DRSAKey& public_key);

    // Modern DBuffer Overloads
    static DBuffer RSA_Encrypt(const DBuffer& input, DRSAKey& public_key);
    static DBuffer RSA_Decrypt(const DBuffer& input, DRSAKey& private_key);
    static DBuffer RSA_Decrypt(const DBuffer& input, const DRSAPrivateKeyCRT& private_key);
    static DBuffer RSA_DecryptImplicitReject(const DBuffer& input, DUInt32 expectedOutLen, DRSAKey& private_key);
    static DBuffer RSA_DecryptImplicitReject(const DBuffer& input, DUInt32 expectedOutLen,
                                             const DRSAPrivateKeyCRT& private_key);
    static DBuffer RSA_Sign(const DBuffer& input, DRSAKey& private_key);
    static DBuffer RSA_Sign(const DBuffer& input, const DRSAPrivateKeyCRT& private_key);
    static DBuffer RSA_Verify(const DBuffer& sig, DRSAKey& public_key);

    // T2.2: CRT-accelerated single-block private-key operation. Computes
    // m = c^d mod n where n = p*q via Garner's formula on (p, q, dp, dq,
    // qInv). c and m are big-endian byte buffers of length n_byte =
    // ceil(bits(n)/8). Returns true on success.
    //
    // Caller is responsible for padding (PKCS#1 v1.5, OAEP, PSS) — this
    // function performs only the raw RSA private op. Suitable as the
    // underlying primitive for rsa_decrypt / rsa_sign / RSA-PSS-Sign /
    // RSA-OAEP-Decrypt.
    static DBool rsa_private_op_crt(const DByte* c, DInt32 cLen, DByte* m, DInt32 mLen, const DRSAPrivateKeyCRT& key);

    // T2.2/T2.3: derive CRT key components from p, q, d, e. Caller supplies
    // the primes and private exponent (typically loaded from PKCS#1 ASN.1
    // or computed via rsa_keypair_from_primes). Computes dp, dq, qInv and
    // fills out crtKey. Public e is stored for multiplicative blinding in
    // rsa_private_op_crt. Returns true on success.
    static DBool crt_from_pq_d(const DBigNumHD& p, const DBigNumHD& q, const DBigNumHD& d, const DBigNumHD& e,
                               DRSAPrivateKeyCRT& crtKey);

    // PR-50补漏: Build a complete RSA keypair from two primes p, q + public exponent e.
    // Computes:
    //   N = p * q
    //   phi = (p-1)(q-1)
    //   D = E^-1 mod phi
    // The caller is responsible for picking p, q as actual primes — typically
    // generated externally (openssl genrsa) and supplied as N's prime factors.
    // Used to upgrade test vectors / load private keys for use w/ DRSAPSS,
    // DRSAPKCS1, DRSAOAEP without re-generating keys at runtime.
    //
    //   p, q:       prime factors (loaded into DBigNumHD via Load)
    //   e_value:    public exponent (typically 65537)
    //   pubKey, privKey:  output keys; pubKey.modulus = N, pubKey.exponent = E,
    //                      privKey.modulus = N, privKey.exponent = D
    // Returns true on success; false if e is not coprime to phi (no inverse exists).
    static DBool rsa_keypair_from_primes(DBigNumHD& p, DBigNumHD& q, DUInt32 e_value, DRSAKey& pubKey,
                                         DRSAKey& privKey);

    // FIPS 186-5 end-to-end RSA keypair generation:
    // Generates top-2-bit probable primes p, q with |p - q| > 2^(bits/2 - 100), gcd(e, p-1) = gcd(e, q-1) = 1,
    // Carmichael lambda(n) = lcm(p-1, q-1), d > 2^(bits/2), and optional CRT parameters (dp, dq, qInv, e).
    static DBool GenerateRSAKeyPair(DInt32 bits, DRSAKey& outPub, DRSAKey& outPriv, DRSAPrivateKeyCRT* outCRT = NULL,
                                    DUInt32 e_value = 65537);

    //DH Key Exchange
    static DVoid dh_agree(DBigNumHD& p, DBigNumHD& g, DBigNumHD& random_aorb, DBigNumHD& Y);
    static DVoid dh_finalize(DBigNumHD& p, DBigNumHD& Y, DBigNumHD& random_aorb, DBigNumHD& Z);  //Using Z as the key

    // Modern DBuffer Overloads for DH
    static DBuffer DH_Agree(const DBuffer& p, const DBuffer& g, const DBuffer& privKey);
    static DBuffer DH_Finalize(const DBuffer& p, const DBuffer& peerPub, const DBuffer& privKey);
};
