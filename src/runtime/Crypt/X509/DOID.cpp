//
//  DOID.cpp
//

#include "DOID.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DNew.h"

namespace
{

// ---- Digest & Classical Signature OIDs ----
static const DByte oid_md2[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x02 };
static const DByte oid_md5[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05 };
static const DByte oid_sha1[] = { 0x2B, 0x0E, 0x03, 0x02, 0x1A };
static const DByte oid_sha256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
static const DByte oid_sha384[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
static const DByte oid_sha512[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };
static const DByte oid_sha224[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04 };
static const DByte oid_sha3_256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08 };
static const DByte oid_sha3_384[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09 };
static const DByte oid_sha3_512[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A };

static const DByte oid_rsa[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
static const DByte oid_sha1_rsa[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05 };
static const DByte oid_rsaes_oaep[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x07 };
static const DByte oid_mgf1[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08 };
static const DByte oid_rsassa_pss[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
static const DByte oid_sha256_rsa[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };
static const DByte oid_sha384_rsa[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C };
static const DByte oid_sha512_rsa[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D };

// ---- ECC & SafeCurves OIDs (RFC 5480 / RFC 8410) ----
static const DByte oid_ec_pubkey[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
static const DByte oid_prime256v1[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
static const DByte oid_secp256k1[] = { 0x2B, 0x81, 0x04, 0x00, 0x0A };
static const DByte oid_secp384r1[] = { 0x2B, 0x81, 0x04, 0x00, 0x22 };
static const DByte oid_secp521r1[] = { 0x2B, 0x81, 0x04, 0x00, 0x23 };
static const DByte oid_ecdsa_sha256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
static const DByte oid_ecdsa_sha384[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
static const DByte oid_ecdsa_sha512[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04 };
static const DByte oid_x25519[] = { 0x2B, 0x65, 0x6E };
static const DByte oid_x448[] = { 0x2B, 0x65, 0x6F };
static const DByte oid_ed25519[] = { 0x2B, 0x65, 0x70 };
static const DByte oid_ed448[] = { 0x2B, 0x65, 0x71 };

// ---- NIST CSOR PQC OIDs (FIPS 203 / 204 / 205) ----
static const DByte oid_mldsa44[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11 };
static const DByte oid_mldsa65[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
static const DByte oid_mldsa87[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13 };
static const DByte oid_slhdsa_shake_128s[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1A };
static const DByte oid_slhdsa_shake_128f[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1B };
static const DByte oid_slhdsa_shake_192s[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1C };
static const DByte oid_slhdsa_shake_192f[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1D };
static const DByte oid_slhdsa_shake_256s[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1E };
static const DByte oid_slhdsa_shake_256f[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1F };
static const DByte oid_mlkem512[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01 };
static const DByte oid_mlkem768[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02 };
static const DByte oid_mlkem1024[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03 };

static const DOIDName oid_algo_names[] = { { oid_md2, 8, "MD2" },
                                           { oid_md5, 8, "MD5" },
                                           { oid_sha1, 5, "SHA1" },
                                           { oid_sha256, 9, "SHA256" },
                                           { oid_sha384, 9, "SHA384" },
                                           { oid_sha512, 9, "SHA512" },
                                           { oid_sha224, 9, "SHA224" },
                                           { oid_sha3_256, 9, "SHA3-256" },
                                           { oid_sha3_384, 9, "SHA3-384" },
                                           { oid_sha3_512, 9, "SHA3-512" },
                                           { oid_rsa, 9, "RSA" },
                                           { oid_sha1_rsa, 9, "SHA1+RSA" },
                                           { oid_rsaes_oaep, 9, "RSAES-OAEP" },
                                           { oid_mgf1, 9, "MGF1" },
                                           { oid_rsassa_pss, 9, "RSASSA-PSS" },
                                           { oid_sha256_rsa, 9, "SHA256+RSA" },
                                           { oid_sha384_rsa, 9, "SHA384+RSA" },
                                           { oid_sha512_rsa, 9, "SHA512+RSA" },
                                           { oid_ec_pubkey, 7, "id-ecPublicKey" },
                                           { oid_prime256v1, 8, "prime256v1" },
                                           { oid_secp256k1, 5, "secp256k1" },
                                           { oid_secp384r1, 5, "secp384r1" },
                                           { oid_secp521r1, 5, "secp521r1" },
                                           { oid_ecdsa_sha256, 8, "ecdsa-with-SHA256" },
                                           { oid_ecdsa_sha384, 8, "ecdsa-with-SHA384" },
                                           { oid_ecdsa_sha512, 8, "ecdsa-with-SHA512" },
                                           { oid_x25519, 3, "X25519" },
                                           { oid_x448, 3, "X448" },
                                           { oid_ed25519, 3, "Ed25519" },
                                           { oid_ed448, 3, "Ed448" },
                                           { oid_mldsa44, 9, "ML-DSA-44" },
                                           { oid_mldsa65, 9, "ML-DSA-65" },
                                           { oid_mldsa87, 9, "ML-DSA-87" },
                                           { oid_slhdsa_shake_128s, 9, "SLH-DSA-SHAKE-128s" },
                                           { oid_slhdsa_shake_128f, 9, "SLH-DSA-SHAKE-128f" },
                                           { oid_slhdsa_shake_192s, 9, "SLH-DSA-SHAKE-192s" },
                                           { oid_slhdsa_shake_192f, 9, "SLH-DSA-SHAKE-192f" },
                                           { oid_slhdsa_shake_256s, 9, "SLH-DSA-SHAKE-256s" },
                                           { oid_slhdsa_shake_256f, 9, "SLH-DSA-SHAKE-256f" },
                                           { oid_mlkem512, 9, "ML-KEM-512" },
                                           { oid_mlkem768, 9, "ML-KEM-768" },
                                           { oid_mlkem1024, 9, "ML-KEM-1024" },
                                           { NULL, 0, NULL } };

// ---- X.500 Distinguished Name Attribute OIDs ----
static const DByte oid_common[] = { 0x55, 0x04, 0x03 };
static const DByte oid_surname[] = { 0x55, 0x04, 0x04 };
static const DByte oid_serial[] = { 0x55, 0x04, 0x05 };
static const DByte oid_country[] = { 0x55, 0x04, 0x06 };
static const DByte oid_city[] = { 0x55, 0x04, 0x07 };
static const DByte oid_province[] = { 0x55, 0x04, 0x08 };
static const DByte oid_org[] = { 0x55, 0x04, 0x0A };
static const DByte oid_org_unit[] = { 0x55, 0x04, 0x0B };
static const DByte oid_given_name[] = { 0x55, 0x04, 0x2A };
static const DByte oid_email[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01 };
static const DByte oid_domain_comp[] = { 0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x19 };

static const DOIDName oid_short_names[] = { { oid_country, 3, "Country Name" },
                                            { oid_province, 3, "Province Name" },
                                            { oid_city, 3, "City Name" },
                                            { oid_org, 3, "Organization Name" },
                                            { oid_org_unit, 3, "Organizational Unit Name" },
                                            { oid_common, 3, "Common Name" },
                                            { oid_serial, 3, "Serial Number" },
                                            { oid_surname, 3, "Surname" },
                                            { oid_given_name, 3, "Given Name" },
                                            { oid_domain_comp, 10, "Domain Component" },
                                            { oid_email, 9, "Email Address(Deprecated)" },
                                            { NULL, 0, NULL } };

// ---- X.509v3 Extensions, PKCS#9 Attributes, and Extended Key Usage OIDs ----
static const DByte oid_ex_subject[] = { 0x55, 0x1D, 0x0E };                                      // 2.5.29.14
static const DByte oid_ex_key[] = { 0x55, 0x1D, 0x0F };                                          // 2.5.29.15
static const DByte oid_ex_backup[] = { 0x55, 0x1D, 0x11 };                                       // 2.5.29.17
static const DByte oid_ex_basic[] = { 0x55, 0x1D, 0x13 };                                        // 2.5.29.19
static const DByte oid_ex_crl[] = { 0x55, 0x1D, 0x1F };                                          // 2.5.29.31
static const DByte oid_ex_policy[] = { 0x55, 0x1D, 0x20 };                                       // 2.5.29.32
static const DByte oid_ex_issuer_key[] = { 0x55, 0x1D, 0x23 };                                   // 2.5.29.35
static const DByte oid_ex_extend[] = { 0x55, 0x1D, 0x25 };                                       // 2.5.29.37
static const DByte oid_ex_issuer_access[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01 };  // 1.3.6.1.5.5.7.1.1
static const DByte oid_ex_private[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x02 };
static const DByte oid_ex_ext_req[] = {
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E
};  // 1.2.840.113549.1.9.14
static const DByte oid_eku_server_auth[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
static const DByte oid_eku_client_auth[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
static const DByte oid_eku_code_signing[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
static const DByte oid_eku_email_prot[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04 };
static const DByte oid_eku_time_stamp[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08 };
static const DByte oid_eku_ocsp_sign[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09 };

static const DOIDName oid_ex_names[] = { { oid_ex_basic, 3, "Basic constraints" },
                                         { oid_ex_extend, 3, "Extended key usage" },
                                         { oid_ex_key, 3, "Key usage" },
                                         { oid_ex_crl, 3, "CRL distribution points" },
                                         { oid_ex_policy, 3, "Certificate policies" },
                                         { oid_ex_issuer_access, 8, "Certificate Authority Information Access" },
                                         { oid_ex_issuer_key, 3, "Authority key identifier" },
                                         { oid_ex_backup, 3, "Subject alternative name" },
                                         { oid_ex_subject, 3, "Subject key identifier" },
                                         { oid_ex_private, 10, "Certificate transparency" },
                                         { oid_ex_ext_req, 9, "Extension Request" },
                                         { oid_eku_server_auth, 8, "TLS Web Server Authentication" },
                                         { oid_eku_client_auth, 8, "TLS Web Client Authentication" },
                                         { oid_eku_code_signing, 8, "Code Signing" },
                                         { oid_eku_email_prot, 8, "Email Protection" },
                                         { oid_eku_time_stamp, 8, "Time Stamping" },
                                         { oid_eku_ocsp_sign, 8, "OCSP Signing" },
                                         { NULL, 0, NULL } };

// ============================================================================
// Stack-based 512-bit unsigned integer for arbitrary-precision OID arcs
// (losslessly handles 64-bit arcs and 128-bit UUID OIDs `2.25.<39 digits>`).
// ============================================================================

struct BigOIDArc
{
    DUInt32 w[16];  // little-endian 32-bit limbs
    DInt32 len;     // active non-zero limbs (0 == value 0)

    DVoid SetZero() noexcept
    {
        len = 0;
    }

    DVoid SetU32(DUInt32 v) noexcept
    {
        if (v == 0u)
        {
            len = 0;
        }
        else
        {
            w[0] = v;
            len = 1;
        }
    }

    DBool FitsU64(DUInt64* out) const noexcept
    {
        if (len == 0)
        {
            if (out) *out = 0ULL;
            return true;
        }
        if (len == 1)
        {
            if (out) *out = (DUInt64)w[0];
            return true;
        }
        if (len == 2)
        {
            if (out) *out = ((DUInt64)w[1] << 32) | (DUInt64)w[0];
            return true;
        }
        return false;
    }

    DBool CompareLtU32(DUInt32 bound) const noexcept
    {
        if (len == 0) return bound > 0u;
        if (len > 1) return false;
        return w[0] < bound;
    }

    DBool ShiftLeft7AndOr(DByte low7) noexcept
    {
        DUInt64 carry = (DUInt64)(low7 & 0x7Fu);
        for (DInt32 i = 0; i < len; ++i)
        {
            DUInt64 cur = ((DUInt64)w[i] << 7) | carry;
            w[i] = (DUInt32)(cur & 0xFFFFFFFFULL);
            carry = cur >> 32;
        }
        if (carry != 0ULL)
        {
            if (len >= 16) return false;
            w[len++] = (DUInt32)carry;
        }
        return true;
    }

    DBool Mul10AndAdd(DUInt32 digit) noexcept
    {
        DUInt64 carry = (DUInt64)digit;
        for (DInt32 i = 0; i < len; ++i)
        {
            DUInt64 cur = (DUInt64)w[i] * 10ULL + carry;
            w[i] = (DUInt32)(cur & 0xFFFFFFFFULL);
            carry = cur >> 32;
        }
        if (carry != 0ULL)
        {
            if (len >= 16) return false;
            w[len++] = (DUInt32)carry;
        }
        return true;
    }

    DBool AddSmall(DUInt32 addend) noexcept
    {
        if (addend == 0u) return true;
        if (len == 0)
        {
            w[0] = addend;
            len = 1;
            return true;
        }
        DUInt64 carry = (DUInt64)addend;
        for (DInt32 i = 0; i < len && carry != 0ULL; ++i)
        {
            DUInt64 cur = (DUInt64)w[i] + carry;
            w[i] = (DUInt32)(cur & 0xFFFFFFFFULL);
            carry = cur >> 32;
        }
        if (carry != 0ULL)
        {
            if (len >= 16) return false;
            w[len++] = (DUInt32)carry;
        }
        return true;
    }

    DVoid SubSmall(DUInt32 subtrahend) noexcept
    {
        DUInt64 borrow = (DUInt64)subtrahend;
        for (DInt32 i = 0; i < len && borrow != 0ULL; ++i)
        {
            DUInt64 wi = (DUInt64)w[i];
            if (wi >= borrow)
            {
                w[i] = (DUInt32)(wi - borrow);
                borrow = 0ULL;
            }
            else
            {
                w[i] = (DUInt32)((0x100000000ULL + wi) - borrow);
                borrow = 1ULL;
            }
        }
        while (len > 0 && w[len - 1] == 0u)
            --len;
    }

    DInt32 ToDecimal(DChar out[168]) const noexcept
    {
        if (len == 0)
        {
            out[0] = '0';
            out[1] = '\0';
            return 1;
        }
        BigOIDArc tmp = *this;
        DChar rev[168];
        DInt32 rlen = 0;
        while (tmp.len > 0)
        {
            DUInt64 rem = 0ULL;
            for (DInt32 i = tmp.len - 1; i >= 0; --i)
            {
                DUInt64 cur = (rem << 32) | (DUInt64)tmp.w[i];
                tmp.w[i] = (DUInt32)(cur / 10ULL);
                rem = cur % 10ULL;
            }
            while (tmp.len > 0 && tmp.w[tmp.len - 1] == 0u)
                --tmp.len;
            if (rlen >= 166) return 0;
            rev[rlen++] = (DChar)('0' + (DInt32)rem);
        }
        for (DInt32 i = 0; i < rlen; ++i)
        {
            out[i] = rev[rlen - 1 - i];
        }
        out[rlen] = '\0';
        return rlen;
    }

    DBool WriteBase128(DByte* out, DUInt32 outCap, DUInt32* ioIndex) const noexcept
    {
        if (len == 0)
        {
            if (*ioIndex + 1u > outCap) return false;
            out[(*ioIndex)++] = 0x00u;
            return true;
        }
        BigOIDArc tmp = *this;
        DByte rev7[80];
        DUInt32 k = 0u;
        while (tmp.len > 0)
        {
            if (k >= sizeof(rev7)) return false;
            rev7[k++] = (DByte)(tmp.w[0] & 0x7Fu);

            DUInt32 carry = 0u;
            for (DInt32 i = tmp.len - 1; i >= 0; --i)
            {
                DUInt32 nextCarry = tmp.w[i] & 0x7Fu;
                tmp.w[i] = (tmp.w[i] >> 7) | (carry << 25);
                carry = nextCarry;
            }
            while (tmp.len > 0 && tmp.w[tmp.len - 1] == 0u)
                --tmp.len;
        }
        if (*ioIndex + k > outCap) return false;
        for (DUInt32 i = 0u; i < k; ++i)
        {
            DByte b = rev7[k - 1u - i];
            if (i + 1u < k) b |= 0x80u;
            out[(*ioIndex)++] = b;
        }
        return true;
    }
};

// Parse decimal arc slice [p, p+len) with strict X.680 canonical check (no leading zeros on multi-digit arcs).
static DBool ParseDecimalArcStrict(const DChar* p, DUInt32 len, BigOIDArc* outArc) noexcept
{
    if (p == NULL || len == 0u || len > 150u || outArc == NULL) return false;
    if (len > 1u && p[0] == '0') return false;  // Leading zero ("01", "00") forbidden!

    outArc->SetZero();
    for (DUInt32 i = 0u; i < len; ++i)
    {
        DChar c = p[i];
        if (c < '0' || c > '9') return false;
        if (!outArc->Mul10AndAdd((DUInt32)(c - '0'))) return false;
    }
    return true;
}

// Read next base-128 sub-identifier from DER OID body.
static DBool ReadNextSubIdentifier(const DByte* pBuf, DUInt32 bufLen, DUInt32* ioIdx, BigOIDArc* outSub) noexcept
{
    if (pBuf == NULL || ioIdx == NULL || *ioIdx >= bufLen || outSub == NULL) return false;

    DUInt32 idx = *ioIdx;
    // ITU-T X.690 §8.19.2: leading byte of a sub-identifier must not be 0x80
    if (pBuf[idx] == 0x80u) return false;

    outSub->SetZero();
    DUInt32 bytesRead = 0u;
    for (;;)
    {
        if (idx >= bufLen || bytesRead >= 72u) return false;
        DByte b = pBuf[idx++];
        ++bytesRead;
        if (!outSub->ShiftLeft7AndOr(b)) return false;
        if ((b & 0x80u) == 0u) break;
    }

    *ioIdx = idx;
    return true;
}

static DStringA LookupTableOrFormat(const DOIDName* table, const DByte* pBuf, DUInt32 bufLen)
{
    if (pBuf == NULL || bufLen == 0u) return DStringA();
    for (DInt32 i = 0; table[i].buf != NULL; ++i)
    {
        if (table[i].len == bufLen && DStdLib::memcmp(table[i].buf, pBuf, bufLen) == 0)
        {
            return DStringA(table[i].sName);
        }
    }
    return DOID::OIDBuf2OIDStr(pBuf, bufLen);
}

}  // namespace

/////////////////////////////////////////////////////////////////////////////////////
// DOID

DStringA DOID::OIDBuf2Name(const DByte* pBuf, DUInt32 bufLen)
{
    return LookupTableOrFormat(oid_algo_names, pBuf, bufLen);
}

DStringA DOID::OIDBuf2Name(const DBuffer& buf)
{
    return OIDBuf2Name(buf.GetBuf(), buf.GetSize());
}

DStringA DOID::OIDBuf2ShortName(const DByte* pBuf, DUInt32 bufLen)
{
    return LookupTableOrFormat(oid_short_names, pBuf, bufLen);
}

DStringA DOID::OIDBuf2ShortName(const DBuffer& buf)
{
    return OIDBuf2ShortName(buf.GetBuf(), buf.GetSize());
}

DStringA DOID::OIDBuf2ExName(const DByte* pBuf, DUInt32 bufLen)
{
    return LookupTableOrFormat(oid_ex_names, pBuf, bufLen);
}

DStringA DOID::OIDBuf2ExName(const DBuffer& buf)
{
    return OIDBuf2ExName(buf.GetBuf(), buf.GetSize());
}

DStringA DOID::OIDBuf2OIDStr(const DByte* pBuf, DUInt32 bufLen)
{
    if (pBuf == NULL || bufLen == 0u || bufLen > 4096u) return DStringA();

    DUInt32 idx = 0u;
    DBool isFirst = true;
    DStringA result;
    DChar decBuf[168];

    while (idx < bufLen)
    {
        BigOIDArc sub;
        if (!ReadNextSubIdentifier(pBuf, bufLen, &idx, &sub))
        {
            return DStringA();
        }

        if (isFirst)
        {
            if (sub.CompareLtU32(40u))
            {
                DUInt64 v = 0ULL;
                (DVoid) sub.FitsU64(&v);
                DStdLib::snprintf(decBuf, sizeof(decBuf), "0.%u", (DUInt32)v);
                result += decBuf;
            }
            else if (sub.CompareLtU32(80u))
            {
                DUInt64 v = 0ULL;
                (DVoid) sub.FitsU64(&v);
                DStdLib::snprintf(decBuf, sizeof(decBuf), "1.%u", (DUInt32)(v - 40ULL));
                result += decBuf;
            }
            else
            {
                sub.SubSmall(80u);
                if (sub.ToDecimal(decBuf) <= 0) return DStringA();
                result += "2.";
                result += decBuf;
            }
            isFirst = false;
        }
        else
        {
            if (sub.ToDecimal(decBuf) <= 0) return DStringA();
            result += ".";
            result += decBuf;
        }
    }

    return result;
}

DStringA DOID::OIDBuf2OIDStr(const DBuffer& buf)
{
    return OIDBuf2OIDStr(buf.GetBuf(), buf.GetSize());
}

DBuffer DOID::OIDStr2OIDBuf(DCStr pStr)
{
    if (pStr == NULL || *pStr == '\0') return DBuffer();

    const DChar* s = pStr;
    const DChar* dot1 = s;
    while (*dot1 != '\0' && *dot1 != '.')
        ++dot1;
    if (*dot1 != '.') return DBuffer();  // Need at least two arcs

    BigOIDArc arc0;
    if (!ParseDecimalArcStrict(s, (DUInt32)(dot1 - s), &arc0)) return DBuffer();
    if (!arc0.CompareLtU32(3u)) return DBuffer();
    DUInt64 rootArc = 0ULL;
    (DVoid) arc0.FitsU64(&rootArc);

    const DChar* cur = dot1 + 1;
    if (*cur == '\0') return DBuffer();
    const DChar* dot2 = cur;
    while (*dot2 != '\0' && *dot2 != '.')
        ++dot2;

    BigOIDArc firstSub;
    if (!ParseDecimalArcStrict(cur, (DUInt32)(dot2 - cur), &firstSub)) return DBuffer();
    if (rootArc < 2ULL && !firstSub.CompareLtU32(40u)) return DBuffer();
    if (!firstSub.AddSmall((DUInt32)(rootArc * 40ULL))) return DBuffer();

    DByte outBuf[1024];
    DUInt32 outLen = 0u;
    if (!firstSub.WriteBase128(outBuf, sizeof(outBuf), &outLen)) return DBuffer();

    cur = dot2;
    while (*cur == '.')
    {
        ++cur;
        if (*cur == '\0') return DBuffer();  // Trailing dot forbidden
        const DChar* nextDot = cur;
        while (*nextDot != '\0' && *nextDot != '.')
            ++nextDot;

        BigOIDArc arcN;
        if (!ParseDecimalArcStrict(cur, (DUInt32)(nextDot - cur), &arcN)) return DBuffer();
        if (!arcN.WriteBase128(outBuf, sizeof(outBuf), &outLen)) return DBuffer();
        cur = nextDot;
    }

    return DBuffer(outBuf, outLen);
}

DBuffer DOID::OIDStr2OIDBuf(const DStringA& str)
{
    return OIDStr2OIDBuf(str.GetStr());
}

//////////////////////////////////////////////////////////////////////////////
// DOIDArc64Array

DOIDArc64Array::DOIDArc64Array() noexcept : m_data(NULL), m_count(0u), m_cap(0u) {}

DOIDArc64Array::DOIDArc64Array(const DOIDArc64Array& src) : m_data(NULL), m_count(0u), m_cap(0u)
{
    if (src.m_count > 0u && src.m_data != NULL)
    {
        m_data = (DUInt64*)DALLOC((DSizeT)src.m_count * sizeof(DUInt64));
        if (m_data != NULL)
        {
            DStdLib::memcpy(m_data, src.m_data, (DSizeT)src.m_count * sizeof(DUInt64));
            m_count = src.m_count;
            m_cap = src.m_count;
        }
    }
}

DOIDArc64Array::DOIDArc64Array(DOIDArc64Array&& other) noexcept
    : m_data(other.m_data), m_count(other.m_count), m_cap(other.m_cap)
{
    other.m_data = NULL;
    other.m_count = 0u;
    other.m_cap = 0u;
}

DOIDArc64Array& DOIDArc64Array::operator=(const DOIDArc64Array& src)
{
    if (this == &src) return *this;
    Empty();
    if (src.m_count > 0u && src.m_data != NULL)
    {
        if (src.m_count > m_cap)
        {
            if (m_data != NULL) DFREE(m_data);
            m_data = (DUInt64*)DALLOC((DSizeT)src.m_count * sizeof(DUInt64));
            m_cap = (m_data != NULL) ? src.m_count : 0u;
        }
        if (m_data != NULL)
        {
            DStdLib::memcpy(m_data, src.m_data, (DSizeT)src.m_count * sizeof(DUInt64));
            m_count = src.m_count;
        }
    }
    return *this;
}

DOIDArc64Array& DOIDArc64Array::operator=(DOIDArc64Array&& other) noexcept
{
    if (this != &other)
    {
        if (m_data != NULL) DFREE(m_data);
        m_data = other.m_data;
        m_count = other.m_count;
        m_cap = other.m_cap;
        other.m_data = NULL;
        other.m_count = 0u;
        other.m_cap = 0u;
    }
    return *this;
}

DOIDArc64Array::~DOIDArc64Array()
{
    if (m_data != NULL)
    {
        DFREE(m_data);
        m_data = NULL;
    }
    m_count = 0u;
    m_cap = 0u;
}

DVoid DOIDArc64Array::Empty() noexcept
{
    m_count = 0u;
}

DBool DOIDArc64Array::Add(DUInt64 val)
{
    if (m_count >= m_cap)
    {
        DUInt32 nextCap = (m_cap == 0u) ? 8u : (m_cap * 2u);
        if (nextCap <= m_cap) return false;
        DUInt64* grown = (DUInt64*)DALLOC((DSizeT)nextCap * sizeof(DUInt64));
        if (grown == NULL) return false;
        if (m_count > 0u && m_data != NULL)
        {
            DStdLib::memcpy(grown, m_data, (DSizeT)m_count * sizeof(DUInt64));
        }
        if (m_data != NULL) DFREE(m_data);
        m_data = grown;
        m_cap = nextCap;
    }
    m_data[m_count++] = val;
    return true;
}

DUInt64 DOIDArc64Array::GetAt(DInt32 index) const noexcept
{
    if (index < 0 || (DUInt32)index >= m_count || m_data == NULL) return 0ULL;
    return m_data[index];
}

DUInt64 DOIDArc64Array::operator[](DUInt32 index) const noexcept
{
    if (index >= m_count || m_data == NULL) return 0ULL;
    return m_data[index];
}

DBool DOID::OIDBuf2U64Vector(const DByte* pBuf, DUInt32 bufLen, DOIDArc64Array& outArcs)
{
    outArcs.Empty();
    if (pBuf == NULL || bufLen == 0u || bufLen > 4096u) return false;

    DUInt32 idx = 0u;
    DBool isFirst = true;
    while (idx < bufLen)
    {
        BigOIDArc sub;
        if (!ReadNextSubIdentifier(pBuf, bufLen, &idx, &sub))
        {
            outArcs.Empty();
            return false;
        }
        if (isFirst)
        {
            if (sub.CompareLtU32(40u))
            {
                DUInt64 v = 0ULL;
                (DVoid) sub.FitsU64(&v);
                outArcs.Add(0ULL);
                outArcs.Add(v);
            }
            else if (sub.CompareLtU32(80u))
            {
                DUInt64 v = 0ULL;
                (DVoid) sub.FitsU64(&v);
                outArcs.Add(1ULL);
                outArcs.Add(v - 40ULL);
            }
            else
            {
                sub.SubSmall(80u);
                DUInt64 arc1 = 0ULL;
                if (!sub.FitsU64(&arc1))
                {
                    outArcs.Empty();
                    return false;
                }
                outArcs.Add(2ULL);
                outArcs.Add(arc1);
            }
            isFirst = false;
        }
        else
        {
            DUInt64 v = 0ULL;
            if (!sub.FitsU64(&v))
            {
                outArcs.Empty();
                return false;
            }
            outArcs.Add(v);
        }
    }
    return outArcs.GetSize() >= 2u;
}

DBool DOID::OIDStr2U64Vector(DCStr pStr, DOIDArc64Array& outArcs)
{
    outArcs.Empty();
    DBuffer der = OIDStr2OIDBuf(pStr);
    if (der.GetSize() == 0u) return false;
    return OIDBuf2U64Vector(der.GetBuf(), der.GetSize(), outArcs);
}

DIntArray* DOID::OIDBuf2IntArray(const DByte* pBuf, DUInt32 bufLen)
{
    DIntArray* arr = ::new (DNewNothrow) DIntArray;
    if (arr == NULL || pBuf == NULL || bufLen == 0u) return arr;

    DOIDArc64Array arcs64;
    if (!OIDBuf2U64Vector(pBuf, bufLen, arcs64))
    {
        arr->Empty();
        return arr;
    }
    for (DUInt32 i = 0u; i < arcs64.GetSize(); ++i)
    {
        DUInt64 v = arcs64.GetAt((DInt32)i);
        if (v > (DUInt64)D_INT_MAX)
        {
            arr->Empty();
            return arr;
        }
        arr->Add((DInt32)v);
    }
    return arr;
}

DIntArray* DOID::OIDBuf2IntArray(const DBuffer& buf)
{
    return OIDBuf2IntArray(buf.GetBuf(), buf.GetSize());
}

DStringA DOID::IntArray2OIDStr(DIntArray* pArray)
{
    if (pArray == NULL) return DStringA();
    DUInt32 nSize = pArray->GetSize();
    if (nSize < 2u) return DStringA();

    DInt32 a0 = pArray->GetAt(0);
    DInt32 a1 = pArray->GetAt(1);
    if (a0 < 0 || a0 > 2 || a1 < 0 || (a0 < 2 && a1 >= 40)) return DStringA();

    DStringA strRet, strTemp;
    for (DUInt32 i = 0u; i < nSize; i++)
    {
        DInt32 val = pArray->GetAt((DInt32)i);
        if (val < 0) return DStringA();
        strTemp.Format("%d", val);
        strRet += strTemp;
        if (i != nSize - 1u) strRet += ".";
    }
    return strRet;
}

DIntArray* DOID::OIDStr2IntArray(DCStr pStr)
{
    DIntArray* arr = ::new (DNewNothrow) DIntArray;
    if (arr == NULL || pStr == NULL || *pStr == '\0') return arr;

    DOIDArc64Array arcs64;
    if (!OIDStr2U64Vector(pStr, arcs64))
    {
        arr->Empty();
        return arr;
    }
    for (DUInt32 i = 0u; i < arcs64.GetSize(); ++i)
    {
        DUInt64 v = arcs64.GetAt((DInt32)i);
        if (v > (DUInt64)D_INT_MAX)
        {
            arr->Empty();
            return arr;
        }
        arr->Add((DInt32)v);
    }
    return arr;
}

DBuffer DOID::IntArray2OIDBuf(DIntArray* pArray)
{
    if (pArray == NULL || pArray->GetSize() < 2u) return DBuffer();
    DUInt32 nSize = pArray->GetSize();

    for (DUInt32 i = 0u; i < nSize; ++i)
    {
        if (pArray->GetAt(i) < 0) return DBuffer();
    }

    DUInt32 a = (DUInt32)pArray->GetAt(0);
    DUInt32 b = (DUInt32)pArray->GetAt(1);
    if (a > 2u || (a < 2u && b >= 40u)) return DBuffer();

    BigOIDArc firstSub;
    firstSub.SetU32(b);
    if (!firstSub.AddSmall(a * 40u)) return DBuffer();

    DByte outBuf[1024];
    DUInt32 outLen = 0u;
    if (!firstSub.WriteBase128(outBuf, sizeof(outBuf), &outLen)) return DBuffer();

    for (DUInt32 i = 2u; i < nSize; ++i)
    {
        BigOIDArc arcN;
        arcN.SetU32((DUInt32)pArray->GetAt(i));
        if (!arcN.WriteBase128(outBuf, sizeof(outBuf), &outLen)) return DBuffer();
    }

    return DBuffer(outBuf, outLen);
}
