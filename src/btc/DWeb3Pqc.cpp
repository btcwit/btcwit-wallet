//
//  DWeb3Pqc.cpp
//  Created by BTCWit Contributors.
//

#include "DWeb3Pqc.h"
#include "Base/DStdLib.h"
#include "BitCoin/DBIP39.h"
#include "Crypt/Cipher/Asym/DHybridKEM.h"
#include "Crypt/Cipher/Sym/DAESGCMSIV.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/ECC/DCurve25519.h"
#include "Crypt/ECC/DECP256K1.h"
#include "Crypt/Hash/DSHA3.h"
#include "Crypt/KDF/DArgon2.h"
#include "Crypt/KDF/DHKDF.h"
#include "Crypt/Misc/DBech32.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Crypt/Signature/DMLDSA65.h"
#include "Crypt/Signature/DSLHDSA128s.h"
#include "Data/Serialize/DJson.h"
#include "btc/DWeb3Engine.h"

static const DInt32 kClassicalAddrSize = 20;
static const DInt32 kClassicalSigSize = 65;

static const DByte kSecp256k1N[32] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                       0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48,
                                       0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41 };
static const DByte kSecp256k1HalfN[32] = { 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                           0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4,
                                           0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0 };

static DInt32 _CmpBE32(const DByte a[32], const DByte b[32])
{
    for (DInt32 i = 0; i < 32; ++i)
    {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

static DBool _SignClassicalHash65(const DByte sk[32], const DByte hash32[32], DByte sig65[65])
{
    if (!sk || !hash32 || !sig65) return false;
    DByte recId = 0;
    if (!DECP256K1::ECDSA_SignRecoverable(sk, hash32, sig65, &recId)) return false;
    sig65[64] = recId;
    return true;
}

static DBool _RecoverClassicalSigner20(const DByte hash32[32], const DByte sig65[65], DByte addr20[20])
{
    if (!hash32 || !sig65 || !addr20 || sig65[64] > 1) return false;
    DByte rAcc = 0, sAcc = 0;
    for (DInt32 i = 0; i < 32; ++i)
    {
        rAcc |= sig65[i];
        sAcc |= sig65[32 + i];
    }
    if (rAcc == 0 || sAcc == 0) return false;
    if (_CmpBE32(sig65, kSecp256k1N) >= 0 || _CmpBE32(sig65 + 32, kSecp256k1HalfN) > 0) return false;
    DByte pk[DECP256K1_PUBKEY_SIZE];
    if (!DECP256K1::ECDSA_Recover(hash32, sig65, sig65[64], pk))
    {
        DSecureZero(pk, sizeof(pk));
        return false;
    }
    DByte kh[32];
    DSHA3::Keccak256(pk, DECP256K1_PUBKEY_SIZE, kh);
    DStdLib::memcpy(addr20, kh + 12, 20);
    DSecureZero(pk, sizeof(pk));
    DSecureZero(kh, sizeof(kh));
    return true;
}

static const DUInt32 kVaultArgonMinMemKiB = 16384u;   // 16 MiB 下界 (防参数降级攻击)
static const DUInt32 kVaultArgonMaxMemKiB = 524288u;  // 512 MiB 上界 (防内存 DoS)
static const DUInt32 kVaultArgonDefaultMemKiB = 65536u;
static const DUInt32 kVaultArgonDefaultTime = 3u;
static const DUInt32 kVaultArgonDefaultLanes = 1u;
static const DInt32 kVaultMaxPlainBytes = 1024 * 1024;  // 1 MiB 载荷上限
static const DInt32 kVaultMaxJsonBytes = 4 * 1024 * 1024;

static const DByte kVaultSigCtx[] = "BTCWit-Vault-v1";
static const DInt32 kVaultSigCtxLen = (DInt32)(sizeof(kVaultSigCtx) - 1);

static const char kHexChars[] = "0123456789abcdef";

namespace
{
// 堆上敏感缓冲区守卫: 避免大字节 PQC 密钥/签名撑爆无 CRT 线程栈, 析构强制 DSecureZero。
struct ScopedSecretBuf
{
    DBuffer buf;

    ScopedSecretBuf() {}
    DBool Alloc(DInt32 n)
    {
        Wipe();
        if (n <= 0) return false;
        buf = DBuffer(n);
        if ((DInt32)buf.GetSize() != n)
        {
            buf = DBuffer();
            return false;
        }
        DStdLib::memset(buf.GetBuf(), 0, (DSizeT)n);
        return true;
    }
    DByte* Ptr()
    {
        return buf.GetSize() > 0 ? buf.GetBuf() : NULL;
    }
    const DByte* Ptr() const
    {
        return buf.GetSize() > 0 ? buf.GetBuf() : NULL;
    }
    DInt32 Len() const
    {
        return (DInt32)buf.GetSize();
    }
    DVoid Wipe()
    {
        if (buf.GetSize() > 0) DSecureZero(buf.GetBuf(), (DSizeT)buf.GetSize());
        buf = DBuffer();
    }
    ~ScopedSecretBuf()
    {
        Wipe();
    }
};

static DVoid _WipeBuffer(DBuffer& b)
{
    if (b.GetSize() > 0)
    {
        // 先调用 Zero() 触发 COW 保护避免误擦其他共享引用, 再确保本次独占缓冲以恒定时间清零
        b.Zero();
        DSecureZero(b.GetBuf(), (DSizeT)b.GetSize());
    }
    b = DBuffer();
}

static DBuffer _DeepCopyBuffer(const DBuffer& src)
{
    const DInt32 n = (DInt32)src.GetSize();
    if (n <= 0) return DBuffer();
    DBuffer dst(n);
    if ((DInt32)dst.GetSize() != n) return DBuffer();
    DStdLib::memcpy(dst.GetBuf(), src.GetBuf(), (DSizeT)n);
    return dst;
}

static DVoid _WriteBE32(DByte out[4], DUInt32 v)
{
    out[0] = (DByte)((v >> 24) & 0xFF);
    out[1] = (DByte)((v >> 16) & 0xFF);
    out[2] = (DByte)((v >> 8) & 0xFF);
    out[3] = (DByte)(v & 0xFF);
}

static DUInt32 _ReadBE32(const DByte in[4])
{
    return ((DUInt32)in[0] << 24) | ((DUInt32)in[1] << 16) | ((DUInt32)in[2] << 8) | (DUInt32)in[3];
}

static DStringA _BytesToHex(const DByte* p, DInt32 len)
{
    if (!p || len <= 0) return DStringA();
    DStringA out;
    out.Reserve((DUInt32)(len * 2 + 1));
    for (DInt32 i = 0; i < len; ++i)
    {
        DByte b = p[i];
        DChar pair[3];
        pair[0] = kHexChars[(b >> 4) & 0x0F];
        pair[1] = kHexChars[b & 0x0F];
        pair[2] = 0;
        out.Append(pair);
    }
    return out;
}

static DInt32 _HexNibble(DChar c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static DBool _HexToBuffer(DCStr hex, DInt32 hexLen, DBuffer& out, DInt32 maxBytes)
{
    out = DBuffer();
    if (!hex || hexLen < 0 || (hexLen & 1) != 0) return false;
    const DInt32 byteLen = hexLen / 2;
    if (byteLen > maxBytes) return false;
    if (byteLen == 0) return true;
    DBuffer tmp(byteLen);
    if ((DInt32)tmp.GetSize() != byteLen) return false;
    DByte* dst = tmp.GetBuf();
    for (DInt32 i = 0; i < byteLen; ++i)
    {
        const DInt32 hi = _HexNibble(hex[2 * i]);
        const DInt32 lo = _HexNibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
        {
            DSecureZero(dst, (DSizeT)byteLen);
            return false;
        }
        dst[i] = (DByte)((hi << 4) | lo);
    }
    out = tmp;
    return true;
}

static DBool _HexToFixed(DCStr hex, DInt32 hexLen, DByte* out, DInt32 expectedBytes)
{
    if (!out || expectedBytes <= 0) return false;
    DStdLib::memset(out, 0, (DSizeT)expectedBytes);
    if (!hex || hexLen != expectedBytes * 2) return false;
    for (DInt32 i = 0; i < expectedBytes; ++i)
    {
        const DInt32 hi = _HexNibble(hex[2 * i]);
        const DInt32 lo = _HexNibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
        {
            DSecureZero(out, (DSizeT)expectedBytes);
            return false;
        }
        out[i] = (DByte)((hi << 4) | lo);
    }
    return true;
}

static DBool _JsonStr(const DJsonValue* obj, DCStr key, DStringA& out)
{
    out = DStringA();
    if (!obj || !key) return false;
    const DJsonValue* v = DJson::Find_object_value(obj, key);
    if (!v || DJson::Get_type(v) != DJSON_TYPE_STRING) return false;
    out = DStringA(DJson::Get_string(v), (DInt32)DJson::Get_string_length(v));
    return true;
}

static DBool _JsonU32(const DJsonValue* obj, DCStr key, DUInt32& out)
{
    out = 0;
    if (!obj || !key) return false;
    const DJsonValue* v = DJson::Find_object_value(obj, key);
    if (!v || DJson::Get_type(v) != DJSON_TYPE_NUMBER) return false;
    const DDouble d = DJson::Get_number(v);
    if (!(d >= 0.0 && d <= 4294967295.0)) return false;
    out = (DUInt32)(d + 0.5);
    return true;
}

static DBool _ValidateArgon2Params(DUInt32 mKiB, DUInt32 t, DUInt32 p, DStringA* errOut)
{
    if (mKiB < kVaultArgonMinMemKiB || mKiB > kVaultArgonMaxMemKiB)
    {
        if (errOut) *errOut = "Argon2id memory parameter out of safe range (must be 16 MiB - 512 MiB)";
        return false;
    }
    if (t < 1u || t > 32u)
    {
        if (errOut) *errOut = "Argon2id time cost out of safe range (1..32)";
        return false;
    }
    if (p < 1u || p > 8u)
    {
        if (errOut) *errOut = "Argon2id parallelism out of safe range (1..8)";
        return false;
    }
    return true;
}

static DStringA _BuildVaultAad(DCStr kemMode, DUInt32 mKiB, DUInt32 t, DUInt32 p, const DStringA& saltHex,
                               const DStringA& kemCtHex, const DStringA& nonceHex, DCStr sigAlg,
                               const DStringA& sigPkHex)
{
    DStringA aad("BTCWit-PQC-Vault|v1|");
    aad.Append(kemMode ? kemMode : "");
    aad.Append("|");
    aad.Append((DInt32)mKiB);
    aad.Append(":");
    aad.Append((DInt32)t);
    aad.Append(":");
    aad.Append((DInt32)p);
    aad.Append("|");
    aad.Append(saltHex);
    aad.Append("|");
    aad.Append(kemCtHex);
    aad.Append("|");
    aad.Append(nonceHex);
    aad.Append("|");
    aad.Append(sigAlg ? sigAlg : "");
    aad.Append("|");
    aad.Append(sigPkHex);
    return aad;
}

static DVoid _ComputeVaultSignDigest(const DStringA& aad, const DStringA& ctHex, const DStringA& tagHex,
                                     DByte digestOut[32])
{
    DSHA3::Ctx ctx;
    DSHA3::Init(&ctx, DSHA3::Type_SHA3_256);
    if (aad.GetDataLength() > 0) DSHA3::Update(&ctx, (const DByte*)aad.GetStr(), aad.GetDataLength());
    const DByte sep = '|';
    DSHA3::Update(&ctx, &sep, 1);
    if (ctHex.GetDataLength() > 0) DSHA3::Update(&ctx, (const DByte*)ctHex.GetStr(), ctHex.GetDataLength());
    DSHA3::Update(&ctx, &sep, 1);
    if (tagHex.GetDataLength() > 0) DSHA3::Update(&ctx, (const DByte*)tagHex.GetStr(), tagHex.GetDataLength());
    DSHA3::Final(&ctx, digestOut, 32);
}

static DBool _DeriveVaultCekFromPassphrase(const DByte argonOut[96], const DByte xwingSS[32], const DByte salt[32],
                                           DByte cekOut[32])
{
    DByte argonTag[32];
    DSHA3::Ctx ctx;
    DSHA3::Init(&ctx, DSHA3::Type_SHA3_256);
    const DByte prefix[] = "BTCWit-Vault-v1-KEK";
    DSHA3::Update(&ctx, prefix, (DInt32)(sizeof(prefix) - 1));
    DSHA3::Update(&ctx, argonOut, 96);
    DSHA3::Final(&ctx, argonTag, 32);

    DByte ikm[64];
    DStdLib::memcpy(ikm, xwingSS, 32);
    DStdLib::memcpy(ikm + 32, argonTag, 32);
    const DByte info[] = "BTCWit-Vault-v1-CEK";
    const DBool ok = DHKDF::Derive512(ikm, 64, salt, 32, info, (DInt32)(sizeof(info) - 1), cekOut, 32);
    DSecureZero(argonTag, sizeof(argonTag));
    DSecureZero(ikm, sizeof(ikm));
    return ok;
}

static DBool _DeriveVaultCekFromPk(const DByte xwingSS[32], const DByte nonce[12], DByte cekOut[32])
{
    const DByte info[] = "BTCWit-Vault-v1-PK-CEK";
    return DHKDF::Derive512(xwingSS, 32, nonce, 12, info, (DInt32)(sizeof(info) - 1), cekOut, 32);
}

static DBool _ResolveVaultSigner(DWeb3KeyScheme sigScheme, const DWeb3VaultSealOpts& opts, DBuffer& ephemPk,
                                 ScopedSecretBuf& ephemSk, const DBuffer*& pkPtr, const DBuffer*& skPtr,
                                 DStringA& outSigAlg, DStringA* errOut)
{
    pkPtr = NULL;
    skPtr = NULL;
    if (sigScheme == DWEB3_SCHEME_SLHDSA_SHAKE128S)
    {
        outSigAlg = "SLH-DSA-SHAKE-128s";
        if ((DInt32)opts.signerPublicKey.GetSize() == DSLHDSA128S_PK_SIZE &&
            (DInt32)opts.signerSecretKey.GetSize() == DSLHDSA128S_SK_SIZE)
        {
            pkPtr = &opts.signerPublicKey;
            skPtr = &opts.signerSecretKey;
            return true;
        }
        ephemPk = DBuffer(DSLHDSA128S_PK_SIZE);
        if ((DInt32)ephemPk.GetSize() != DSLHDSA128S_PK_SIZE || !ephemSk.Alloc(DSLHDSA128S_SK_SIZE))
        {
            if (errOut) *errOut = "Failed to allocate SLH-DSA key buffer";
            return false;
        }
        if (!DSLHDSA128s::KeyGen(ephemPk.GetBuf(), ephemSk.Ptr()))
        {
            if (errOut) *errOut = "Failed to generate SLH-DSA signing key";
            return false;
        }
        pkPtr = &ephemPk;
        skPtr = &ephemSk.buf;
        return true;
    }

    outSigAlg = "ML-DSA-65";
    if ((DInt32)opts.signerPublicKey.GetSize() == DMLDSA65_PK_SIZE &&
        (DInt32)opts.signerSecretKey.GetSize() == DMLDSA65_SK_SIZE)
    {
        pkPtr = &opts.signerPublicKey;
        skPtr = &opts.signerSecretKey;
        return true;
    }
    ephemPk = DBuffer(DMLDSA65_PK_SIZE);
    if ((DInt32)ephemPk.GetSize() != DMLDSA65_PK_SIZE || !ephemSk.Alloc(DMLDSA65_SK_SIZE))
    {
        if (errOut) *errOut = "Failed to allocate ML-DSA-65 key buffer";
        return false;
    }
    if (!DMLDSA65::KeyGen(ephemPk.GetBuf(), ephemSk.Ptr()))
    {
        if (errOut) *errOut = "Failed to generate ML-DSA-65 signing key";
        return false;
    }
    pkPtr = &ephemPk;
    skPtr = &ephemSk.buf;
    return true;
}

static DBool _SignVaultDigestWithKeys(DWeb3KeyScheme sigScheme, const DBuffer& sk, const DByte digest32[32],
                                      DBuffer& outSig, DStringA* errOut)
{
    outSig = DBuffer();
    if (sigScheme == DWEB3_SCHEME_SLHDSA_SHAKE128S)
    {
        outSig = DBuffer(DSLHDSA128S_SIG_SIZE);
        if ((DInt32)outSig.GetSize() != DSLHDSA128S_SIG_SIZE)
        {
            if (errOut) *errOut = "Failed to allocate SLH-DSA signature buffer";
            return false;
        }
        if (!DSLHDSA128s::Sign(sk.GetBuf(), digest32, 32, outSig.GetBuf(), kVaultSigCtx, kVaultSigCtxLen))
        {
            if (errOut) *errOut = "SLH-DSA-128s signing failed";
            return false;
        }
        return true;
    }

    outSig = DBuffer(DMLDSA65_SIG_SIZE);
    if ((DInt32)outSig.GetSize() != DMLDSA65_SIG_SIZE)
    {
        if (errOut) *errOut = "Failed to allocate ML-DSA-65 signature buffer";
        return false;
    }
    if (!DMLDSA65::SignHedged(sk.GetBuf(), digest32, 32, outSig.GetBuf(), kVaultSigCtx, kVaultSigCtxLen))
    {
        if (errOut) *errOut = "ML-DSA-65 signing failed";
        return false;
    }
    return true;
}

static DBool _VerifyVaultParsed(const DJsonValue& root, DStringA& outKemMode, DUInt32& outMemKiB, DUInt32& outTime,
                                DUInt32& outLanes, DStringA& outSaltHex, DStringA& outKemCtHex, DStringA& outNonceHex,
                                DStringA& outCtHex, DStringA& outTagHex, DStringA& outAad, DWeb3VaultOpenInfo& outInfo,
                                DStringA* errOut)
{
    if (DJson::Get_type(&root) != DJSON_TYPE_JSON)
    {
        if (errOut) *errOut = "Invalid vault JSON structure";
        return false;
    }
    DStringA fmt;
    DUInt32 ver = 0;
    if (!_JsonStr(&root, "format", fmt) || fmt != "BTCWit-PQC-Vault" || !_JsonU32(&root, "version", ver) || ver != 1u)
    {
        if (errOut) *errOut = "Unsupported vault format or version";
        return false;
    }

    const DJsonValue* kdfObj = DJson::Find_object_value(&root, "kdf");
    const DJsonValue* kemObj = DJson::Find_object_value(&root, "kem");
    const DJsonValue* aeadObj = DJson::Find_object_value(&root, "aead");
    const DJsonValue* sigObj = DJson::Find_object_value(&root, "signature");
    if (!kdfObj || !kemObj || !aeadObj || !sigObj || DJson::Get_type(kdfObj) != DJSON_TYPE_JSON ||
        DJson::Get_type(kemObj) != DJSON_TYPE_JSON || DJson::Get_type(aeadObj) != DJSON_TYPE_JSON ||
        DJson::Get_type(sigObj) != DJSON_TYPE_JSON)
    {
        if (errOut) *errOut = "Vault is missing required cryptographic sections (kdf/kem/aead/signature)";
        return false;
    }

    DStringA kdfAlg, kemAlg, aeadAlg, sigAlg, sigPkHex, sigHex;
    if (!_JsonStr(kemObj, "alg", kemAlg) || kemAlg != "X25519MLKEM768-XWing" || !_JsonStr(kemObj, "mode", outKemMode) ||
        !_JsonStr(kemObj, "ctHex", outKemCtHex))
    {
        if (errOut) *errOut = "Vault KEM section is incomplete or algorithm is unsupported";
        return false;
    }
    if (outKemMode != "passphrase-derived" && outKemMode != "recipient-pk")
    {
        if (errOut) *errOut = "Vault uses an unknown KEM encapsulation mode";
        return false;
    }

    outMemKiB = 0;
    outTime = 0;
    outLanes = 0;
    outSaltHex = DStringA();
    if (outKemMode == "passphrase-derived")
    {
        if (!_JsonStr(kdfObj, "alg", kdfAlg) || kdfAlg != "Argon2id" || !_JsonU32(kdfObj, "mKiB", outMemKiB) ||
            !_JsonU32(kdfObj, "t", outTime) || !_JsonU32(kdfObj, "p", outLanes) ||
            !_JsonStr(kdfObj, "saltHex", outSaltHex))
        {
            if (errOut) *errOut = "Vault is missing Argon2id parameters";
            return false;
        }
        if (!_ValidateArgon2Params(outMemKiB, outTime, outLanes, errOut)) return false;
        if (outSaltHex.GetDataLength() != 64)
        {
            if (errOut) *errOut = "Invalid vault salt length (must be 32 bytes)";
            return false;
        }
    }

    if (!_JsonStr(aeadObj, "alg", aeadAlg) || aeadAlg != "AES-256-GCM-SIV" ||
        !_JsonStr(aeadObj, "nonceHex", outNonceHex) || !_JsonStr(aeadObj, "ctHex", outCtHex) ||
        !_JsonStr(aeadObj, "tagHex", outTagHex))
    {
        if (errOut) *errOut = "Vault AEAD section is incomplete or algorithm is unsupported";
        return false;
    }
    if (outNonceHex.GetDataLength() != AESGCMSIV_NONCE_SIZE * 2 || outTagHex.GetDataLength() != AESGCMSIV_TAG_SIZE * 2)
    {
        if (errOut) *errOut = "Invalid vault AEAD nonce or tag length";
        return false;
    }

    if (!_JsonStr(sigObj, "alg", sigAlg) || !_JsonStr(sigObj, "pkHex", sigPkHex) || !_JsonStr(sigObj, "sigHex", sigHex))
    {
        if (errOut) *errOut = "Vault is missing post-quantum signature section";
        return false;
    }

    DWeb3KeyScheme sigScheme = DWEB3_SCHEME_UNKNOWN;
    DInt32 expectedPkLen = 0, expectedSigLen = 0;
    if (sigAlg == "ML-DSA-65")
    {
        sigScheme = DWEB3_SCHEME_MLDSA65;
        expectedPkLen = DMLDSA65_PK_SIZE;
        expectedSigLen = DMLDSA65_SIG_SIZE;
    }
    else if (sigAlg == "SLH-DSA-SHAKE-128s")
    {
        sigScheme = DWEB3_SCHEME_SLHDSA_SHAKE128S;
        expectedPkLen = DSLHDSA128S_PK_SIZE;
        expectedSigLen = DSLHDSA128S_SIG_SIZE;
    }
    else
    {
        if (errOut) *errOut = "Vault uses an unsupported post-quantum signature algorithm";
        return false;
    }

    DBuffer sigPkBuf, sigBuf;
    if (!_HexToBuffer(sigPkHex.GetStr(), sigPkHex.GetDataLength(), sigPkBuf, expectedPkLen) ||
        (DInt32)sigPkBuf.GetSize() != expectedPkLen ||
        !_HexToBuffer(sigHex.GetStr(), sigHex.GetDataLength(), sigBuf, expectedSigLen) ||
        (DInt32)sigBuf.GetSize() != expectedSigLen)
    {
        if (errOut) *errOut = "Invalid vault post-quantum public key or signature length";
        return false;
    }

    outAad = _BuildVaultAad(outKemMode.GetStr(), outMemKiB, outTime, outLanes, outSaltHex, outKemCtHex, outNonceHex,
                            sigAlg.GetStr(), sigPkHex);
    DByte digest32[32];
    _ComputeVaultSignDigest(outAad, outCtHex, outTagHex, digest32);

    DBool sigOk = false;
    if (sigScheme == DWEB3_SCHEME_MLDSA65)
        sigOk = DMLDSA65::Verify(sigPkBuf.GetBuf(), digest32, 32, sigBuf.GetBuf(), kVaultSigCtx, kVaultSigCtxLen);
    else
        sigOk = DSLHDSA128s::Verify(sigPkBuf.GetBuf(), digest32, 32, sigBuf.GetBuf(), kVaultSigCtx, kVaultSigCtxLen);

    outInfo.version = (DInt32)ver;
    outInfo.kemMode = outKemMode;
    outInfo.sigAlg = sigAlg;
    outInfo.signerFingerprint = DWeb3Pqc::ComputePublicKeyFingerprint(sigScheme, sigPkBuf.GetBuf(), expectedPkLen);
    outInfo.signatureVerified = sigOk;
    outInfo.argon2MemoryKiB = outMemKiB;
    outInfo.argon2TimeCost = outTime;
    outInfo.argon2Lanes = outLanes;

    if (!sigOk)
    {
        if (errOut) *errOut = "Vault post-quantum signature verification failed: backup may be tampered or corrupted";
        return false;
    }
    return true;
}

static DStringA _FormatVaultJson(DCStr kemMode, DUInt32 mKiB, DUInt32 t, DUInt32 p, const DStringA& saltHex,
                                 const DStringA& kemCtHex, const DStringA& nonceHex, const DStringA& ctHex,
                                 const DStringA& tagHex, const DStringA& sigAlg, const DStringA& sigPkHex,
                                 const DStringA& sigHex)
{
    DStringA out("{\n  \"format\": \"BTCWit-PQC-Vault\",\n  \"version\": 1,\n  \"kdf\": {\n");
    if (DStdLib::strcmp(kemMode, "passphrase-derived") == 0)
    {
        out.Append("    \"alg\": \"Argon2id\",\n    \"mKiB\": ");
        out.Append((DInt32)mKiB);
        out.Append(",\n    \"t\": ");
        out.Append((DInt32)t);
        out.Append(",\n    \"p\": ");
        out.Append((DInt32)p);
        out.Append(",\n    \"saltHex\": \"");
        out.Append(saltHex);
        out.Append("\"\n");
    }
    else
    {
        out.Append("    \"alg\": \"none\"\n");
    }
    out.Append("  },\n  \"kem\": {\n    \"alg\": \"X25519MLKEM768-XWing\",\n    \"mode\": \"");
    out.Append(kemMode);
    out.Append("\",\n    \"ctHex\": \"");
    out.Append(kemCtHex);
    out.Append("\"\n  },\n  \"aead\": {\n    \"alg\": \"AES-256-GCM-SIV\",\n    \"nonceHex\": \"");
    out.Append(nonceHex);
    out.Append("\",\n    \"ctHex\": \"");
    out.Append(ctHex);
    out.Append("\",\n    \"tagHex\": \"");
    out.Append(tagHex);
    out.Append("\"\n  },\n  \"signature\": {\n    \"alg\": \"");
    out.Append(sigAlg);
    out.Append("\",\n    \"pkHex\": \"");
    out.Append(sigPkHex);
    out.Append("\",\n    \"sigHex\": \"");
    out.Append(sigHex);
    out.Append("\"\n  }\n}\n");
    return out;
}
}  // namespace

// ============================================================================
// 构造 / 析构
// ============================================================================

DWeb3PqKeyPair::DWeb3PqKeyPair() : scheme(DWEB3_SCHEME_UNKNOWN) {}

DWeb3PqKeyPair::DWeb3PqKeyPair(const DWeb3PqKeyPair& other)
    : scheme(other.scheme),
      derivationPath(other.derivationPath),
      publicKey(other.publicKey),
      secretKey(_DeepCopyBuffer(other.secretKey)),
      fingerprintHex(other.fingerprintHex),
      bip360PreviewAddr(other.bip360PreviewAddr)
{
}

DWeb3PqKeyPair& DWeb3PqKeyPair::operator=(const DWeb3PqKeyPair& other)
{
    if (this != &other)
    {
        WipeSecret();
        scheme = other.scheme;
        derivationPath = other.derivationPath;
        publicKey = other.publicKey;
        secretKey = _DeepCopyBuffer(other.secretKey);
        fingerprintHex = other.fingerprintHex;
        bip360PreviewAddr = other.bip360PreviewAddr;
    }
    return *this;
}

DWeb3PqKeyPair::~DWeb3PqKeyPair()
{
    WipeSecret();
}

DVoid DWeb3PqKeyPair::WipeSecret()
{
    _WipeBuffer(secretKey);
}

DWeb3PqBundle::DWeb3PqBundle() : accountIndex(0) {}

DVoid DWeb3PqBundle::WipeSecrets()
{
    mlDsa65.WipeSecret();
    slhDsa128s.WipeSecret();
    xwingKem.WipeSecret();
}

DWeb3VaultSealOpts::DWeb3VaultSealOpts()
    : argon2MemoryKiB(kVaultArgonDefaultMemKiB),
      argon2TimeCost(kVaultArgonDefaultTime),
      argon2Lanes(kVaultArgonDefaultLanes),
      sigScheme(DWEB3_SCHEME_MLDSA65)
{
}

DWeb3VaultSealOpts::~DWeb3VaultSealOpts()
{
    _WipeBuffer(signerSecretKey);
}

DWeb3VaultOpenInfo::DWeb3VaultOpenInfo()
    : version(0), signatureVerified(false), argon2MemoryKiB(0), argon2TimeCost(0), argon2Lanes(0)
{
}

DWeb3LocalLockOpts::DWeb3LocalLockOpts()
    : argon2MemoryKiB(kVaultArgonDefaultMemKiB),
      argon2TimeCost(kVaultArgonDefaultTime),
      argon2Lanes(kVaultArgonDefaultLanes)
{
}

// ============================================================================
// 1. 算法敏捷元信息与单种子双轨确定性派生
// ============================================================================

DCStr DWeb3Pqc::SchemeName(DWeb3KeyScheme scheme)
{
    switch (scheme)
    {
        case DWEB3_SCHEME_SECP256K1_ECDSA:
            return "secp256k1-ecdsa";
        case DWEB3_SCHEME_SECP256K1_SCHNORR:
            return "secp256k1-schnorr";
        case DWEB3_SCHEME_ED25519:
            return "ed25519";
        case DWEB3_SCHEME_MLDSA65:
            return "ML-DSA-65";
        case DWEB3_SCHEME_SLHDSA_SHAKE128S:
            return "SLH-DSA-SHAKE-128s";
        case DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65:
            return "Hybrid-ECDSA-ML-DSA-65";
        case DWEB3_SCHEME_HYBRID_SECP256K1_SLHDSA128S:
            return "Hybrid-ECDSA-SLH-DSA-128s";
        case DWEB3_SCHEME_XWING_KEM:
            return "X25519MLKEM768-XWing";
        default:
            return "unknown";
    }
}

DWeb3KeyScheme DWeb3Pqc::ParseScheme(DCStr name)
{
    if (!name || !name[0]) return DWEB3_SCHEME_UNKNOWN;
    if (DStdLib::strcmp(name, "secp256k1-ecdsa") == 0) return DWEB3_SCHEME_SECP256K1_ECDSA;
    if (DStdLib::strcmp(name, "secp256k1-schnorr") == 0) return DWEB3_SCHEME_SECP256K1_SCHNORR;
    if (DStdLib::strcmp(name, "ed25519") == 0) return DWEB3_SCHEME_ED25519;
    if (DStdLib::strcmp(name, "ML-DSA-65") == 0 || DStdLib::strcmp(name, "mldsa65") == 0) return DWEB3_SCHEME_MLDSA65;
    if (DStdLib::strcmp(name, "SLH-DSA-SHAKE-128s") == 0 || DStdLib::strcmp(name, "slhdsa128s") == 0)
        return DWEB3_SCHEME_SLHDSA_SHAKE128S;
    if (DStdLib::strcmp(name, "Hybrid-ECDSA-ML-DSA-65") == 0 || DStdLib::strcmp(name, "hybrid-mldsa65") == 0)
        return DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65;
    if (DStdLib::strcmp(name, "Hybrid-ECDSA-SLH-DSA-128s") == 0 || DStdLib::strcmp(name, "hybrid-slhdsa128s") == 0)
        return DWEB3_SCHEME_HYBRID_SECP256K1_SLHDSA128S;
    if (DStdLib::strcmp(name, "X25519MLKEM768-XWing") == 0 || DStdLib::strcmp(name, "xwing") == 0)
        return DWEB3_SCHEME_XWING_KEM;
    return DWEB3_SCHEME_UNKNOWN;
}

DBool DWeb3Pqc::IsPostQuantumScheme(DWeb3KeyScheme scheme)
{
    return scheme == DWEB3_SCHEME_MLDSA65 || scheme == DWEB3_SCHEME_SLHDSA_SHAKE128S ||
           scheme == DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65 || scheme == DWEB3_SCHEME_HYBRID_SECP256K1_SLHDSA128S ||
           scheme == DWEB3_SCHEME_XWING_KEM;
}

DStringA DWeb3Pqc::ComputePublicKeyFingerprint(DWeb3KeyScheme scheme, const DByte* pubKey, DInt32 pubKeyLen)
{
    if (!pubKey || pubKeyLen <= 0) return DStringA();
    DSHA3::Ctx ctx;
    DSHA3::Init(&ctx, DSHA3::Type_SHA3_256);
    const DByte domain[] = "LPQ-FP-v1";
    DSHA3::Update(&ctx, domain, (DInt32)(sizeof(domain) - 1));
    DByte sb[4];
    _WriteBE32(sb, (DUInt32)scheme);
    DSHA3::Update(&ctx, sb, 4);
    DSHA3::Update(&ctx, pubKey, pubKeyLen);
    DByte hash[32];
    DSHA3::Final(&ctx, hash, 32);
    return _BytesToHex(hash, 32);
}

DStringA DWeb3Pqc::ComputeBip360PreviewAddress(const DByte* pubKey, DInt32 pubKeyLen, DBool testnet)
{
    if (!pubKey || pubKeyLen <= 0) return DStringA();
    DSHA3::Ctx ctx;
    DSHA3::Init(&ctx, DSHA3::Type_SHA3_256);
    const DByte domain[] = "BIP360-P2QRH-Preview-v2";
    DSHA3::Update(&ctx, domain, (DInt32)(sizeof(domain) - 1));
    DSHA3::Update(&ctx, pubKey, pubKeyLen);
    DByte program[32];
    DSHA3::Final(&ctx, program, 32);
    return DBech32::EncodeSegWit(DStringA(testnet ? "tb" : "bc"), 2, program, 32);
}

DBool DWeb3Pqc::MasterSeedFromSecret(DCStr mnemonicOrPrivKey, DCStr passphrase, DByte masterSeedOut[64],
                                     DStringA* errOut)
{
    if (!masterSeedOut) return false;
    DStdLib::memset(masterSeedOut, 0, 64);
    if (!mnemonicOrPrivKey || !mnemonicOrPrivKey[0])
    {
        if (errOut) *errOut = "Mnemonic or private key is empty";
        return false;
    }

    DByte rawSk[32];
    if (DWeb3Engine::ParsePrivateKeyHex(mnemonicOrPrivKey, rawSk))
    {
        DSHA3::Ctx ctx;
        DSHA3::Init(&ctx, DSHA3::Type_SHAKE256);
        const DByte dom[] = "BTCWit-PQC-RawKey-v1";
        DSHA3::Update(&ctx, dom, (DInt32)(sizeof(dom) - 1));
        DSHA3::Update(&ctx, rawSk, 32);
        DSHA3::Final(&ctx, masterSeedOut, 64);
        DSecureZero(rawSk, sizeof(rawSk));
        return true;
    }
    DSecureZero(rawSk, sizeof(rawSk));

    // 规范化助记词空白并校验 BIP-39
    DStringA norm;
    DCStr p = mnemonicOrPrivKey;
    DBool needSpace = false;
    while (*p)
    {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            ++p;
        if (!*p) break;
        if (needSpace) norm.Append(" ");
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
        {
            DChar c = *p++;
            if (c >= 'A' && c <= 'Z') c = (DChar)(c - 'A' + 'a');
            DChar buf[2] = { c, 0 };
            norm.Append(buf);
        }
        needSpace = true;
    }
    if (!DBIP39::Validate(norm.GetStr()))
    {
        norm.Zero();
        if (errOut) *errOut = "Mnemonic checksum failed and input is not a 64-hex private key";
        return false;
    }
    const DBool ok = DBIP39::MnemonicToSeed(norm.GetStr(), passphrase ? passphrase : "", masterSeedOut);
    norm.Zero();
    if (!ok)
    {
        DSecureZero(masterSeedOut, 64);
        if (errOut) *errOut = "BIP-39 master seed derivation failed";
        return false;
    }
    return true;
}

DBool DWeb3Pqc::DeriveKeyPair(const DByte masterSeed[64], DWeb3KeyScheme scheme, DUInt32 coinType, DUInt32 accountIndex,
                              DUInt32 childIndex, DWeb3PqKeyPair& outPair, DBool testnetPreviewAddr)
{
    outPair.WipeSecret();
    outPair.scheme = DWEB3_SCHEME_UNKNOWN;
    outPair.publicKey = DBuffer();
    outPair.fingerprintHex = DStringA();
    outPair.bip360PreviewAddr = DStringA();
    if (!masterSeed) return false;

    DByte domainInput[16 + 16 + 64];
    const DByte tag[16] = { 'L', 'P', 'W', 'a', 'l', 'l', 'e', 't', '-', 'P', 'Q', 'C', '-', 'v', '1', 0 };
    DStdLib::memcpy(domainInput, tag, 16);
    _WriteBE32(domainInput + 16, (DUInt32)scheme);
    _WriteBE32(domainInput + 20, coinType);
    _WriteBE32(domainInput + 24, accountIndex);
    _WriteBE32(domainInput + 28, childIndex);
    DStdLib::memcpy(domainInput + 32, masterSeed, 64);

    if (scheme == DWEB3_SCHEME_MLDSA65)
    {
        DByte seed32[DMLDSA_SEED_SIZE];
        DSHA3::SHAKE256(domainInput, (DInt32)sizeof(domainInput), seed32, DMLDSA_SEED_SIZE);
        DSecureZero(domainInput, sizeof(domainInput));

        DBuffer pk(DMLDSA65_PK_SIZE);
        DBuffer sk(DMLDSA65_SK_SIZE);
        if ((DInt32)pk.GetSize() != DMLDSA65_PK_SIZE || (DInt32)sk.GetSize() != DMLDSA65_SK_SIZE)
        {
            DSecureZero(seed32, sizeof(seed32));
            _WipeBuffer(sk);
            return false;
        }
        const DBool ok = DMLDSA65::KeyGen(seed32, pk.GetBuf(), sk.GetBuf());
        DSecureZero(seed32, sizeof(seed32));
        if (!ok)
        {
            _WipeBuffer(sk);
            return false;
        }
        outPair.scheme = scheme;
        outPair.derivationPath = DStringA("m/pqc/mldsa65/");
        outPair.derivationPath.Append((DInt32)coinType);
        outPair.derivationPath.Append("'/");
        outPair.derivationPath.Append((DInt32)accountIndex);
        outPair.derivationPath.Append("'/");
        outPair.derivationPath.Append((DInt32)childIndex);
        outPair.publicKey = pk;
        outPair.secretKey = sk;
        outPair.fingerprintHex = ComputePublicKeyFingerprint(scheme, pk.GetBuf(), DMLDSA65_PK_SIZE);
        outPair.bip360PreviewAddr = ComputeBip360PreviewAddress(pk.GetBuf(), DMLDSA65_PK_SIZE, testnetPreviewAddr);
        return true;
    }

    if (scheme == DWEB3_SCHEME_SLHDSA_SHAKE128S)
    {
        DByte seed48[48];
        DSHA3::SHAKE256(domainInput, (DInt32)sizeof(domainInput), seed48, 48);
        DSecureZero(domainInput, sizeof(domainInput));

        DBuffer pk(DSLHDSA128S_PK_SIZE);
        DBuffer sk(DSLHDSA128S_SK_SIZE);
        if ((DInt32)pk.GetSize() != DSLHDSA128S_PK_SIZE || (DInt32)sk.GetSize() != DSLHDSA128S_SK_SIZE)
        {
            DSecureZero(seed48, sizeof(seed48));
            _WipeBuffer(sk);
            return false;
        }
        const DBool ok = DSLHDSA128s::KeyGen(seed48, seed48 + 16, seed48 + 32, pk.GetBuf(), sk.GetBuf());
        DSecureZero(seed48, sizeof(seed48));
        if (!ok)
        {
            _WipeBuffer(sk);
            return false;
        }
        outPair.scheme = scheme;
        outPair.derivationPath = DStringA("m/pqc/slhdsa128s/");
        outPair.derivationPath.Append((DInt32)coinType);
        outPair.derivationPath.Append("'/");
        outPair.derivationPath.Append((DInt32)accountIndex);
        outPair.derivationPath.Append("'/");
        outPair.derivationPath.Append((DInt32)childIndex);
        outPair.publicKey = pk;
        outPair.secretKey = sk;
        outPair.fingerprintHex = ComputePublicKeyFingerprint(scheme, pk.GetBuf(), DSLHDSA128S_PK_SIZE);
        outPair.bip360PreviewAddr = ComputeBip360PreviewAddress(pk.GetBuf(), DSLHDSA128S_PK_SIZE, testnetPreviewAddr);
        return true;
    }

    if (scheme == DWEB3_SCHEME_XWING_KEM)
    {
        DByte seed96[96];
        DSHA3::SHAKE256(domainInput, (DInt32)sizeof(domainInput), seed96, 96);
        DSecureZero(domainInput, sizeof(domainInput));

        DBuffer ek(DHYBRIDKEM_X25519_MLKEM768_EK_SIZE);
        DBuffer dk(DHYBRIDKEM_X25519_MLKEM768_DK_SIZE);
        if ((DInt32)ek.GetSize() != DHYBRIDKEM_X25519_MLKEM768_EK_SIZE ||
            (DInt32)dk.GetSize() != DHYBRIDKEM_X25519_MLKEM768_DK_SIZE)
        {
            DSecureZero(seed96, sizeof(seed96));
            _WipeBuffer(dk);
            return false;
        }
        const DBool ok = DHybridKEM::X25519MLKEM768_KeyGen(seed96, seed96 + 32, seed96 + 64, ek.GetBuf(), dk.GetBuf());
        DSecureZero(seed96, sizeof(seed96));
        if (!ok)
        {
            _WipeBuffer(dk);
            return false;
        }
        outPair.scheme = scheme;
        outPair.derivationPath = DStringA("m/pqc/xwing/");
        outPair.derivationPath.Append((DInt32)coinType);
        outPair.derivationPath.Append("'/");
        outPair.derivationPath.Append((DInt32)accountIndex);
        outPair.derivationPath.Append("'/");
        outPair.derivationPath.Append((DInt32)childIndex);
        outPair.publicKey = ek;
        outPair.secretKey = dk;
        outPair.fingerprintHex = ComputePublicKeyFingerprint(scheme, ek.GetBuf(), DHYBRIDKEM_X25519_MLKEM768_EK_SIZE);
        return true;
    }

    DSecureZero(domainInput, sizeof(domainInput));
    return false;
}

DBool DWeb3Pqc::DeriveBundleFromSecret(DCStr mnemonicOrPrivKey, DCStr passphrase, DUInt32 accountIndex,
                                       DWeb3PqBundle& outBundle, DBool testnetPreviewAddr, DStringA* errOut)
{
    outBundle.WipeSecrets();
    outBundle.accountIndex = accountIndex;

    DByte masterSeed[64];
    if (!MasterSeedFromSecret(mnemonicOrPrivKey, passphrase, masterSeed, errOut)) return false;

    const DBool ok1 =
        DeriveKeyPair(masterSeed, DWEB3_SCHEME_MLDSA65, 0u, accountIndex, 0u, outBundle.mlDsa65, testnetPreviewAddr);
    const DBool ok2 = DeriveKeyPair(masterSeed, DWEB3_SCHEME_SLHDSA_SHAKE128S, 0u, accountIndex, 0u,
                                    outBundle.slhDsa128s, testnetPreviewAddr);
    const DBool ok3 =
        DeriveKeyPair(masterSeed, DWEB3_SCHEME_XWING_KEM, 0u, accountIndex, 0u, outBundle.xwingKem, testnetPreviewAddr);
    DSecureZero(masterSeed, sizeof(masterSeed));

    if (!ok1 || !ok2 || !ok3)
    {
        outBundle.WipeSecrets();
        if (errOut) *errOut = "Post-quantum key bundle derivation failed";
        return false;
    }
    return true;
}

// ============================================================================
// 2. 算法敏捷统一签名 / 验签 (含 Hybrid 双签)
// ============================================================================

static DVoid _ComputeClassicalDigest(const DByte* msg, DInt32 msgLen, const DByte* ctx, DInt32 ctxLen, DByte out32[32])
{
    DSHA3::Ctx c;
    DSHA3::Init(&c, DSHA3::Type_Keccak256);
    const DByte pref[] = "BTCWit-Unified-ECDSA-v1";
    DSHA3::Update(&c, pref, (DInt32)(sizeof(pref) - 1));
    DByte clen[4];
    _WriteBE32(clen, (DUInt32)(ctxLen > 0 ? ctxLen : 0));
    DSHA3::Update(&c, clen, 4);
    if (ctx && ctxLen > 0) DSHA3::Update(&c, ctx, ctxLen);
    if (msg && msgLen > 0) DSHA3::Update(&c, msg, msgLen);
    DSHA3::Final(&c, out32, 32);
}

DBool DWeb3Pqc::SignUnified(DWeb3KeyScheme scheme, const DByte* classicalSk32, const DBuffer& pqSk, const DByte* msg,
                            DInt32 msgLen, const DByte* ctx, DInt32 ctxLen, DBuffer& outSig, DStringA* errOut)
{
    outSig = DBuffer();
    if ((!msg && msgLen > 0) || msgLen < 0 || (!ctx && ctxLen > 0) || ctxLen < 0 || ctxLen > 255)
    {
        if (errOut) *errOut = "Invalid message or context for signing";
        return false;
    }

    if (scheme == DWEB3_SCHEME_SECP256K1_ECDSA)
    {
        if (!classicalSk32)
        {
            if (errOut) *errOut = "Missing classical secp256k1 private key";
            return false;
        }
        DByte digest[32];
        _ComputeClassicalDigest(msg, msgLen, ctx, ctxLen, digest);
        DBuffer sig(kClassicalSigSize);
        if ((DInt32)sig.GetSize() != kClassicalSigSize) return false;
        if (!_SignClassicalHash65(classicalSk32, digest, sig.GetBuf()))
        {
            if (errOut) *errOut = "secp256k1 ECDSA signing failed";
            return false;
        }
        outSig = sig;
        return true;
    }

    if (scheme == DWEB3_SCHEME_MLDSA65)
    {
        if ((DInt32)pqSk.GetSize() != DMLDSA65_SK_SIZE)
        {
            if (errOut) *errOut = "Invalid ML-DSA-65 private key length";
            return false;
        }
        DBuffer sig(DMLDSA65_SIG_SIZE);
        if ((DInt32)sig.GetSize() != DMLDSA65_SIG_SIZE) return false;
        if (!DMLDSA65::SignHedged(pqSk.GetBuf(), msg, msgLen, sig.GetBuf(), ctx, ctxLen))
        {
            if (errOut) *errOut = "ML-DSA-65 signing failed";
            return false;
        }
        outSig = sig;
        return true;
    }

    if (scheme == DWEB3_SCHEME_SLHDSA_SHAKE128S)
    {
        if ((DInt32)pqSk.GetSize() != DSLHDSA128S_SK_SIZE)
        {
            if (errOut) *errOut = "Invalid SLH-DSA-128s private key length";
            return false;
        }
        DBuffer sig(DSLHDSA128S_SIG_SIZE);
        if ((DInt32)sig.GetSize() != DSLHDSA128S_SIG_SIZE) return false;
        if (!DSLHDSA128s::Sign(pqSk.GetBuf(), msg, msgLen, sig.GetBuf(), ctx, ctxLen))
        {
            if (errOut) *errOut = "SLH-DSA-128s signing failed";
            return false;
        }
        outSig = sig;
        return true;
    }

    if (scheme == DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65 || scheme == DWEB3_SCHEME_HYBRID_SECP256K1_SLHDSA128S)
    {
        if (!classicalSk32)
        {
            if (errOut) *errOut = "Missing classical secp256k1 private key for hybrid signing";
            return false;
        }
        DBuffer classicSig, pqSig;
        if (!SignUnified(DWEB3_SCHEME_SECP256K1_ECDSA, classicalSk32, DBuffer(), msg, msgLen, ctx, ctxLen, classicSig,
                         errOut))
            return false;
        const DWeb3KeyScheme pqSub =
            (scheme == DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65) ? DWEB3_SCHEME_MLDSA65 : DWEB3_SCHEME_SLHDSA_SHAKE128S;
        if (!SignUnified(pqSub, NULL, pqSk, msg, msgLen, ctx, ctxLen, pqSig, errOut)) return false;

        // Wire format: "HQ" (2B) | version=1 (1B) | scheme (1B) | classicLen (4B BE) | classicSig | pqLen (4B BE) | pqSig
        const DInt32 totalLen = 2 + 1 + 1 + 4 + (DInt32)classicSig.GetSize() + 4 + (DInt32)pqSig.GetSize();
        DBuffer packed(totalLen);
        if ((DInt32)packed.GetSize() != totalLen) return false;
        DByte* p = packed.GetBuf();
        p[0] = 'H';
        p[1] = 'Q';
        p[2] = 1;
        p[3] = (DByte)scheme;
        _WriteBE32(p + 4, (DUInt32)classicSig.GetSize());
        DStdLib::memcpy(p + 8, classicSig.GetBuf(), (DSizeT)classicSig.GetSize());
        const DInt32 pqOff = 8 + (DInt32)classicSig.GetSize();
        _WriteBE32(p + pqOff, (DUInt32)pqSig.GetSize());
        DStdLib::memcpy(p + pqOff + 4, pqSig.GetBuf(), (DSizeT)pqSig.GetSize());
        outSig = packed;
        return true;
    }

    if (errOut) *errOut = "Unsupported unified signing algorithm";
    return false;
}

DBool DWeb3Pqc::VerifyUnified(DWeb3KeyScheme scheme, const DByte* expectedEvmAddr20, const DBuffer& pqPk,
                              const DByte* msg, DInt32 msgLen, const DByte* ctx, DInt32 ctxLen, const DBuffer& sig,
                              DStringA* errOut)
{
    if ((!msg && msgLen > 0) || msgLen < 0 || (!ctx && ctxLen > 0) || ctxLen < 0 || ctxLen > 255)
    {
        if (errOut) *errOut = "Invalid message or context for verification";
        return false;
    }

    if (scheme == DWEB3_SCHEME_SECP256K1_ECDSA)
    {
        if (!expectedEvmAddr20 || (DInt32)sig.GetSize() != kClassicalSigSize)
        {
            if (errOut) *errOut = "Invalid ECDSA signature length or missing address";
            return false;
        }
        DByte digest[32], recovered[kClassicalAddrSize];
        _ComputeClassicalDigest(msg, msgLen, ctx, ctxLen, digest);
        if (!_RecoverClassicalSigner20(digest, sig.GetBuf(), recovered))
        {
            if (errOut) *errOut = "Failed to recover public key from ECDSA signature";
            return false;
        }
        const DBool eq = DSecureCompare::Equal(recovered, expectedEvmAddr20, kClassicalAddrSize);
        if (!eq && errOut) *errOut = "ECDSA signature address mismatch";
        return eq;
    }

    if (scheme == DWEB3_SCHEME_MLDSA65)
    {
        if ((DInt32)pqPk.GetSize() != DMLDSA65_PK_SIZE || (DInt32)sig.GetSize() != DMLDSA65_SIG_SIZE)
        {
            if (errOut) *errOut = "Invalid ML-DSA-65 public key or signature length";
            return false;
        }
        const DBool ok = DMLDSA65::Verify(pqPk.GetBuf(), msg, msgLen, sig.GetBuf(), ctx, ctxLen);
        if (!ok && errOut) *errOut = "ML-DSA-65 signature verification failed";
        return ok;
    }

    if (scheme == DWEB3_SCHEME_SLHDSA_SHAKE128S)
    {
        if ((DInt32)pqPk.GetSize() != DSLHDSA128S_PK_SIZE || (DInt32)sig.GetSize() != DSLHDSA128S_SIG_SIZE)
        {
            if (errOut) *errOut = "Invalid SLH-DSA-128s public key or signature length";
            return false;
        }
        const DBool ok = DSLHDSA128s::Verify(pqPk.GetBuf(), msg, msgLen, sig.GetBuf(), ctx, ctxLen);
        if (!ok && errOut) *errOut = "SLH-DSA-128s signature verification failed";
        return ok;
    }

    if (scheme == DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65 || scheme == DWEB3_SCHEME_HYBRID_SECP256K1_SLHDSA128S)
    {
        const DInt32 sigLen = (DInt32)sig.GetSize();
        if (sigLen < 12)
        {
            if (errOut) *errOut = "Hybrid signature packet is too short";
            return false;
        }
        const DByte* p = sig.GetBuf();
        if (p[0] != 'H' || p[1] != 'Q' || p[2] != 1 || p[3] != (DByte)scheme)
        {
            if (errOut) *errOut = "Hybrid signature header or algorithm mismatch";
            return false;
        }
        const DUInt32 cLen = _ReadBE32(p + 4);
        if (cLen != kClassicalSigSize || (DInt32)(8 + cLen + 4) > sigLen)
        {
            if (errOut) *errOut = "Invalid classical signature length in hybrid packet";
            return false;
        }
        const DUInt32 pqLen = _ReadBE32(p + 8 + cLen);
        if ((DUInt64)8 + (DUInt64)cLen + 4 + (DUInt64)pqLen != (DUInt64)sigLen)
        {
            if (errOut) *errOut = "Invalid post-quantum signature length in hybrid packet";
            return false;
        }

        DBuffer classicBuf((DInt32)cLen);
        DBuffer pqBuf((DInt32)pqLen);
        if ((DInt32)classicBuf.GetSize() != (DInt32)cLen || (DInt32)pqBuf.GetSize() != (DInt32)pqLen) return false;
        DStdLib::memcpy(classicBuf.GetBuf(), p + 8, cLen);
        DStdLib::memcpy(pqBuf.GetBuf(), p + 12 + cLen, pqLen);

        const DBool cOk = VerifyUnified(DWEB3_SCHEME_SECP256K1_ECDSA, expectedEvmAddr20, DBuffer(), msg, msgLen, ctx,
                                        ctxLen, classicBuf, errOut);
        const DWeb3KeyScheme pqSub =
            (scheme == DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65) ? DWEB3_SCHEME_MLDSA65 : DWEB3_SCHEME_SLHDSA_SHAKE128S;
        const DBool pqOk = VerifyUnified(pqSub, NULL, pqPk, msg, msgLen, ctx, ctxLen, pqBuf, cOk ? errOut : NULL);
        return cOk && pqOk;
    }

    if (errOut) *errOut = "Unsupported unified verification algorithm";
    return false;
}

// ============================================================================
// 3. .lpvault v1 Hybrid 后量子加密备份信封
// ============================================================================

DBool DWeb3Pqc::SealVaultWithPassphrase(const DStringA& plaintextPayload, DCStr passphrase,
                                        const DWeb3VaultSealOpts& opts, DStringA& outVaultJson, DStringA* errOut)
{
    outVaultJson = DStringA();
    const DInt32 ptLen = plaintextPayload.GetDataLength();
    if (ptLen <= 0 || ptLen > kVaultMaxPlainBytes)
    {
        if (errOut) *errOut = "Backup payload is empty or exceeds 1 MiB limit";
        return false;
    }
    const DInt32 pwLen = passphrase ? (DInt32)DStdLib::strlen(passphrase) : 0;
    if (pwLen < 8 || pwLen > 512)
    {
        if (errOut) *errOut = "Backup passphrase must be between 8 and 512 characters";
        return false;
    }
    if (!_ValidateArgon2Params(opts.argon2MemoryKiB, opts.argon2TimeCost, opts.argon2Lanes, errOut)) return false;

    DByte salt[32];
    DByte nonce[AESGCMSIV_NONCE_SIZE];
    if (!DCSPRNG::GetBytes(salt, 32) || !DCSPRNG::GetBytes(nonce, AESGCMSIV_NONCE_SIZE))
    {
        if (errOut) *errOut = "System CSPRNG is unavailable";
        return false;
    }

    DByte argonOut[96];
    if (!DArgon2::HashIdSimple((const DByte*)passphrase, pwLen, salt, 32, opts.argon2TimeCost, opts.argon2MemoryKiB,
                               opts.argon2Lanes, argonOut, 96))
    {
        DSecureZero(argonOut, sizeof(argonOut));
        if (errOut) *errOut = "Argon2id key derivation failed";
        return false;
    }

    ScopedSecretBuf ekBuf, dkBuf, ctKemBuf;
    if (!ekBuf.Alloc(DHYBRIDKEM_X25519_MLKEM768_EK_SIZE) || !dkBuf.Alloc(DHYBRIDKEM_X25519_MLKEM768_DK_SIZE) ||
        !ctKemBuf.Alloc(DHYBRIDKEM_X25519_MLKEM768_CT_SIZE))
    {
        DSecureZero(argonOut, sizeof(argonOut));
        if (errOut) *errOut = "Failed to allocate X-Wing KEM buffers";
        return false;
    }

    DByte ss64[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE];
    DByte xwingSS[DHYBRIDKEM_XWING_SS_SIZE];
    DByte cek[32];
    DBool ok = DHybridKEM::X25519MLKEM768_KeyGen(argonOut, argonOut + 32, argonOut + 64, ekBuf.Ptr(), dkBuf.Ptr()) &&
               DHybridKEM::X25519MLKEM768_Encapsulate(ekBuf.Ptr(), ctKemBuf.Ptr(), ss64) &&
               DHybridKEM::X25519MLKEM768_CombineXWing(ss64, ctKemBuf.Ptr(), ekBuf.Ptr(), xwingSS) &&
               _DeriveVaultCekFromPassphrase(argonOut, xwingSS, salt, cek);
    DSecureZero(argonOut, sizeof(argonOut));
    DSecureZero(ss64, sizeof(ss64));
    DSecureZero(xwingSS, sizeof(xwingSS));
    dkBuf.Wipe();
    if (!ok)
    {
        DSecureZero(cek, sizeof(cek));
        if (errOut) *errOut = "X25519+ML-KEM-768 X-Wing encapsulation failed";
        return false;
    }

    // 先准备签名密钥对 (公钥需绑定进入 AAD; 绝不修改调用方 opts)
    const DWeb3KeyScheme sigScheme =
        (opts.sigScheme == DWEB3_SCHEME_SLHDSA_SHAKE128S) ? DWEB3_SCHEME_SLHDSA_SHAKE128S : DWEB3_SCHEME_MLDSA65;
    DBuffer ephemPk;
    ScopedSecretBuf ephemSk;
    const DBuffer* pkPtr = NULL;
    const DBuffer* skPtr = NULL;
    DStringA sigAlgStr;
    if (!_ResolveVaultSigner(sigScheme, opts, ephemPk, ephemSk, pkPtr, skPtr, sigAlgStr, errOut))
    {
        DSecureZero(cek, sizeof(cek));
        return false;
    }

    const DStringA saltHex = _BytesToHex(salt, 32);
    const DStringA kemCtHex = _BytesToHex(ctKemBuf.Ptr(), ctKemBuf.Len());
    const DStringA nonceHex = _BytesToHex(nonce, AESGCMSIV_NONCE_SIZE);
    const DStringA sigPkHex = _BytesToHex(pkPtr->GetBuf(), (DInt32)pkPtr->GetSize());
    const DStringA aad = _BuildVaultAad("passphrase-derived", opts.argon2MemoryKiB, opts.argon2TimeCost,
                                        opts.argon2Lanes, saltHex, kemCtHex, nonceHex, sigAlgStr.GetStr(), sigPkHex);

    DBuffer ctBuf(ptLen);
    if ((DInt32)ctBuf.GetSize() != ptLen)
    {
        DSecureZero(cek, sizeof(cek));
        if (errOut) *errOut = "Failed to allocate ciphertext buffer";
        return false;
    }
    DByte tag[AESGCMSIV_TAG_SIZE];
    DAESGCMSIV::Seal256(cek, nonce, (const DByte*)aad.GetStr(), aad.GetDataLength(),
                        (const DByte*)plaintextPayload.GetStr(), ptLen, ctBuf.GetBuf(), tag);
    DSecureZero(cek, sizeof(cek));

    const DStringA ctHex = _BytesToHex(ctBuf.GetBuf(), ptLen);
    const DStringA tagHex = _BytesToHex(tag, AESGCMSIV_TAG_SIZE);
    DByte digest32[32];
    _ComputeVaultSignDigest(aad, ctHex, tagHex, digest32);

    DBuffer outSig;
    if (!_SignVaultDigestWithKeys(sigScheme, *skPtr, digest32, outSig, errOut)) return false;

    const DStringA sigHex = _BytesToHex(outSig.GetBuf(), (DInt32)outSig.GetSize());
    outVaultJson = _FormatVaultJson("passphrase-derived", opts.argon2MemoryKiB, opts.argon2TimeCost, opts.argon2Lanes,
                                    saltHex, kemCtHex, nonceHex, ctHex, tagHex, sigAlgStr, sigPkHex, sigHex);
    return true;
}

DBool DWeb3Pqc::SealVaultForRecipientPk(const DStringA& plaintextPayload, const DBuffer& recipientXWingEk,
                                        const DWeb3VaultSealOpts& opts, DStringA& outVaultJson, DStringA* errOut)
{
    outVaultJson = DStringA();
    const DInt32 ptLen = plaintextPayload.GetDataLength();
    if (ptLen <= 0 || ptLen > kVaultMaxPlainBytes)
    {
        if (errOut) *errOut = "Backup payload is empty or exceeds 1 MiB limit";
        return false;
    }
    if ((DInt32)recipientXWingEk.GetSize() != DHYBRIDKEM_X25519_MLKEM768_EK_SIZE)
    {
        if (errOut) *errOut = "Invalid recipient X-Wing public key length (must be 1216 bytes)";
        return false;
    }

    DByte nonce[AESGCMSIV_NONCE_SIZE];
    if (!DCSPRNG::GetBytes(nonce, AESGCMSIV_NONCE_SIZE))
    {
        if (errOut) *errOut = "System CSPRNG is unavailable";
        return false;
    }

    ScopedSecretBuf ctKemBuf;
    if (!ctKemBuf.Alloc(DHYBRIDKEM_X25519_MLKEM768_CT_SIZE)) return false;

    DByte ss64[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE];
    DByte xwingSS[DHYBRIDKEM_XWING_SS_SIZE];
    DByte cek[32];
    const DBool kemOk =
        DHybridKEM::X25519MLKEM768_Encapsulate(recipientXWingEk.GetBuf(), ctKemBuf.Ptr(), ss64) &&
        DHybridKEM::X25519MLKEM768_CombineXWing(ss64, ctKemBuf.Ptr(), recipientXWingEk.GetBuf(), xwingSS) &&
        _DeriveVaultCekFromPk(xwingSS, nonce, cek);
    DSecureZero(ss64, sizeof(ss64));
    DSecureZero(xwingSS, sizeof(xwingSS));
    if (!kemOk)
    {
        DSecureZero(cek, sizeof(cek));
        if (errOut) *errOut = "Recipient public key X-Wing encapsulation failed";
        return false;
    }

    const DWeb3KeyScheme sigScheme =
        (opts.sigScheme == DWEB3_SCHEME_SLHDSA_SHAKE128S) ? DWEB3_SCHEME_SLHDSA_SHAKE128S : DWEB3_SCHEME_MLDSA65;
    DBuffer ephemPk;
    ScopedSecretBuf ephemSk;
    const DBuffer* pkPtr = NULL;
    const DBuffer* skPtr = NULL;
    DStringA sigAlgStr;
    if (!_ResolveVaultSigner(sigScheme, opts, ephemPk, ephemSk, pkPtr, skPtr, sigAlgStr, errOut))
    {
        DSecureZero(cek, sizeof(cek));
        return false;
    }

    const DStringA emptySalt;
    const DStringA kemCtHex = _BytesToHex(ctKemBuf.Ptr(), ctKemBuf.Len());
    const DStringA nonceHex = _BytesToHex(nonce, AESGCMSIV_NONCE_SIZE);
    const DStringA sigPkHex = _BytesToHex(pkPtr->GetBuf(), (DInt32)pkPtr->GetSize());
    const DStringA aad =
        _BuildVaultAad("recipient-pk", 0, 0, 0, emptySalt, kemCtHex, nonceHex, sigAlgStr.GetStr(), sigPkHex);

    DBuffer ctBuf(ptLen);
    if ((DInt32)ctBuf.GetSize() != ptLen)
    {
        DSecureZero(cek, sizeof(cek));
        return false;
    }
    DByte tag[AESGCMSIV_TAG_SIZE];
    DAESGCMSIV::Seal256(cek, nonce, (const DByte*)aad.GetStr(), aad.GetDataLength(),
                        (const DByte*)plaintextPayload.GetStr(), ptLen, ctBuf.GetBuf(), tag);
    DSecureZero(cek, sizeof(cek));

    const DStringA ctHex = _BytesToHex(ctBuf.GetBuf(), ptLen);
    const DStringA tagHex = _BytesToHex(tag, AESGCMSIV_TAG_SIZE);
    DByte digest32[32];
    _ComputeVaultSignDigest(aad, ctHex, tagHex, digest32);

    DBuffer outSig;
    if (!_SignVaultDigestWithKeys(sigScheme, *skPtr, digest32, outSig, errOut)) return false;

    const DStringA sigHex = _BytesToHex(outSig.GetBuf(), (DInt32)outSig.GetSize());
    outVaultJson = _FormatVaultJson("recipient-pk", 0, 0, 0, emptySalt, kemCtHex, nonceHex, ctHex, tagHex, sigAlgStr,
                                    sigPkHex, sigHex);
    return true;
}

DBool DWeb3Pqc::VerifyVaultSignatureOnly(DCStr vaultJson, DWeb3VaultOpenInfo& outInfo, DStringA* errOut)
{
    outInfo = DWeb3VaultOpenInfo();
    if (!vaultJson || !vaultJson[0] || (DInt32)DStdLib::strlen(vaultJson) > kVaultMaxJsonBytes)
    {
        if (errOut) *errOut = "Vault text is empty or exceeds size limit";
        return false;
    }
    DJsonValue root;
    DJson::InitValue(&root);
    if (DJson::Parse(&root, vaultJson) != DJSON_PARSE_OK)
    {
        DJson::FreeValue(&root);
        if (errOut) *errOut = "Vault JSON parse failed";
        return false;
    }
    DStringA kemMode, saltHex, kemCtHex, nonceHex, ctHex, tagHex, aad;
    DUInt32 mKiB = 0, t = 0, p = 0;
    const DBool ok =
        _VerifyVaultParsed(root, kemMode, mKiB, t, p, saltHex, kemCtHex, nonceHex, ctHex, tagHex, aad, outInfo, errOut);
    DJson::FreeValue(&root);
    return ok;
}

DBool DWeb3Pqc::OpenVaultWithPassphrase(DCStr vaultJson, DCStr passphrase, DStringA& outPlaintext,
                                        DWeb3VaultOpenInfo* outInfo, DStringA* errOut)
{
    outPlaintext = DStringA();
    if (!vaultJson || !vaultJson[0] || (DInt32)DStdLib::strlen(vaultJson) > kVaultMaxJsonBytes)
    {
        if (errOut) *errOut = "Vault text is empty or too large";
        return false;
    }
    const DInt32 pwLen = passphrase ? (DInt32)DStdLib::strlen(passphrase) : 0;
    if (pwLen <= 0 || pwLen > 512)
    {
        if (errOut) *errOut = "Please enter the backup decryption passphrase";
        return false;
    }

    DJsonValue root;
    DJson::InitValue(&root);
    if (DJson::Parse(&root, vaultJson) != DJSON_PARSE_OK)
    {
        DJson::FreeValue(&root);
        if (errOut) *errOut = "Vault JSON parse failed";
        return false;
    }

    DStringA kemMode, saltHex, kemCtHex, nonceHex, ctHex, tagHex, aad;
    DUInt32 mKiB = 0, t = 0, p = 0;
    DWeb3VaultOpenInfo info;
    const DBool sigOk =
        _VerifyVaultParsed(root, kemMode, mKiB, t, p, saltHex, kemCtHex, nonceHex, ctHex, tagHex, aad, info, errOut);
    DJson::FreeValue(&root);
    if (outInfo) *outInfo = info;
    if (!sigOk) return false;

    if (kemMode != "passphrase-derived")
    {
        if (errOut) *errOut = "This vault is sealed for a recipient public key and must be opened with the local X-Wing private key";
        return false;
    }

    DByte salt[32], nonce[AESGCMSIV_NONCE_SIZE], tag[AESGCMSIV_TAG_SIZE];
    ScopedSecretBuf kemCtBuf;
    DBuffer ctBuf;
    if (!_HexToFixed(saltHex.GetStr(), saltHex.GetDataLength(), salt, 32) ||
        !_HexToFixed(nonceHex.GetStr(), nonceHex.GetDataLength(), nonce, AESGCMSIV_NONCE_SIZE) ||
        !_HexToFixed(tagHex.GetStr(), tagHex.GetDataLength(), tag, AESGCMSIV_TAG_SIZE) ||
        !kemCtBuf.Alloc(DHYBRIDKEM_X25519_MLKEM768_CT_SIZE) ||
        !_HexToFixed(kemCtHex.GetStr(), kemCtHex.GetDataLength(), kemCtBuf.Ptr(), DHYBRIDKEM_X25519_MLKEM768_CT_SIZE) ||
        !_HexToBuffer(ctHex.GetStr(), ctHex.GetDataLength(), ctBuf, kVaultMaxPlainBytes) || ctBuf.GetSize() == 0)
    {
        if (errOut) *errOut = "Failed to hex-decode vault ciphertext fields";
        return false;
    }

    DByte argonOut[96];
    if (!DArgon2::HashIdSimple((const DByte*)passphrase, pwLen, salt, 32, t, mKiB, p, argonOut, 96))
    {
        DSecureZero(argonOut, sizeof(argonOut));
        if (errOut) *errOut = "Argon2id key derivation failed";
        return false;
    }

    ScopedSecretBuf ekBuf, dkBuf;
    if (!ekBuf.Alloc(DHYBRIDKEM_X25519_MLKEM768_EK_SIZE) || !dkBuf.Alloc(DHYBRIDKEM_X25519_MLKEM768_DK_SIZE))
    {
        DSecureZero(argonOut, sizeof(argonOut));
        return false;
    }

    DByte ss64[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE];
    DByte xwingSS[DHYBRIDKEM_XWING_SS_SIZE];
    DByte cek[32];
    const DBool kemOk =
        DHybridKEM::X25519MLKEM768_KeyGen(argonOut, argonOut + 32, argonOut + 64, ekBuf.Ptr(), dkBuf.Ptr()) &&
        DHybridKEM::X25519MLKEM768_Decapsulate(dkBuf.Ptr(), kemCtBuf.Ptr(), ss64) &&
        DHybridKEM::X25519MLKEM768_CombineXWing(ss64, kemCtBuf.Ptr(), ekBuf.Ptr(), xwingSS) &&
        _DeriveVaultCekFromPassphrase(argonOut, xwingSS, salt, cek);
    DSecureZero(argonOut, sizeof(argonOut));
    DSecureZero(ss64, sizeof(ss64));
    DSecureZero(xwingSS, sizeof(xwingSS));
    dkBuf.Wipe();
    if (!kemOk)
    {
        DSecureZero(cek, sizeof(cek));
        if (errOut) *errOut = "X-Wing hybrid decapsulation failed";
        return false;
    }

    ScopedSecretBuf ptBuf;
    if (!ptBuf.Alloc((DInt32)ctBuf.GetSize()))
    {
        DSecureZero(cek, sizeof(cek));
        return false;
    }
    const DBool openOk = DAESGCMSIV::Open256(cek, nonce, (const DByte*)aad.GetStr(), aad.GetDataLength(),
                                             ctBuf.GetBuf(), (DInt32)ctBuf.GetSize(), tag, ptBuf.Ptr());
    DSecureZero(cek, sizeof(cek));
    if (!openOk)
    {
        if (errOut) *errOut = "Incorrect passphrase or backup ciphertext authentication failed (AES-256-GCM-SIV)";
        return false;
    }

    outPlaintext = DStringA((DCStr)ptBuf.Ptr(), ptBuf.Len());
    return true;
}

DBool DWeb3Pqc::OpenVaultWithRecipientDk(DCStr vaultJson, const DBuffer& recipientXWingDk, DStringA& outPlaintext,
                                         DWeb3VaultOpenInfo* outInfo, DStringA* errOut)
{
    outPlaintext = DStringA();
    if (!vaultJson || !vaultJson[0] || (DInt32)DStdLib::strlen(vaultJson) > kVaultMaxJsonBytes)
    {
        if (errOut) *errOut = "Vault text is empty or too large";
        return false;
    }
    if ((DInt32)recipientXWingDk.GetSize() != DHYBRIDKEM_X25519_MLKEM768_DK_SIZE)
    {
        if (errOut) *errOut = "Invalid local X-Wing private key length (must be 2432 bytes)";
        return false;
    }

    DJsonValue root;
    DJson::InitValue(&root);
    if (DJson::Parse(&root, vaultJson) != DJSON_PARSE_OK)
    {
        DJson::FreeValue(&root);
        if (errOut) *errOut = "Vault JSON parse failed";
        return false;
    }
    DStringA kemMode, saltHex, kemCtHex, nonceHex, ctHex, tagHex, aad;
    DUInt32 mKiB = 0, t = 0, p = 0;
    DWeb3VaultOpenInfo info;
    const DBool sigOk =
        _VerifyVaultParsed(root, kemMode, mKiB, t, p, saltHex, kemCtHex, nonceHex, ctHex, tagHex, aad, info, errOut);
    DJson::FreeValue(&root);
    if (outInfo) *outInfo = info;
    if (!sigOk) return false;
    if (kemMode != "recipient-pk")
    {
        if (errOut) *errOut = "This vault uses passphrase encryption; please open it with the backup passphrase";
        return false;
    }

    DByte nonce[AESGCMSIV_NONCE_SIZE], tag[AESGCMSIV_TAG_SIZE];
    ScopedSecretBuf kemCtBuf;
    DBuffer ctBuf;
    if (!_HexToFixed(nonceHex.GetStr(), nonceHex.GetDataLength(), nonce, AESGCMSIV_NONCE_SIZE) ||
        !_HexToFixed(tagHex.GetStr(), tagHex.GetDataLength(), tag, AESGCMSIV_TAG_SIZE) ||
        !kemCtBuf.Alloc(DHYBRIDKEM_X25519_MLKEM768_CT_SIZE) ||
        !_HexToFixed(kemCtHex.GetStr(), kemCtHex.GetDataLength(), kemCtBuf.Ptr(), DHYBRIDKEM_X25519_MLKEM768_CT_SIZE) ||
        !_HexToBuffer(ctHex.GetStr(), ctHex.GetDataLength(), ctBuf, kVaultMaxPlainBytes) || ctBuf.GetSize() == 0)
    {
        if (errOut) *errOut = "Failed to decode vault ciphertext fields";
        return false;
    }

    // 从 dk (dk_pq[2400] || sk_x[32]) 的 ML-KEM 尾部 (dk_pq[1152..2335] = ek_pq[1184]) 与 X25519 公钥重建 ek
    // X25519 公钥可通过 DCurve25519 或直接用 DHybridKEM::X25519MLKEM768_Decapsulate + pk_x:
    // 注意: X-Wing CombineXWing 需要 pk_x[32]。因此我们在 recipient-pk 模式改用 DK 对应完整 EK:
    // 为保证零歧义，调用方可将 EK 附带或从 dk_x 推导 pk_x。此处用 DHybridKEM_Decapsulate 后
    // 需用 pk_x 计算 CombineXWing — 利用 DCurve25519 计算 pk_x。
    DByte ss64[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE];
    if (!DHybridKEM::X25519MLKEM768_Decapsulate(recipientXWingDk.GetBuf(), kemCtBuf.Ptr(), ss64))
    {
        DSecureZero(ss64, sizeof(ss64));
        if (errOut) *errOut = "X-Wing decapsulation failed";
        return false;
    }

    // 由 sk_x (dk 末 32 字节) 常数时间计算 pk_x = X25519(sk_x, basepoint 9)
    DByte pkX[X25519_KEY_SIZE];
    DCurve25519::DerivePublicKey(recipientXWingDk.GetBuf() + 2400, pkX);
    const DByte* ctX = kemCtBuf.Ptr() + 1088;

    DByte xwingSS[DHYBRIDKEM_XWING_SS_SIZE];
    DByte cek[32];
    const DBool combineOk =
        DHybridKEM::CombineXWing(ss64, ctX, pkX, xwingSS) && _DeriveVaultCekFromPk(xwingSS, nonce, cek);
    DSecureZero(ss64, sizeof(ss64));
    DSecureZero(xwingSS, sizeof(xwingSS));
    if (!combineOk)
    {
        DSecureZero(cek, sizeof(cek));
        return false;
    }

    ScopedSecretBuf ptBuf;
    if (!ptBuf.Alloc((DInt32)ctBuf.GetSize()))
    {
        DSecureZero(cek, sizeof(cek));
        return false;
    }
    const DBool openOk = DAESGCMSIV::Open256(cek, nonce, (const DByte*)aad.GetStr(), aad.GetDataLength(),
                                             ctBuf.GetBuf(), (DInt32)ctBuf.GetSize(), tag, ptBuf.Ptr());
    DSecureZero(cek, sizeof(cek));
    if (!openOk)
    {
        if (errOut) *errOut = "Local private key does not match this vault or ciphertext authentication failed";
        return false;
    }
    outPlaintext = DStringA((DCStr)ptBuf.Ptr(), ptBuf.Len());
    return true;
}

// ============================================================================
// 4. 本地口令二次加密信封 (LPLK1: Argon2id + AES-256-GCM-SIV)
//    格式: "LPLK1:<mKiB>:<t>:<p>:<saltHex64>:<nonceHex24>:<ctHex>:<tagHex32>"
// ============================================================================

DBool DWeb3Pqc::IsLocalLockedBlob(DCStr blob)
{
    return blob != NULL && DStdLib::strncmp(blob, "LPLK1:", 6) == 0;
}

DBool DWeb3Pqc::LockLocalSecret(const DStringA& plainSecret, DCStr passphrase, const DWeb3LocalLockOpts& opts,
                                DStringA& outLockedBlob, DStringA* errOut)
{
    outLockedBlob = DStringA();
    const DInt32 ptLen = plainSecret.GetDataLength();
    if (ptLen <= 0 || ptLen > 65536)
    {
        if (errOut) *errOut = "Invalid secret payload length for encryption";
        return false;
    }
    const DInt32 pwLen = passphrase ? (DInt32)DStdLib::strlen(passphrase) : 0;
    if (pwLen < 6 || pwLen > 512)
    {
        if (errOut) *errOut = "Local vault passphrase must be between 6 and 512 characters";
        return false;
    }
    if (!_ValidateArgon2Params(opts.argon2MemoryKiB, opts.argon2TimeCost, opts.argon2Lanes, errOut)) return false;

    DByte salt[32], nonce[AESGCMSIV_NONCE_SIZE], key[32];
    if (!DCSPRNG::GetBytes(salt, 32) || !DCSPRNG::GetBytes(nonce, AESGCMSIV_NONCE_SIZE))
    {
        if (errOut) *errOut = "System CSPRNG is unavailable";
        return false;
    }
    if (!DArgon2::HashIdSimple((const DByte*)passphrase, pwLen, salt, 32, opts.argon2TimeCost, opts.argon2MemoryKiB,
                               opts.argon2Lanes, key, 32))
    {
        DSecureZero(key, sizeof(key));
        if (errOut) *errOut = "Argon2id local vault key derivation failed";
        return false;
    }

    const DStringA saltHex = _BytesToHex(salt, 32);
    const DStringA nonceHex = _BytesToHex(nonce, AESGCMSIV_NONCE_SIZE);
    DStringA header("LPLK1:");
    header.Append((DInt32)opts.argon2MemoryKiB);
    header.Append(":");
    header.Append((DInt32)opts.argon2TimeCost);
    header.Append(":");
    header.Append((DInt32)opts.argon2Lanes);
    header.Append(":");
    header.Append(saltHex);
    header.Append(":");
    header.Append(nonceHex);

    DBuffer ctBuf(ptLen);
    if ((DInt32)ctBuf.GetSize() != ptLen)
    {
        DSecureZero(key, sizeof(key));
        return false;
    }
    DByte tag[AESGCMSIV_TAG_SIZE];
    DAESGCMSIV::Seal256(key, nonce, (const DByte*)header.GetStr(), header.GetDataLength(),
                        (const DByte*)plainSecret.GetStr(), ptLen, ctBuf.GetBuf(), tag);
    DSecureZero(key, sizeof(key));

    outLockedBlob = header;
    outLockedBlob.Append(":");
    outLockedBlob.Append(_BytesToHex(ctBuf.GetBuf(), ptLen));
    outLockedBlob.Append(":");
    outLockedBlob.Append(_BytesToHex(tag, AESGCMSIV_TAG_SIZE));
    return true;
}

static DBool _ParseDecU32Span(DCStr s, DInt32 len, DUInt32& out)
{
    out = 0;
    if (!s || len <= 0 || len > 10) return false;
    DUInt64 v = 0;
    for (DInt32 i = 0; i < len; ++i)
    {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10u + (DUInt64)(s[i] - '0');
        if (v > 0xFFFFFFFFULL) return false;
    }
    out = (DUInt32)v;
    return true;
}

DBool DWeb3Pqc::UnlockLocalSecret(DCStr lockedBlob, DCStr passphrase, DStringA& outPlainSecret, DStringA* errOut)
{
    outPlainSecret = DStringA();
    if (!IsLocalLockedBlob(lockedBlob))
    {
        if (errOut) *errOut = "Not a valid LPLK1 local encrypted envelope";
        return false;
    }
    const DInt32 pwLen = passphrase ? (DInt32)DStdLib::strlen(passphrase) : 0;
    if (pwLen <= 0 || pwLen > 512)
    {
        if (errOut) *errOut = "Please enter the local vault passphrase";
        return false;
    }

    // 切分 8 段: LPLK1 : mKiB : t : p : saltHex : nonceHex : ctHex : tagHex
    DCStr parts[8];
    DInt32 lens[8];
    DInt32 idx = 0;
    DCStr cur = lockedBlob;
    while (idx < 8)
    {
        DCStr start = cur;
        while (*cur && *cur != ':')
            ++cur;
        parts[idx] = start;
        lens[idx] = (DInt32)(cur - start);
        ++idx;
        if (idx < 8)
        {
            if (*cur != ':')
            {
                if (errOut) *errOut = "Incomplete LPLK1 envelope format";
                return false;
            }
            ++cur;
        }
        else if (*cur != 0)
        {
            if (errOut) *errOut = "LPLK1 envelope contains extra fields";
            return false;
        }
    }

    DUInt32 mKiB = 0, t = 0, p = 0;
    if (!_ParseDecU32Span(parts[1], lens[1], mKiB) || !_ParseDecU32Span(parts[2], lens[2], t) ||
        !_ParseDecU32Span(parts[3], lens[3], p) || !_ValidateArgon2Params(mKiB, t, p, errOut))
        return false;

    DByte salt[32], nonce[AESGCMSIV_NONCE_SIZE], tag[AESGCMSIV_TAG_SIZE];
    DBuffer ctBuf;
    if (!_HexToFixed(parts[4], lens[4], salt, 32) || !_HexToFixed(parts[5], lens[5], nonce, AESGCMSIV_NONCE_SIZE) ||
        !_HexToBuffer(parts[6], lens[6], ctBuf, 65536) || ctBuf.GetSize() == 0 ||
        !_HexToFixed(parts[7], lens[7], tag, AESGCMSIV_TAG_SIZE))
    {
        if (errOut) *errOut = "Invalid LPLK1 hex payload";
        return false;
    }

    const DInt32 headerLen = (DInt32)((parts[5] + lens[5]) - lockedBlob);
    DByte key[32];
    if (!DArgon2::HashIdSimple((const DByte*)passphrase, pwLen, salt, 32, t, mKiB, p, key, 32))
    {
        DSecureZero(key, sizeof(key));
        if (errOut) *errOut = "Argon2id unlock derivation failed";
        return false;
    }

    ScopedSecretBuf ptBuf;
    if (!ptBuf.Alloc((DInt32)ctBuf.GetSize()))
    {
        DSecureZero(key, sizeof(key));
        return false;
    }
    const DBool ok = DAESGCMSIV::Open256(key, nonce, (const DByte*)lockedBlob, headerLen, ctBuf.GetBuf(),
                                         (DInt32)ctBuf.GetSize(), tag, ptBuf.Ptr());
    DSecureZero(key, sizeof(key));
    if (!ok)
    {
        if (errOut) *errOut = "Incorrect local vault passphrase or corrupted ciphertext";
        return false;
    }
    outPlainSecret = DStringA((DCStr)ptBuf.Ptr(), ptBuf.Len());
    return true;
}
