//
//  DASymCrypt.cpp
//
//  Created by BTCWit Contributors on 20/05/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DASymCrypt.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/DRBG/DPrimeGen.h"
#include "Crypt/ECC/DECCConstTime.h"
#include "Crypt/MAC/DHMAC.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace
{

static DBool _GetTrimmedBigEndian(const DBigNumHD& bn, const DByte** outPtr, DInt32* outLen) noexcept
{
    if (bn.IsNull() || bn.GetSign() != 0) return false;
    const DByte* p = bn.GetIntData();
    DInt32 len = bn.GetDataLength();
    if (p == NULL || len <= 0) return false;
    DInt32 off = 0;
    while (off < len && p[off] == 0)
        off++;
    if (off >= len)
    {
        *outPtr = p + (len - 1);
        *outLen = 0;
        return true;
    }
    *outPtr = p + off;
    *outLen = len - off;
    return true;
}

static DBool _IsValidRsaModulus(const DBigNumHD& n) noexcept
{
    const DByte* p = NULL;
    DInt32 len = 0;
    if (!_GetTrimmedBigEndian(n, &p, &len) || len <= 0) return false;
    if ((p[len - 1] & 0x01u) == 0) return false;
    if (len == 1 && p[0] < 3u) return false;
    return true;
}

static DBool _IsValidRsaPublicKey(const DRSAKey& pub) noexcept
{
    if (!_IsValidRsaModulus(pub.modulus)) return false;
    const DByte* ePtr = NULL;
    DInt32 eLen = 0;
    if (!_GetTrimmedBigEndian(pub.exponent, &ePtr, &eLen) || eLen <= 0) return false;
    // Public exponent e must be odd, >= 3, and < n
    if ((ePtr[eLen - 1] & 0x01u) == 0) return false;
    if (eLen == 1 && ePtr[0] < 3u) return false;
    if (pub.exponent.Compare(pub.modulus) >= 0) return false;
    return true;
}

static DBool _IsValidRsaPrivateKey(const DRSAKey& priv) noexcept
{
    if (!_IsValidRsaModulus(priv.modulus)) return false;
    const DByte* dPtr = NULL;
    DInt32 dLen = 0;
    if (!_GetTrimmedBigEndian(priv.exponent, &dPtr, &dLen) || dLen <= 0) return false;
    if (dLen == 1 && dPtr[0] <= 1u) return false;
    return true;
}

// Constant-time big-endian check: input[0..inLen-1] < mod[0..modLen-1] (where mod[0] != 0 or trimmed).
static DBool _CtCiphertextLessThanMod(const DByte* in, DInt32 inLen, const DByte* mod, DInt32 modLen) noexcept
{
    if (in == NULL || mod == NULL || inLen <= 0 || modLen <= 0) return false;
    if (inLen > modLen)
    {
        const DInt32 extra = inLen - modLen;
        const DByte hiZero = DSecureCompare::IsZero(in, extra);
        const DByte loLt = DSecureCompare::LessThan(in + extra, mod, modLen);
        return (hiZero & loLt) != 0;
    }
    if (inLen == modLen)
    {
        return DSecureCompare::LessThan(in, mod, modLen) != 0;
    }
    // inLen < modLen: check if high (modLen - inLen) bytes of mod are non-zero, or low part is > in
    const DInt32 diff = modLen - inLen;
    const DByte modHiZero = DSecureCompare::IsZero(mod, diff);
    const DByte loLt = DSecureCompare::LessThan(in, mod + diff, inLen);
    return ((modHiZero ^ 1u) | loLt) != 0;
}

// Constant-time big-endian modular subtraction: out = (a - b) mod m, where a, b < m (all len bytes).
static DVoid _CtSubModBE(const DByte* a, const DByte* b, const DByte* m, DInt32 len, DByte* out, DByte* tmp) noexcept
{
    DUInt32 borrow = 0;
    for (DInt32 i = len - 1; i >= 0; i--)
    {
        const DUInt32 ai = a[i];
        const DUInt32 bi = b[i];
        const DUInt32 d = ai - bi - borrow;
        tmp[i] = (DByte)(d & 0xFFu);
        borrow = (d >> 31) & 1u;
    }
    const DUInt32 addMask = DECCConstTime::ValueBarrier_U32(0u - borrow) & 0xFFu;
    DUInt32 carry = 0;
    for (DInt32 i = len - 1; i >= 0; i--)
    {
        const DUInt32 s = (DUInt32)tmp[i] + ((DUInt32)m[i] & addMask) + carry;
        out[i] = (DByte)(s & 0xFFu);
        carry = s >> 8;
    }
}

// Constant-time big-endian modular addition: out = (a + b) mod m, where a, b < m (all len bytes).
static DVoid _CtAddModBE(const DByte* a, const DByte* b, const DByte* m, DInt32 len, DByte* out, DByte* tmp) noexcept
{
    DUInt32 carry = 0;
    for (DInt32 i = len - 1; i >= 0; i--)
    {
        const DUInt32 s = (DUInt32)a[i] + (DUInt32)b[i] + carry;
        out[i] = (DByte)(s & 0xFFu);
        carry = s >> 8;
    }
    DUInt32 borrow = 0;
    for (DInt32 i = len - 1; i >= 0; i--)
    {
        const DUInt32 d = (DUInt32)out[i] - (DUInt32)m[i] - borrow;
        tmp[i] = (DByte)(d & 0xFFu);
        borrow = (d >> 31) & 1u;
    }
    const DByte keepOut = DECCConstTime::CtLt_U32(carry, borrow);
    DECCConstTime::CMov_Bytes(keepOut, out, out, tmp, len);
}

// Subtract small integer subVal from odd big-endian integer a[0..len-1] >= 3 in constant time.
static DVoid _CtSubWordBE(const DByte* a, DInt32 len, DUInt32 subVal, DByte* out) noexcept
{
    DUInt32 borrow = subVal;
    for (DInt32 i = len - 1; i >= 0; i--)
    {
        const DUInt32 ai = a[i];
        const DUInt32 d = ai - (borrow & 0xFFu);
        const DUInt32 stepBorrow = (DUInt32)DECCConstTime::CtLt_U32(ai, borrow & 0xFFu);
        out[i] = (DByte)(d & 0xFFu);
        borrow = (borrow >> 8) + stepBorrow;
    }
}

// Constant-time Garner recombination: given vP (mod p) and vQ (mod q), computes outN = CRT(vP, vQ) mod n.
static DBool _GarnerRecombine_CT(const DByte* vP, DInt32 pLen, const DByte* vQ, DInt32 qLen, const DByte* pBytes,
                                 const DByte* qBytes, const DByte* qInvBytes, DInt32 qInvLen, const DByte* nBytes,
                                 DInt32 nLen, DByte* outN, DByte* scratch, DSizeT scratchSize) noexcept
{
    // Need: vQModP[pLen], diff[pLen], hBuf[pLen], tmpP[pLen], hqBuf[nLen], vQN[nLen], tmpN[nLen]
    const DSizeT need = 4u * (DSizeT)pLen + 3u * (DSizeT)nLen;
    if (scratchSize < need) return false;

    DByte* vQModP = scratch;
    DByte* diff = vQModP + pLen;
    DByte* hBuf = diff + pLen;
    DByte* tmpP = hBuf + pLen;
    DByte* hqBuf = tmpP + pLen;
    DByte* vQN = hqBuf + nLen;
    DByte* tmpN = vQN + nLen;

    const DByte oneByte = 0x01u;
    if (!DBigNumHD::ModMulFixed_CT(vQ, (DUInt32)qLen, &oneByte, 1u, pBytes, (DUInt32)pLen, vQModP)) return false;
    _CtSubModBE(vP, vQModP, pBytes, pLen, diff, tmpP);
    if (!DBigNumHD::ModMulFixed_CT(qInvBytes, (DUInt32)qInvLen, diff, (DUInt32)pLen, pBytes, (DUInt32)pLen, hBuf))
        return false;
    if (!DBigNumHD::ModMulFixed_CT(hBuf, (DUInt32)pLen, qBytes, (DUInt32)qLen, nBytes, (DUInt32)nLen, hqBuf))
        return false;
    if (!DBigNumHD::ModMulFixed_CT(vQ, (DUInt32)qLen, &oneByte, 1u, nBytes, (DUInt32)nLen, vQN)) return false;
    _CtAddModBE(hqBuf, vQN, nBytes, nLen, outN, tmpN);
    return true;
}

// Constant-time PKCS#1 v1.5 Type-02 unpadding + O(k log k) barrel-shift extraction (Marvin-safe):
// Scans EM = 0x00 || 0x02 || PS (len >= 8, non-zero) || 0x00 || M across full k bytes,
// shifts M to msgOut[0..mLen-1] without secret-dependent memory addressing, and returns ok (0 or 1).
static DByte _UnpadPKCS1v15Barrel_CT(const DByte* em, DInt32 k, DByte* msgOut, DByte* scratch,
                                     DUInt32* outMsgLen) noexcept
{
    const DByte b0Ok = DECCConstTime::CtEq_U32(em[0], 0x00u);
    const DByte b1Ok = DECCConstTime::CtEq_U32(em[1], 0x02u);

    DUInt32 foundSep = 0;
    DUInt32 sepIdx = 0;
    for (DInt32 idx = 2; idx < k; idx++)
    {
        const DUInt32 isZero = (DUInt32)DECCConstTime::CtEq_U32(em[idx], 0x00u);
        const DUInt32 firstZero = isZero & (foundSep ^ 1u);
        const DUInt32 mask = DECCConstTime::ValueBarrier_U32(0u - firstZero);
        sepIdx |= ((DUInt32)idx & mask);
        foundSep |= firstZero;
    }

    const DByte sepGe10 = (DByte)(DECCConstTime::CtLt_U32(sepIdx, 10u) ^ 1u);
    const DByte valid =
        (DByte)(DECCConstTime::ValueBarrier_U32((DUInt32)(b0Ok & b1Ok & (DByte)foundSep & sepGe10)) & 1u);

    const DUInt32 rawStart = sepIdx + 1u;
    const DUInt32 shiftAmt = DECCConstTime::CMov_U32(valid, rawStart, (DUInt32)k);
    *outMsgLen = (DUInt32)k - shiftAmt;

    DMemCopy(msgOut, (DSizeT)k, em, (DSizeT)k);
    for (DUInt32 step = 1u; step <= (DUInt32)k; step <<= 1)
    {
        const DByte doShift = DECCConstTime::CtEq_U32(shiftAmt & step, step);
        const DInt32 rem = k - (DInt32)step;
        for (DInt32 j = 0; j < rem; j++)
            scratch[j] = msgOut[j + (DInt32)step];
        for (DInt32 j = rem; j < k; j++)
            scratch[j] = 0;
        DECCConstTime::CMov_Bytes(doShift, msgOut, scratch, msgOut, k);
        if (step > ((DUInt32)k >> 1)) break;
    }
    // Defense-in-depth: mask msgOut to zero whenever shiftAmt >= k or valid == 0
    const DByte keepMsg = (DByte)(valid & DECCConstTime::CtLt_U32(shiftAmt, (DUInt32)k));
    const DByte keepMask = (DByte)(DECCConstTime::ValueBarrier_U32(0u - (DUInt32)keepMsg) & 0xFFu);
    for (DInt32 j = 0; j < k; j++)
        msgOut[j] = (DByte)(msgOut[j] & keepMask);
    return valid;
}

static DVoid _DeriveImplicitRejectFallback(const DByte* secretBytes, DInt32 secretLen, const DByte* ciphertext,
                                           DUInt32 ctLen, DByte* outFallback, DUInt32 outLen) noexcept
{
    static const DByte kLabel[] = "Dream-RSA-PKCS1v15-ImplicitReject-KDK-v1";
    DByte kdk[HMAC_SHA256_LEN];
    DHMAC::HMAC_SHA256(secretBytes, secretLen, kLabel, (DInt32)(sizeof(kLabel) - 1), kdk);

    DUInt32 written = 0;
    DUInt32 counter = 0;
    DByte block[HMAC_SHA256_LEN];
    DByte ctrBe[4];
    DHMAC_ctx32 ctx;
    while (written < outLen)
    {
        DByteOrder::StoreBE32(ctrBe, counter);
        DHMAC::HMAC_SHA256_Init(&ctx, kdk, HMAC_SHA256_LEN);
        DHMAC::HMAC_Update32(&ctx, ctrBe, 4);
        DHMAC::HMAC_Update32(&ctx, ciphertext, (DInt32)ctLen);
        DHMAC::HMAC_SHA256_Final(&ctx, block);
        const DUInt32 take =
            (outLen - written < (DUInt32)HMAC_SHA256_LEN) ? (outLen - written) : (DUInt32)HMAC_SHA256_LEN;
        DMemCopy(outFallback + written, take, block, take);
        written += take;
        counter++;
    }
    DHMAC::Cleanup(&ctx);
    DSecureZero(block, sizeof(block));
    DSecureZero(kdk, sizeof(kdk));
}

}  // namespace

/////////////////////////////////////////////////////////////////////////////////////////////
// RSA Public / Private Operations

DInt32 DASymCrypt::rsa_encrypt(DByte* input, DUInt32 len, DByte** output, DRSAKey& public_key)
{
    if (output == NULL) return -1;
    *output = NULL;
    if (input == NULL && len > 0) return -1;
    if (!_IsValidRsaPublicKey(public_key)) return -1;

    const DByte* nBytes = NULL;
    DInt32 modulus_length = 0;
    const DByte* eBytes = NULL;
    DInt32 eLen = 0;
    if (!_GetTrimmedBigEndian(public_key.modulus, &nBytes, &modulus_length) ||
        !_GetTrimmedBigEndian(public_key.exponent, &eBytes, &eLen))
        return -1;

    if (modulus_length < 11) return -1;
    if (len == 0) return 0;

    DByte stackPad[512];
    DByte* padded_block = (modulus_length <= (DInt32)sizeof(stackPad)) ? stackPad : (DByte*)DALLOC(modulus_length);
    if (padded_block == NULL) return -1;

    const DUInt32 maxBlockPlain = (DUInt32)(modulus_length - 11);
    const DUInt64 numBlocks64 = ((DUInt64)len + maxBlockPlain - 1ULL) / maxBlockPlain;
    if (numBlocks64 > (DUInt64)(D_INT_MAX / modulus_length))
    {
        if (padded_block != stackPad) DFREE(padded_block);
        return -1;
    }
    const DInt32 totalEncryptedSize = (DInt32)(numBlocks64 * (DUInt64)modulus_length);
    DByte* outBuf = (DByte*)DALLOC(totalEncryptedSize);
    if (outBuf == NULL)
    {
        if (padded_block != stackPad) DFREE(padded_block);
        return -1;
    }

    DInt32 encrypted_offset = 0;
    while (len > 0)
    {
        const DInt32 block_size = (len < maxBlockPlain) ? (DInt32)len : (DInt32)maxBlockPlain;
        DMemZero(padded_block, modulus_length);
        padded_block[0] = 0x00;
        padded_block[1] = 0x02;

        DBool padOk = true;
        for (DInt32 i = 2; i < (modulus_length - block_size - 1); i++)
        {
            const DByte r = DCSPRNG::GetNonZeroByte();
            if (r == 0)
            {
                padOk = false;
                break;
            }
            padded_block[i] = r;
        }
        padded_block[modulus_length - block_size - 1] = 0x00;
        DMemCopy(padded_block + (modulus_length - block_size), block_size, input, block_size);

        if (!padOk || !_CtCiphertextLessThanMod(padded_block, modulus_length, nBytes, modulus_length) ||
            !DBigNumHD::ModPowPublic(padded_block, (DUInt32)modulus_length, eBytes, (DUInt32)eLen, nBytes,
                                     (DUInt32)modulus_length, outBuf + encrypted_offset))
        {
            DSecureZero(padded_block, modulus_length);
            if (padded_block != stackPad) DFREE(padded_block);
            DSecureZero(outBuf, totalEncryptedSize);
            DFREE(outBuf);
            return -1;
        }

        encrypted_offset += modulus_length;
        len -= (DUInt32)block_size;
        input += block_size;
    }

    DSecureZero(padded_block, modulus_length);
    if (padded_block != stackPad) DFREE(padded_block);
    *output = outBuf;
    return totalEncryptedSize;
}

DInt32 DASymCrypt::rsa_decrypt(DByte* input, DUInt32 len, DByte** output, DRSAKey& private_key)
{
    if (output == NULL) return -1;
    *output = NULL;
    if (input == NULL && len > 0) return -1;
    if (!_IsValidRsaPrivateKey(private_key)) return -1;

    const DByte* nBytes = NULL;
    DInt32 modulus_length = 0;
    const DByte* dRaw = NULL;
    DInt32 dRawLen = 0;
    if (!_GetTrimmedBigEndian(private_key.modulus, &nBytes, &modulus_length) ||
        !_GetTrimmedBigEndian(private_key.exponent, &dRaw, &dRawLen))
        return -1;

    if (modulus_length < 11) return -1;
    if (len == 0) return 0;
    if ((len % (DUInt32)modulus_length) != 0) return -1;

    const DUInt32 numBlocks = len / (DUInt32)modulus_length;
    const DUInt32 maxPlainPerBlock = (DUInt32)(modulus_length - 11);
    if (maxPlainPerBlock > 0u && numBlocks > (DUInt32)(D_INT_MAX / (DInt32)maxPlainPerBlock)) return -1;
    const DInt32 maxOutCap = (DInt32)(numBlocks * maxPlainPerBlock);

    // Uniform upfront allocation BEFORE any private key operations (eliminates heap-size oracle)
    DByte* uniformOut = (DByte*)DALLOC(maxOutCap > 0 ? maxOutCap : 1);
    if (uniformOut == NULL) return -1;
    DMemZero(uniformOut, maxOutCap > 0 ? maxOutCap : 1);

    const DInt32 dPadLen = (dRawLen > modulus_length) ? dRawLen : modulus_length;
    DByte stackWs[4 * 512];
    const DSizeT wsBytes = (DSizeT)(3 * modulus_length + dPadLen);
    DByte* ws = (wsBytes <= sizeof(stackWs)) ? stackWs : (DByte*)DALLOC(wsBytes);
    if (ws == NULL)
    {
        DFREE(uniformOut);
        return -1;
    }

    DUInt32 stackBlkLens[64];
    DUInt32* blkLens = stackBlkLens;
    if (numBlocks > 64u)
    {
        if (numBlocks > (DUInt32)(D_INT_MAX / (DInt32)sizeof(DUInt32)))
        {
            if (ws != stackWs) DFREE(ws);
            DFREE(uniformOut);
            return -1;
        }
        blkLens = (DUInt32*)DALLOC((DSizeT)numBlocks * sizeof(DUInt32));
        if (blkLens == NULL)
        {
            if (ws != stackWs) DFREE(ws);
            DFREE(uniformOut);
            return -1;
        }
    }

    DByte* em = ws;
    DByte* msgBlk = em + modulus_length;
    DByte* scratch = msgBlk + modulus_length;
    DByte* dFixed = scratch + modulus_length;
    DMemZero(dFixed, dPadLen);
    DMemCopy(dFixed + (dPadLen - dRawLen), dRawLen, dRaw, dRawLen);

    DByte allOk = 1u;
    for (DUInt32 blk = 0; blk < numBlocks; blk++)
    {
        const DByte* ctBlk = input + blk * (DUInt32)modulus_length;
        const DByte inRange = (DByte)DECCConstTime::ValueBarrier_U32(
            _CtCiphertextLessThanMod(ctBlk, modulus_length, nBytes, modulus_length) ? 1u : 0u);
        if (!DBigNumHD::ModPowFixed_CT(ctBlk, (DUInt32)modulus_length, dFixed, (DUInt32)dPadLen, nBytes,
                                       (DUInt32)modulus_length, em))
        {
            DSecureZero(ws, wsBytes);
            if (ws != stackWs) DFREE(ws);
            DSecureZero(blkLens, (DSizeT)numBlocks * sizeof(DUInt32));
            if (blkLens != stackBlkLens) DFREE(blkLens);
            DSecureZero(uniformOut, maxOutCap > 0 ? maxOutCap : 1);
            DFREE(uniformOut);
            return -1;
        }

        DUInt32 blkMsgLen = 0;
        const DByte padOk = _UnpadPKCS1v15Barrel_CT(em, modulus_length, msgBlk, scratch, &blkMsgLen);
        const DByte lenOk = DECCConstTime::CtLt_U32(blkMsgLen, maxPlainPerBlock + 1u);
        allOk = (DByte)(allOk & inRange & padOk & lenOk);

        // Fixed-offset, fixed-length copy for every block (no branch on allOk or blkMsgLen during decrypt)
        if (maxPlainPerBlock > 0u)
        {
            DMemCopy(uniformOut + (DSizeT)blk * (DSizeT)maxPlainPerBlock, maxPlainPerBlock, msgBlk, maxPlainPerBlock);
        }
        blkLens[blk] = DECCConstTime::CMov_U32(lenOk, blkMsgLen, 0u);
    }

    DSecureZero(ws, wsBytes);
    if (ws != stackWs) DFREE(ws);

    if (DECCConstTime::ValueBarrier_U32((DUInt32)allOk) == 0u)
    {
        DSecureZero(blkLens, (DSizeT)numBlocks * sizeof(DUInt32));
        if (blkLens != stackBlkLens) DFREE(blkLens);
        DSecureZero(uniformOut, maxOutCap > 0 ? maxOutCap : 1);
        DFREE(uniformOut);
        return -1;
    }

    DUInt32 totalPlainLen = 0;
    for (DUInt32 blk = 0; blk < numBlocks; blk++)
    {
        const DUInt32 bLen = blkLens[blk];
        const DSizeT srcOff = (DSizeT)blk * (DSizeT)maxPlainPerBlock;
        if (bLen > 0u && (DSizeT)totalPlainLen != srcOff)
        {
            DStdLib::memmove(uniformOut + totalPlainLen, uniformOut + srcOff, (DSizeT)bLen);
        }
        totalPlainLen += bLen;
    }
    if ((DInt32)totalPlainLen < maxOutCap)
    {
        DSecureZero(uniformOut + totalPlainLen, (DSizeT)(maxOutCap - (DInt32)totalPlainLen));
    }

    DSecureZero(blkLens, (DSizeT)numBlocks * sizeof(DUInt32));
    if (blkLens != stackBlkLens) DFREE(blkLens);

    *output = uniformOut;
    return (DInt32)totalPlainLen;
}

DInt32 DASymCrypt::rsa_decrypt_crt(DByte* input, DUInt32 len, DByte** output, const DRSAPrivateKeyCRT& private_key)
{
    if (output == NULL) return -1;
    *output = NULL;
    if (input == NULL && len > 0) return -1;
    if (private_key.p.IsNull() || private_key.q.IsNull() || private_key.dp.IsNull() || private_key.dq.IsNull() ||
        private_key.qInv.IsNull() || private_key.modulus.IsNull() || private_key.e.IsNull())
        return -1;
    if (!_IsValidRsaModulus(private_key.modulus) || !_IsValidRsaModulus(private_key.p) ||
        !_IsValidRsaModulus(private_key.q))
        return -1;

    const DByte* nBytes = NULL;
    DInt32 modulus_length = 0;
    if (!_GetTrimmedBigEndian(private_key.modulus, &nBytes, &modulus_length) || modulus_length < 11) return -1;

    if (len == 0) return 0;
    if ((len % (DUInt32)modulus_length) != 0) return -1;

    const DUInt32 numBlocks = len / (DUInt32)modulus_length;
    const DUInt32 maxPlainPerBlock = (DUInt32)(modulus_length - 11);
    if (maxPlainPerBlock > 0u && numBlocks > (DUInt32)(D_INT_MAX / (DInt32)maxPlainPerBlock)) return -1;
    const DInt32 maxOutCap = (DInt32)(numBlocks * maxPlainPerBlock);

    DByte* uniformOut = (DByte*)DALLOC(maxOutCap > 0 ? maxOutCap : 1);
    if (uniformOut == NULL) return -1;
    DMemZero(uniformOut, maxOutCap > 0 ? maxOutCap : 1);

    DByte stackWs[3 * 512];
    const DSizeT wsBytes = (DSizeT)(3 * modulus_length);
    DByte* ws = (wsBytes <= sizeof(stackWs)) ? stackWs : (DByte*)DALLOC(wsBytes);
    if (ws == NULL)
    {
        DFREE(uniformOut);
        return -1;
    }

    DUInt32 stackBlkLens[64];
    DUInt32* blkLens = stackBlkLens;
    if (numBlocks > 64u)
    {
        if (numBlocks > (DUInt32)(D_INT_MAX / (DInt32)sizeof(DUInt32)))
        {
            if (ws != stackWs) DFREE(ws);
            DFREE(uniformOut);
            return -1;
        }
        blkLens = (DUInt32*)DALLOC((DSizeT)numBlocks * sizeof(DUInt32));
        if (blkLens == NULL)
        {
            if (ws != stackWs) DFREE(ws);
            DFREE(uniformOut);
            return -1;
        }
    }

    DByte* em = ws;
    DByte* msgBlk = em + modulus_length;
    DByte* scratch = msgBlk + modulus_length;

    DByte allOk = 1u;
    for (DUInt32 blk = 0; blk < numBlocks; blk++)
    {
        const DByte* ctBlk = input + blk * (DUInt32)modulus_length;
        if (!rsa_private_op_crt(ctBlk, modulus_length, em, modulus_length, private_key))
        {
            DSecureZero(ws, wsBytes);
            if (ws != stackWs) DFREE(ws);
            DSecureZero(blkLens, (DSizeT)numBlocks * sizeof(DUInt32));
            if (blkLens != stackBlkLens) DFREE(blkLens);
            DSecureZero(uniformOut, maxOutCap > 0 ? maxOutCap : 1);
            DFREE(uniformOut);
            return -1;
        }

        DUInt32 blkMsgLen = 0;
        const DByte padOk = _UnpadPKCS1v15Barrel_CT(em, modulus_length, msgBlk, scratch, &blkMsgLen);
        const DByte lenOk = DECCConstTime::CtLt_U32(blkMsgLen, maxPlainPerBlock + 1u);
        allOk = (DByte)(allOk & padOk & lenOk);

        // Fixed-offset, fixed-length copy for every block (no branch on allOk or blkMsgLen during decrypt)
        if (maxPlainPerBlock > 0u)
        {
            DMemCopy(uniformOut + (DSizeT)blk * (DSizeT)maxPlainPerBlock, maxPlainPerBlock, msgBlk, maxPlainPerBlock);
        }
        blkLens[blk] = DECCConstTime::CMov_U32(lenOk, blkMsgLen, 0u);
    }

    DSecureZero(ws, wsBytes);
    if (ws != stackWs) DFREE(ws);

    if (DECCConstTime::ValueBarrier_U32((DUInt32)allOk) == 0u)
    {
        DSecureZero(blkLens, (DSizeT)numBlocks * sizeof(DUInt32));
        if (blkLens != stackBlkLens) DFREE(blkLens);
        DSecureZero(uniformOut, maxOutCap > 0 ? maxOutCap : 1);
        DFREE(uniformOut);
        return -1;
    }

    DUInt32 totalPlainLen = 0;
    for (DUInt32 blk = 0; blk < numBlocks; blk++)
    {
        const DUInt32 bLen = blkLens[blk];
        const DSizeT srcOff = (DSizeT)blk * (DSizeT)maxPlainPerBlock;
        if (bLen > 0u && (DSizeT)totalPlainLen != srcOff)
        {
            DStdLib::memmove(uniformOut + totalPlainLen, uniformOut + srcOff, (DSizeT)bLen);
        }
        totalPlainLen += bLen;
    }
    if ((DInt32)totalPlainLen < maxOutCap)
    {
        DSecureZero(uniformOut + totalPlainLen, (DSizeT)(maxOutCap - (DInt32)totalPlainLen));
    }

    DSecureZero(blkLens, (DSizeT)numBlocks * sizeof(DUInt32));
    if (blkLens != stackBlkLens) DFREE(blkLens);

    *output = uniformOut;
    return (DInt32)totalPlainLen;
}

DBool DASymCrypt::rsa_decrypt_implicit_reject(const DByte* input, DUInt32 len, DByte* out, DUInt32 expectedOutLen,
                                              DRSAKey& private_key)
{
    if (input == NULL || out == NULL || expectedOutLen == 0) return false;
    if (!_IsValidRsaPrivateKey(private_key)) return false;

    const DByte* nBytes = NULL;
    DInt32 k = 0;
    const DByte* dRaw = NULL;
    DInt32 dRawLen = 0;
    if (!_GetTrimmedBigEndian(private_key.modulus, &nBytes, &k) ||
        !_GetTrimmedBigEndian(private_key.exponent, &dRaw, &dRawLen))
        return false;
    if (k < 11 || len != (DUInt32)k || expectedOutLen > (DUInt32)(k - 11)) return false;

    const DInt32 dPadLen = (dRawLen > k) ? dRawLen : k;
    DByte stackWs[5 * 512];
    const DSizeT wsBytes = (DSizeT)(3 * k + dPadLen) + (DSizeT)expectedOutLen;
    DByte* ws = (wsBytes <= sizeof(stackWs)) ? stackWs : (DByte*)DALLOC(wsBytes);
    if (ws == NULL) return false;

    DByte* em = ws;
    DByte* msgBlk = em + k;
    DByte* scratch = msgBlk + k;
    DByte* dFixed = scratch + k;
    DByte* synth = dFixed + dPadLen;

    DMemZero(dFixed, dPadLen);
    DMemCopy(dFixed + (dPadLen - dRawLen), dRawLen, dRaw, dRawLen);

    _DeriveImplicitRejectFallback(dFixed, dPadLen, input, len, synth, expectedOutLen);

    const DByte inRange = _CtCiphertextLessThanMod(input, k, nBytes, k) ? 1u : 0u;
    if (!DBigNumHD::ModPowFixed_CT(input, (DUInt32)k, dFixed, (DUInt32)dPadLen, nBytes, (DUInt32)k, em))
    {
        DSecureZero(ws, wsBytes);
        if (ws != stackWs) DFREE(ws);
        return false;
    }

    DUInt32 msgLen = 0;
    const DByte padOk = _UnpadPKCS1v15Barrel_CT(em, k, msgBlk, scratch, &msgLen);
    const DByte lenMatch = DECCConstTime::CtEq_U32(msgLen, expectedOutLen);
    const DByte useReal = (DByte)(inRange & padOk & lenMatch);

    DECCConstTime::CMov_Bytes(useReal, out, msgBlk, synth, (DInt32)expectedOutLen);

    DSecureZero(ws, wsBytes);
    if (ws != stackWs) DFREE(ws);
    return true;
}

DBool DASymCrypt::rsa_decrypt_crt_implicit_reject(const DByte* input, DUInt32 len, DByte* out, DUInt32 expectedOutLen,
                                                  const DRSAPrivateKeyCRT& private_key)
{
    if (input == NULL || out == NULL || expectedOutLen == 0) return false;
    if (private_key.p.IsNull() || private_key.q.IsNull() || private_key.dp.IsNull() || private_key.dq.IsNull() ||
        private_key.qInv.IsNull() || private_key.modulus.IsNull() || private_key.e.IsNull())
        return false;
    if (!_IsValidRsaModulus(private_key.modulus)) return false;

    const DByte* nBytes = NULL;
    DInt32 k = 0;
    const DByte* dpRaw = NULL;
    DInt32 dpLen = 0;
    if (!_GetTrimmedBigEndian(private_key.modulus, &nBytes, &k) ||
        !_GetTrimmedBigEndian(private_key.dp, &dpRaw, &dpLen) || dpLen <= 0)
        return false;
    if (k < 11 || len != (DUInt32)k || expectedOutLen > (DUInt32)(k - 11)) return false;

    DByte stackWs[4 * 512];
    const DSizeT wsBytes = (DSizeT)(3 * k) + (DSizeT)expectedOutLen;
    DByte* ws = (wsBytes <= sizeof(stackWs)) ? stackWs : (DByte*)DALLOC(wsBytes);
    if (ws == NULL) return false;

    DByte* em = ws;
    DByte* msgBlk = em + k;
    DByte* scratch = msgBlk + k;
    DByte* synth = scratch + k;

    _DeriveImplicitRejectFallback(dpRaw, dpLen, input, len, synth, expectedOutLen);

    const DByte inRange = _CtCiphertextLessThanMod(input, k, nBytes, k) ? 1u : 0u;
    DByte crtOk = 0u;
    if (inRange != 0u)
    {
        crtOk = rsa_private_op_crt(input, k, em, k, private_key) ? 1u : 0u;
    }
    else
    {
        DMemZero(em, k);
    }

    DUInt32 msgLen = 0;
    const DByte padOk = _UnpadPKCS1v15Barrel_CT(em, k, msgBlk, scratch, &msgLen);
    const DByte lenMatch = DECCConstTime::CtEq_U32(msgLen, expectedOutLen);
    const DByte useReal = (DByte)(inRange & crtOk & padOk & lenMatch);

    DECCConstTime::CMov_Bytes(useReal, out, msgBlk, synth, (DInt32)expectedOutLen);

    DSecureZero(ws, wsBytes);
    if (ws != stackWs) DFREE(ws);
    return true;
}

DInt32 DASymCrypt::rsa_sign(DByte* input, DUInt32 len, DByte** output, DRSAKey& private_key)
{
    if (output == NULL) return -1;
    *output = NULL;
    if (input == NULL && len > 0) return -1;
    if (!_IsValidRsaPrivateKey(private_key)) return -1;

    const DByte* nBytes = NULL;
    DInt32 modulus_length = 0;
    const DByte* dRaw = NULL;
    DInt32 dRawLen = 0;
    if (!_GetTrimmedBigEndian(private_key.modulus, &nBytes, &modulus_length) ||
        !_GetTrimmedBigEndian(private_key.exponent, &dRaw, &dRawLen))
        return -1;

    if (modulus_length < 11) return -1;
    if (len == 0) return 0;

    const DUInt32 maxBlockPlain = (DUInt32)(modulus_length - 11);
    const DUInt64 numBlocks64 = ((DUInt64)len + maxBlockPlain - 1ULL) / maxBlockPlain;
    if (numBlocks64 > (DUInt64)(D_INT_MAX / modulus_length)) return -1;
    const DInt32 totalSigSize = (DInt32)(numBlocks64 * (DUInt64)modulus_length);

    DByte* outBuf = (DByte*)DALLOC(totalSigSize);
    if (outBuf == NULL) return -1;

    const DInt32 dPadLen = (dRawLen > modulus_length) ? dRawLen : modulus_length;
    DByte stackWs[2 * 512];
    const DSizeT wsBytes = (DSizeT)(modulus_length + dPadLen);
    DByte* ws = (wsBytes <= sizeof(stackWs)) ? stackWs : (DByte*)DALLOC(wsBytes);
    if (ws == NULL)
    {
        DFREE(outBuf);
        return -1;
    }
    DByte* padded_block = ws;
    DByte* dFixed = padded_block + modulus_length;
    DMemZero(dFixed, dPadLen);
    DMemCopy(dFixed + (dPadLen - dRawLen), dRawLen, dRaw, dRawLen);

    DInt32 sigOffset = 0;
    while (len > 0)
    {
        const DInt32 block_size = (len < maxBlockPlain) ? (DInt32)len : (DInt32)maxBlockPlain;
        DMemZero(padded_block, modulus_length);
        padded_block[0] = 0x00;
        padded_block[1] = 0x01;
        for (DInt32 i = 2; i < (modulus_length - block_size - 1); i++)
            padded_block[i] = 0xFF;
        padded_block[modulus_length - block_size - 1] = 0x00;
        DMemCopy(padded_block + (modulus_length - block_size), block_size, input, block_size);

        if (!_CtCiphertextLessThanMod(padded_block, modulus_length, nBytes, modulus_length) ||
            !DBigNumHD::ModPowFixed_CT(padded_block, (DUInt32)modulus_length, dFixed, (DUInt32)dPadLen, nBytes,
                                       (DUInt32)modulus_length, outBuf + sigOffset))
        {
            DSecureZero(ws, wsBytes);
            if (ws != stackWs) DFREE(ws);
            DSecureZero(outBuf, totalSigSize);
            DFREE(outBuf);
            return -1;
        }

        sigOffset += modulus_length;
        len -= (DUInt32)block_size;
        input += block_size;
    }

    DSecureZero(ws, wsBytes);
    if (ws != stackWs) DFREE(ws);
    *output = outBuf;
    return totalSigSize;
}

DInt32 DASymCrypt::rsa_sign_crt(DByte* input, DUInt32 len, DByte** output, const DRSAPrivateKeyCRT& private_key)
{
    if (output == NULL) return -1;
    *output = NULL;
    if (input == NULL && len > 0) return -1;
    if (private_key.p.IsNull() || private_key.q.IsNull() || private_key.dp.IsNull() || private_key.dq.IsNull() ||
        private_key.qInv.IsNull() || private_key.modulus.IsNull() || private_key.e.IsNull())
        return -1;
    if (!_IsValidRsaModulus(private_key.modulus) || !_IsValidRsaModulus(private_key.p) ||
        !_IsValidRsaModulus(private_key.q))
        return -1;

    const DByte* nBytes = NULL;
    DInt32 modulus_length = 0;
    if (!_GetTrimmedBigEndian(private_key.modulus, &nBytes, &modulus_length) || modulus_length < 11) return -1;
    if (len == 0) return 0;

    const DUInt32 maxBlockPlain = (DUInt32)(modulus_length - 11);
    const DUInt64 numBlocks64 = ((DUInt64)len + maxBlockPlain - 1ULL) / maxBlockPlain;
    if (numBlocks64 > (DUInt64)(D_INT_MAX / modulus_length)) return -1;
    const DInt32 totalSigSize = (DInt32)(numBlocks64 * (DUInt64)modulus_length);

    DByte* outBuf = (DByte*)DALLOC(totalSigSize);
    if (outBuf == NULL) return -1;

    DByte stackPad[512];
    DByte* padded_block = (modulus_length <= (DInt32)sizeof(stackPad)) ? stackPad : (DByte*)DALLOC(modulus_length);
    if (padded_block == NULL)
    {
        DFREE(outBuf);
        return -1;
    }

    DInt32 sigOffset = 0;
    while (len > 0)
    {
        const DInt32 block_size = (len < maxBlockPlain) ? (DInt32)len : (DInt32)maxBlockPlain;
        DMemZero(padded_block, modulus_length);
        padded_block[0] = 0x00;
        padded_block[1] = 0x01;
        for (DInt32 i = 2; i < (modulus_length - block_size - 1); i++)
            padded_block[i] = 0xFF;
        padded_block[modulus_length - block_size - 1] = 0x00;
        DMemCopy(padded_block + (modulus_length - block_size), block_size, input, block_size);

        if (!rsa_private_op_crt(padded_block, modulus_length, outBuf + sigOffset, modulus_length, private_key))
        {
            DSecureZero(padded_block, modulus_length);
            if (padded_block != stackPad) DFREE(padded_block);
            DSecureZero(outBuf, totalSigSize);
            DFREE(outBuf);
            return -1;
        }

        sigOffset += modulus_length;
        len -= (DUInt32)block_size;
        input += block_size;
    }

    DSecureZero(padded_block, modulus_length);
    if (padded_block != stackPad) DFREE(padded_block);
    *output = outBuf;
    return totalSigSize;
}

DInt32 DASymCrypt::rsa_verify(DByte* sig, DUInt32 sig_len, DByte** output, DRSAKey& public_key)
{
    if (output == NULL) return -1;
    *output = NULL;
    if (sig == NULL && sig_len > 0) return -1;
    if (!_IsValidRsaPublicKey(public_key)) return -1;

    const DByte* nBytes = NULL;
    DInt32 modulus_length = 0;
    const DByte* eBytes = NULL;
    DInt32 eLen = 0;
    if (!_GetTrimmedBigEndian(public_key.modulus, &nBytes, &modulus_length) ||
        !_GetTrimmedBigEndian(public_key.exponent, &eBytes, &eLen))
        return -1;

    if (modulus_length < 11) return -1;
    if (sig_len == 0) return 0;
    if ((sig_len % (DUInt32)modulus_length) != 0) return -1;

    DByte stackPad[512];
    DByte* padded_block = (modulus_length <= (DInt32)sizeof(stackPad)) ? stackPad : (DByte*)DALLOC(modulus_length);
    if (padded_block == NULL) return -1;

    DInt32 out_len = 0;
    while (sig_len > 0)
    {
        if (!_CtCiphertextLessThanMod(sig, modulus_length, nBytes, modulus_length) ||
            !DBigNumHD::ModPowPublic(sig, (DUInt32)modulus_length, eBytes, (DUInt32)eLen, nBytes,
                                     (DUInt32)modulus_length, padded_block))
        {
            DSecureZero(padded_block, modulus_length);
            if (padded_block != stackPad) DFREE(padded_block);
            if (*output) DFREE(*output);
            *output = NULL;
            return -1;
        }

        if (padded_block[0] != 0x00 || padded_block[1] != 0x01)
        {
            DSecureZero(padded_block, modulus_length);
            if (padded_block != stackPad) DFREE(padded_block);
            if (*output) DFREE(*output);
            *output = NULL;
            return -1;
        }

        DInt32 i = 2;
        while (i < modulus_length && padded_block[i] == 0xFF)
            i++;

        if (i < 10 || i >= modulus_length || padded_block[i] != 0x00)
        {
            DSecureZero(padded_block, modulus_length);
            if (padded_block != stackPad) DFREE(padded_block);
            if (*output) DFREE(*output);
            *output = NULL;
            return -1;
        }
        i++;

        const DInt32 data_len = modulus_length - i;
        if (data_len > 0)
        {
            if (out_len > D_INT_MAX - data_len)
            {
                DSecureZero(padded_block, modulus_length);
                if (padded_block != stackPad) DFREE(padded_block);
                if (*output) DFREE(*output);
                *output = NULL;
                return -1;
            }
            DByte* new_out = (DByte*)DREALLOC(*output, out_len + data_len);
            if (!new_out)
            {
                DSecureZero(padded_block, modulus_length);
                if (padded_block != stackPad) DFREE(padded_block);
                if (*output) DFREE(*output);
                *output = NULL;
                return -1;
            }
            *output = new_out;
            DMemCopy(*output + out_len, data_len, padded_block + i, data_len);
            out_len += data_len;
        }

        sig_len -= (DUInt32)modulus_length;
        sig += modulus_length;
    }

    DSecureZero(padded_block, modulus_length);
    if (padded_block != stackPad) DFREE(padded_block);
    return out_len;
}

DBuffer DASymCrypt::RSA_Encrypt(const DBuffer& input, DRSAKey& public_key)
{
    if (input.GetSize() == 0) return DBuffer();
    DByte* out = NULL;
    DInt32 res = rsa_encrypt((DByte*)input.GetBuf(), input.GetSize(), &out, public_key);
    if (res <= 0 || !out) return DBuffer();
    DBuffer buf((DUInt32)res);
    if (buf.GetSize() == (DUInt32)res) DMemCopy(buf.GetBuf(), buf.GetSize(), out, res);
    DFREE(out);
    return buf;
}

DBuffer DASymCrypt::RSA_Decrypt(const DBuffer& input, DRSAKey& private_key)
{
    if (input.GetSize() == 0) return DBuffer();
    DByte* out = NULL;
    DInt32 res = rsa_decrypt((DByte*)input.GetBuf(), input.GetSize(), &out, private_key);
    if (res < 0 || (!out && res > 0)) return DBuffer();
    DBuffer buf((DUInt32)res);
    if (res > 0 && buf.GetSize() == (DUInt32)res) DMemCopy(buf.GetBuf(), buf.GetSize(), out, res);
    if (out)
    {
        DSecureZero(out, (DSizeT)(res > 0 ? res : 1));
        DFREE(out);
    }
    return buf;
}

DBuffer DASymCrypt::RSA_Decrypt(const DBuffer& input, const DRSAPrivateKeyCRT& private_key)
{
    if (input.GetSize() == 0) return DBuffer();
    DByte* out = NULL;
    DInt32 res = rsa_decrypt_crt((DByte*)input.GetBuf(), input.GetSize(), &out, private_key);
    if (res < 0 || (!out && res > 0)) return DBuffer();
    DBuffer buf((DUInt32)res);
    if (res > 0 && buf.GetSize() == (DUInt32)res) DMemCopy(buf.GetBuf(), buf.GetSize(), out, res);
    if (out)
    {
        DSecureZero(out, (DSizeT)(res > 0 ? res : 1));
        DFREE(out);
    }
    return buf;
}

DBuffer DASymCrypt::RSA_DecryptImplicitReject(const DBuffer& input, DUInt32 expectedOutLen, DRSAKey& private_key)
{
    if (input.GetSize() == 0 || expectedOutLen == 0) return DBuffer();
    DBuffer out(expectedOutLen);
    if (out.GetSize() != expectedOutLen) return DBuffer();
    if (!rsa_decrypt_implicit_reject(input.GetBuf(), input.GetSize(), out.GetBuf(), expectedOutLen, private_key))
    {
        out.SecureWipe();
        return DBuffer();
    }
    return out;
}

DBuffer DASymCrypt::RSA_DecryptImplicitReject(const DBuffer& input, DUInt32 expectedOutLen,
                                              const DRSAPrivateKeyCRT& private_key)
{
    if (input.GetSize() == 0 || expectedOutLen == 0) return DBuffer();
    DBuffer out(expectedOutLen);
    if (out.GetSize() != expectedOutLen) return DBuffer();
    if (!rsa_decrypt_crt_implicit_reject(input.GetBuf(), input.GetSize(), out.GetBuf(), expectedOutLen, private_key))
    {
        out.SecureWipe();
        return DBuffer();
    }
    return out;
}

DBuffer DASymCrypt::RSA_Sign(const DBuffer& input, DRSAKey& private_key)
{
    if (input.GetSize() == 0) return DBuffer();
    DByte* out = NULL;
    DInt32 res = rsa_sign((DByte*)input.GetBuf(), input.GetSize(), &out, private_key);
    if (res <= 0 || !out) return DBuffer();
    DBuffer buf((DUInt32)res);
    if (buf.GetSize() == (DUInt32)res) DMemCopy(buf.GetBuf(), buf.GetSize(), out, res);
    DFREE(out);
    return buf;
}

DBuffer DASymCrypt::RSA_Sign(const DBuffer& input, const DRSAPrivateKeyCRT& private_key)
{
    if (input.GetSize() == 0) return DBuffer();
    DByte* out = NULL;
    DInt32 res = rsa_sign_crt((DByte*)input.GetBuf(), input.GetSize(), &out, private_key);
    if (res <= 0 || !out) return DBuffer();
    DBuffer buf((DUInt32)res);
    if (buf.GetSize() == (DUInt32)res) DMemCopy(buf.GetBuf(), buf.GetSize(), out, res);
    DFREE(out);
    return buf;
}

DBuffer DASymCrypt::RSA_Verify(const DBuffer& sig, DRSAKey& public_key)
{
    if (sig.GetSize() == 0) return DBuffer();
    DByte* out = NULL;
    DInt32 res = rsa_verify((DByte*)sig.GetBuf(), sig.GetSize(), &out, public_key);
    if (res < 0 || (!out && res > 0)) return DBuffer();
    DBuffer buf((DUInt32)res);
    if (res > 0 && buf.GetSize() == (DUInt32)res) DMemCopy(buf.GetBuf(), buf.GetSize(), out, res);
    if (out) DFREE(out);
    return buf;
}

/////////////////////////////////////////////////////////////////////////////////////////////
// RSA Key Construction & Generation

DBool DASymCrypt::rsa_keypair_from_primes(DBigNumHD& p, DBigNumHD& q, DUInt32 e_value, DRSAKey& pubKey,
                                          DRSAKey& privKey)
{
    if (!_IsValidRsaModulus(p) || !_IsValidRsaModulus(q) || e_value < 3u || (e_value & 1u) == 0) return false;
    if (p.Compare(q) == 0) return false;

    DBigNumHD n;
    if (!n.Copy(p)) return false;
    n.Mul(q);
    if (n.IsNull() || n.IsZero()) return false;

    DBigNumHD one(1);
    DBigNumHD p_m1, q_m1;
    if (!p_m1.Copy(p) || !p_m1.Sub(one) || !q_m1.Copy(q) || !q_m1.Sub(one)) return false;

    DBigNumHD phi;
    if (!phi.Copy(p_m1)) return false;
    phi.Mul(q_m1);

    DBigNumHD e(e_value);
    if (e.Compare(n) >= 0) return false;

    DBigNumHD d;
    if (!d.Copy(e)) return false;
    d.Inv(d, phi);
    if (d.IsNull() || d.IsZero()) return false;

    if (!pubKey.modulus.Copy(n) || !pubKey.exponent.Copy(e) || !privKey.modulus.Copy(n) || !privKey.exponent.Copy(d))
    {
        pubKey.Clear();
        privKey.Clear();
        return false;
    }
    return true;
}

namespace
{

static DBool _BigNumGCD(const DBigNumHD& aIn, const DBigNumHD& bIn, DBigNumHD& outGcd)
{
    DBigNumHD a, b;
    if (!a.Copy(aIn) || !b.Copy(bIn)) return false;
    while (!b.IsZero())
    {
        DBigNumHD r;
        if (!r.Copy(a)) return false;
        r.Div(b, nullptr);
        if (!a.Copy(b) || !b.Copy(r)) return false;
    }
    return outGcd.Copy(a);
}

static DBool _GenerateTop2BitPrime(DInt32 pBits, DInt32 mrRounds, DUInt32 eValue, DBigNumHD& outPrime)
{
    if (pBits < 16 || pBits > 4096) return false;
    const DInt32 nBytes = (pBits + 7) / 8;
    const DInt32 topBitInByte = (pBits - 1) % 8;  // 0..7 (7 when pBits % 8 == 0)

    static const DUInt16 kSmallPrimes[] = { 3,   5,   7,   11,  13,  17,  19,  23,  29,  31,  37,  41,  43,  47,  53,
                                            59,  61,  67,  71,  73,  79,  83,  89,  97,  101, 103, 107, 109, 113, 127,
                                            131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199,
                                            211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283,
                                            293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383,
                                            389, 397, 401, 409, 419, 421, 431, 433, 439, 443, 449, 457, 461, 463, 467,
                                            479, 487, 491, 499, 503, 509, 521, 523, 541 };

    DByte cand[512];
    DBigNumHD eBn(eValue);
    DBigNumHD one(1);

    for (DInt32 attempt = 0; attempt < 16384; attempt++)
    {
        if (!DCSPRNG::GetBytes(cand, nBytes))
        {
            DSecureZero(cand, sizeof(cand));
            return false;
        }

        // Mask excess high bits, set top 2 bits of pBits, and set LSB = 1 (odd)
        if (topBitInByte < 7)
        {
            cand[0] &= (DByte)((1u << (topBitInByte + 1)) - 1u);
        }
        cand[0] |= (DByte)(1u << topBitInByte);
        if (topBitInByte >= 1)
        {
            cand[0] |= (DByte)(1u << (topBitInByte - 1));
        }
        else if (nBytes >= 2)
        {
            cand[1] |= 0x80u;
        }
        cand[nBytes - 1] |= 0x01u;

        // Fast small-prime trial division
        DBool composite = false;
        for (DSizeT spIdx = 0; spIdx < sizeof(kSmallPrimes) / sizeof(kSmallPrimes[0]); spIdx++)
        {
            const DUInt32 sp = kSmallPrimes[spIdx];
            DUInt32 rem = 0;
            for (DInt32 b = 0; b < nBytes; b++)
                rem = ((rem << 8) | cand[b]) % sp;
            if (rem == 0 && (nBytes > 2 || (((DUInt32)cand[0] << 8) | cand[nBytes - 1]) != sp))
            {
                composite = true;
                break;
            }
        }
        if (composite) continue;

        // Fast gcd(eValue, p - 1) == 1 check before Miller-Rabin
        DUInt64 remPm1 = 0;
        for (DInt32 b = 0; b < nBytes; b++)
        {
            const DUInt32 byteVal = (b == nBytes - 1) ? (DUInt32)(cand[b] - 1u) : (DUInt32)cand[b];
            remPm1 = ((remPm1 << 8) | byteVal) % (DUInt64)eValue;
        }
        DUInt32 gA = eValue;
        DUInt32 gB = (DUInt32)remPm1;
        while (gB != 0)
        {
            const DUInt32 t = gA % gB;
            gA = gB;
            gB = t;
        }
        if (gA != 1u) continue;

        DBigNumHD candBn;
        if (!candBn.Load(cand, (DUInt32)nBytes)) continue;
        if (!DPrimeGen::IsProbablePrime(candBn, mrRounds)) continue;

        DBigNumHD pm1, gcdChk;
        if (!pm1.Copy(candBn) || !pm1.Sub(one) || !_BigNumGCD(pm1, eBn, gcdChk)) continue;
        if (gcdChk.Compare(one) != 0) continue;

        DSecureZero(cand, sizeof(cand));
        outPrime.Swap(candBn);
        return true;
    }

    DSecureZero(cand, sizeof(cand));
    return false;
}

}  // namespace

DBool DASymCrypt::GenerateRSAKeyPair(DInt32 bits, DRSAKey& outPub, DRSAKey& outPriv, DRSAPrivateKeyCRT* outCRT,
                                     DUInt32 e_value)
{
    outPub.Clear();
    outPriv.Clear();
    if (outCRT) outCRT->Clear();

    if (bits < 256 || bits > 8192 || (bits % 2) != 0) return false;
    if (e_value < 3u || (e_value & 1u) == 0) return false;

    const DInt32 pBits = bits / 2;
    // FIPS 186-5 Table B.1: 5 MR rounds for >=1024-bit primes, 16+ rounds for extra margin
    const DInt32 mrRounds = (pBits >= 1024) ? 16 : 24;

    DBigNumHD p, q;
    if (!_GenerateTop2BitPrime(pBits, mrRounds, e_value, p)) return false;

    for (DInt32 qAttempt = 0; qAttempt < 128; qAttempt++)
    {
        if (!_GenerateTop2BitPrime(pBits, mrRounds, e_value, q)) return false;
        if (p.Compare(q) == 0) continue;

        // FIPS 186-5 §A.1.3: require |p - q| > 2^(bits/2 - 100) whenever pBits > 100
        if (pBits > 100)
        {
            DBigNumHD diff;
            if (p.Compare(q) > 0)
            {
                if (!diff.Copy(p) || !diff.Sub(q)) continue;
            }
            else
            {
                if (!diff.Copy(q) || !diff.Sub(p)) continue;
            }
            if ((DInt32)diff.BitLength() <= (pBits - 100)) continue;
        }

        DBigNumHD n;
        if (!n.Copy(p)) return false;
        n.Mul(q);
        if ((DInt32)n.BitLength() != bits) continue;

        // Carmichael lambda(n) = lcm(p - 1, q - 1) = (p - 1)(q - 1) / gcd(p - 1, q - 1)
        DBigNumHD one(1), pm1, qm1, gcdPQ, lambda;
        if (!pm1.Copy(p) || !pm1.Sub(one) || !qm1.Copy(q) || !qm1.Sub(one)) return false;
        if (!_BigNumGCD(pm1, qm1, gcdPQ) || gcdPQ.IsZero()) return false;

        DBigNumHD pm1DivGcd;
        {
            DBigNumHD tmpPm1(pm1);
            tmpPm1.Div(gcdPQ, &pm1DivGcd);
        }
        if (pm1DivGcd.IsNull() || pm1DivGcd.IsZero()) return false;
        if (!lambda.Copy(pm1DivGcd)) return false;
        lambda.Mul(qm1);

        DBigNumHD eBn(e_value);
        if (eBn.Compare(n) >= 0) return false;

        DBigNumHD d;
        if (!d.Copy(eBn)) return false;
        d.Inv(d, lambda);
        if (d.IsNull() || d.IsZero()) continue;

        // FIPS 186-5: require d > 2^(bits / 2)
        if ((DInt32)d.BitLength() <= pBits) continue;

        if (!outPub.modulus.Copy(n) || !outPub.exponent.Copy(eBn) || !outPriv.modulus.Copy(n) ||
            !outPriv.exponent.Copy(d))
        {
            outPub.Clear();
            outPriv.Clear();
            return false;
        }

        if (outCRT != NULL)
        {
            if (!crt_from_pq_d(p, q, d, eBn, *outCRT))
            {
                outPub.Clear();
                outPriv.Clear();
                outCRT->Clear();
                return false;
            }
        }
        return true;
    }

    return false;
}

/////////////////////////////////////////////////////////////////////////////////////////////
// CRT (Chinese Remainder Theorem) Constant-Time Blinded RSA Private Operation

DBool DASymCrypt::crt_from_pq_d(const DBigNumHD& p, const DBigNumHD& q, const DBigNumHD& d, const DBigNumHD& e,
                                DRSAPrivateKeyCRT& crtKey)
{
    if (!_IsValidRsaModulus(p) || !_IsValidRsaModulus(q)) return false;
    DBigNumHD pCopy, qCopy, dCopy, eCopy;
    if (!pCopy.Copy(p) || !qCopy.Copy(q) || !dCopy.Copy(d) || !eCopy.Copy(e)) return false;
    if (pCopy.IsNull() || qCopy.IsNull() || dCopy.IsNull() || eCopy.IsNull()) return false;
    if (pCopy.Compare(qCopy) == 0) return false;

    const DByte* ePtr = NULL;
    DInt32 eLen = 0;
    if (!_GetTrimmedBigEndian(eCopy, &ePtr, &eLen) || eLen <= 0 || (ePtr[eLen - 1] & 1u) == 0 ||
        (eLen == 1 && ePtr[0] < 3u))
        return false;

    DBigNumHD one(1);
    DBigNumHD pm1, qm1;
    if (!pm1.Copy(pCopy) || !pm1.Sub(one) || !qm1.Copy(qCopy) || !qm1.Sub(one)) return false;

    DBigNumHD dp, dq;
    if (!dp.Copy(dCopy) || !dq.Copy(dCopy)) return false;
    dp.Div(pm1, nullptr);
    dq.Div(qm1, nullptr);

    DBigNumHD qInv;
    if (!qInv.Copy(qCopy)) return false;
    qInv.Inv(qInv, pCopy);
    if (qInv.IsNull() || qInv.IsZero()) return false;

    DBigNumHD n;
    if (!n.Copy(pCopy)) return false;
    n.Mul(qCopy);
    if (eCopy.Compare(n) >= 0) return false;

    if (!crtKey.p.Copy(pCopy) || !crtKey.q.Copy(qCopy) || !crtKey.dp.Copy(dp) || !crtKey.dq.Copy(dq) ||
        !crtKey.qInv.Copy(qInv) || !crtKey.modulus.Copy(n) || !crtKey.e.Copy(eCopy))
    {
        crtKey.Clear();
        return false;
    }
    return true;
}

DBool DASymCrypt::rsa_private_op_crt(const DByte* c, DInt32 cLen, DByte* m, DInt32 mLen, const DRSAPrivateKeyCRT& key)
{
    if (m && mLen > 0) DStdLib::memset(m, 0, mLen);
    if (!c || cLen <= 0 || !m || mLen <= 0) return false;
    if (key.p.IsNull() || key.q.IsNull() || key.dp.IsNull() || key.dq.IsNull() || key.qInv.IsNull() ||
        key.modulus.IsNull() || key.e.IsNull())
        return false;
    if (!_IsValidRsaModulus(key.modulus) || !_IsValidRsaModulus(key.p) || !_IsValidRsaModulus(key.q)) return false;

    const DByte *nBytes = NULL, *pBytes = NULL, *qBytes = NULL, *dpRaw = NULL, *dqRaw = NULL, *qInvRaw = NULL,
                *eBytes = NULL;
    DInt32 nLen = 0, pLen = 0, qLen = 0, dpRawLen = 0, dqRawLen = 0, qInvLen = 0, eLen = 0;
    if (!_GetTrimmedBigEndian(key.modulus, &nBytes, &nLen) || !_GetTrimmedBigEndian(key.p, &pBytes, &pLen) ||
        !_GetTrimmedBigEndian(key.q, &qBytes, &qLen) || !_GetTrimmedBigEndian(key.dp, &dpRaw, &dpRawLen) ||
        !_GetTrimmedBigEndian(key.dq, &dqRaw, &dqRawLen) || !_GetTrimmedBigEndian(key.qInv, &qInvRaw, &qInvLen) ||
        !_GetTrimmedBigEndian(key.e, &eBytes, &eLen))
        return false;

    if (nLen <= 0 || pLen <= 0 || qLen <= 0 || qInvLen <= 0 || eLen <= 0) return false;
    if ((eBytes[eLen - 1] & 1u) == 0 || (eLen == 1 && eBytes[0] < 3u)) return false;
    if (mLen < nLen || cLen > 4096) return false;
    if (!_CtCiphertextLessThanMod(c, cLen, nBytes, nLen)) return false;

    const DInt32 dpLen = (dpRawLen > pLen) ? dpRawLen : pLen;
    const DInt32 dqLen = (dqRawLen > qLen) ? dqRawLen : qLen;

    // Workspace layout:
    // cPad[nLen], rBuf[nLen], rModN[nLen], rEBuf[nLen], cBlind[nLen], rInv[nLen], mBlind[nLen], mOut[nLen], cCheck[nLen] -> 9*nLen
    // pm2[pLen], rInvP[pLen], chkP[pLen], m1[pLen], dpFix[dpLen] -> 4*pLen + dpLen
    // qm2[qLen], rInvQ[qLen], chkQ[qLen], m2[qLen], dqFix[dqLen] -> 4*qLen + dqLen
    // garnerScratch: 4*pLen + 3*nLen
    const DSizeT garnerScratchBytes = 4u * (DSizeT)pLen + 3u * (DSizeT)nLen;
    const DSizeT totalWs =
        9u * (DSizeT)nLen + 4u * (DSizeT)pLen + (DSizeT)dpLen + 4u * (DSizeT)qLen + (DSizeT)dqLen + garnerScratchBytes;

    DByte stackWs[8192];
    DByte* ws = (totalWs <= sizeof(stackWs)) ? stackWs : (DByte*)DALLOC(totalWs);
    if (ws == NULL) return false;
    DMemZero(ws, totalWs);

    DByte* ptr = ws;
    DByte* cPad = ptr;
    ptr += nLen;
    DByte* rBuf = ptr;
    ptr += nLen;
    DByte* rModN = ptr;
    ptr += nLen;
    DByte* rEBuf = ptr;
    ptr += nLen;
    DByte* cBlind = ptr;
    ptr += nLen;
    DByte* rInv = ptr;
    ptr += nLen;
    DByte* mBlind = ptr;
    ptr += nLen;
    DByte* mOut = ptr;
    ptr += nLen;
    DByte* cCheck = ptr;
    ptr += nLen;

    DByte* pm2 = ptr;
    ptr += pLen;
    DByte* rInvP = ptr;
    ptr += pLen;
    DByte* chkP = ptr;
    ptr += pLen;
    DByte* m1 = ptr;
    ptr += pLen;
    DByte* dpFix = ptr;
    ptr += dpLen;

    DByte* qm2 = ptr;
    ptr += qLen;
    DByte* rInvQ = ptr;
    ptr += qLen;
    DByte* chkQ = ptr;
    ptr += qLen;
    DByte* m2 = ptr;
    ptr += qLen;
    DByte* dqFix = ptr;
    ptr += dqLen;

    DByte* garnerScratch = ptr;

    // Normalize c into fixed nLen-byte big-endian cPad
    if (cLen >= nLen)
    {
        DMemCopy(cPad, nLen, c + (cLen - nLen), nLen);
    }
    else
    {
        DMemCopy(cPad + (nLen - cLen), cLen, c, cLen);
    }

    if (dpRawLen > 0) DMemCopy(dpFix + (dpLen - dpRawLen), dpRawLen, dpRaw, dpRawLen);
    if (dqRawLen > 0) DMemCopy(dqFix + (dqLen - dqRawLen), dqRawLen, dqRaw, dqRawLen);

    _CtSubWordBE(pBytes, pLen, 2u, pm2);
    _CtSubWordBE(qBytes, qLen, 2u, qm2);

    const DByte oneByte = 0x01u;
    DBool blindOk = false;
    for (DInt32 attempt = 0; attempt < 256; attempt++)
    {
        if (!DCSPRNG::GetBytes(rBuf, nLen))
        {
            DSecureZero(ws, totalWs);
            if (ws != stackWs) DFREE(ws);
            return false;
        }
        if (!DBigNumHD::ModMulFixed_CT(rBuf, (DUInt32)nLen, &oneByte, 1u, nBytes, (DUInt32)nLen, rModN)) break;

        // Constant-time Fermat inversion modulo secret primes p and q (no variable-time Euclidean Inv!)
        if (!DBigNumHD::ModPowFixed_CT(rModN, (DUInt32)nLen, pm2, (DUInt32)pLen, pBytes, (DUInt32)pLen, rInvP)) break;
        if (!DBigNumHD::ModPowFixed_CT(rModN, (DUInt32)nLen, qm2, (DUInt32)qLen, qBytes, (DUInt32)qLen, rInvQ)) break;

        // Verify r * rInvP == 1 (mod p) and r * rInvQ == 1 (mod q) (rejects r == 0 mod p or q, and composite p/q)
        if (!DBigNumHD::ModMulFixed_CT(rModN, (DUInt32)nLen, rInvP, (DUInt32)pLen, pBytes, (DUInt32)pLen, chkP)) break;
        if (!DBigNumHD::ModMulFixed_CT(rModN, (DUInt32)nLen, rInvQ, (DUInt32)qLen, qBytes, (DUInt32)qLen, chkQ)) break;

        const DByte pOne =
            (pLen == 1) ? DECCConstTime::CtEq_U32(chkP[0], 1u)
                        : (DByte)(DSecureCompare::IsZero(chkP, pLen - 1) & DECCConstTime::CtEq_U32(chkP[pLen - 1], 1u));
        const DByte qOne =
            (qLen == 1) ? DECCConstTime::CtEq_U32(chkQ[0], 1u)
                        : (DByte)(DSecureCompare::IsZero(chkQ, qLen - 1) & DECCConstTime::CtEq_U32(chkQ[qLen - 1], 1u));
        if ((pOne & qOne) != 0u)
        {
            blindOk = true;
            break;
        }
    }

    DBool ok = blindOk;
    if (ok)
    {
        ok = DBigNumHD::ModPowPublic(rModN, (DUInt32)nLen, eBytes, (DUInt32)eLen, nBytes, (DUInt32)nLen, rEBuf);
    }
    if (ok)
    {
        ok = DBigNumHD::ModMulFixed_CT(cPad, (DUInt32)nLen, rEBuf, (DUInt32)nLen, nBytes, (DUInt32)nLen, cBlind);
    }
    if (ok)
    {
        ok = DBigNumHD::ModPowFixed_CT(cBlind, (DUInt32)nLen, dpFix, (DUInt32)dpLen, pBytes, (DUInt32)pLen, m1) &&
             DBigNumHD::ModPowFixed_CT(cBlind, (DUInt32)nLen, dqFix, (DUInt32)dqLen, qBytes, (DUInt32)qLen, m2);
    }
    if (ok)
    {
        ok = _GarnerRecombine_CT(m1, pLen, m2, qLen, pBytes, qBytes, qInvRaw, qInvLen, nBytes, nLen, mBlind,
                                 garnerScratch, garnerScratchBytes) &&
             _GarnerRecombine_CT(rInvP, pLen, rInvQ, qLen, pBytes, qBytes, qInvRaw, qInvLen, nBytes, nLen, rInv,
                                 garnerScratch, garnerScratchBytes);
    }
    if (ok)
    {
        ok = DBigNumHD::ModMulFixed_CT(mBlind, (DUInt32)nLen, rInv, (DUInt32)nLen, nBytes, (DUInt32)nLen, mOut);
    }
    if (ok)
    {
        // Bellcore CRT fault-injection defense: verify mOut^e mod n == cPad in constant time!
        ok = DBigNumHD::ModPowPublic(mOut, (DUInt32)nLen, eBytes, (DUInt32)eLen, nBytes, (DUInt32)nLen, cCheck) &&
             DSecureCompare::Equal(cCheck, cPad, nLen);
    }

    if (ok)
    {
        DMemZero(m, mLen - nLen);
        DMemCopy(m + (mLen - nLen), nLen, mOut, nLen);
    }
    else
    {
        DSecureZero(m, (DSizeT)mLen);
    }

    DSecureZero(ws, totalWs);
    if (ws != stackWs) DFREE(ws);
    return ok;
}

/////////////////////////////////////////////////////////////////////////////////////////////
// Diffie-Hellman Key Exchange (Requires odd modulus p >= 5 and peer pubkey Y in [2, p - 2])

DVoid DASymCrypt::dh_agree(DBigNumHD& p, DBigNumHD& g, DBigNumHD& random_aorb, DBigNumHD& Y)
{
    if (p.IsNull() || g.IsNull() || random_aorb.IsNull())
    {
        Y.Free();
        return;
    }
    if (p.GetSign() != 0 || g.GetSign() != 0 || random_aorb.GetSign() != 0 || !p.IsOdd())
    {
        Y.Free();
        return;
    }

    DBigNumHD one(1);
    DBigNumHD pm1;
    if (!pm1.Copy(p) || !pm1.Sub(one) || pm1.Compare(one) <= 0)
    {
        Y.Free();
        return;
    }
    if (g.Compare(one) <= 0 || g.Compare(pm1) >= 0 || random_aorb.Compare(one) <= 0)
    {
        Y.Free();
        return;
    }

    g.ModPow_CT(random_aorb, p, Y);
}

DVoid DASymCrypt::dh_finalize(DBigNumHD& p, DBigNumHD& Y, DBigNumHD& random_aorb, DBigNumHD& Z)
{
    if (p.IsNull() || Y.IsNull() || random_aorb.IsNull())
    {
        Z.Free();
        return;
    }
    if (p.GetSign() != 0 || Y.GetSign() != 0 || random_aorb.GetSign() != 0 || !p.IsOdd())
    {
        Z.Free();
        return;
    }

    DBigNumHD one(1);
    if (Y.Compare(one) <= 0 || random_aorb.Compare(one) <= 0)
    {
        Z.Free();
        return;
    }
    DBigNumHD pm1;
    if (!pm1.Copy(p) || !pm1.Sub(one) || pm1.Compare(one) <= 0)
    {
        Z.Free();
        return;
    }
    if (Y.Compare(pm1) >= 0)
    {
        Z.Free();
        return;
    }

    Y.ModPow_CT(random_aorb, p, Z);
    if (Z.Compare(one) <= 0)
    {
        Z.Free();
        return;
    }
}

DBuffer DASymCrypt::DH_Agree(const DBuffer& p, const DBuffer& g, const DBuffer& privKey)
{
    if (p.GetSize() == 0 || g.GetSize() == 0 || privKey.GetSize() == 0) return DBuffer();
    DBigNumHD pNum, gNum, privNum, yNum;
    pNum.Load(p.GetBuf(), p.GetSize());
    gNum.Load(g.GetBuf(), g.GetSize());
    privNum.Load(privKey.GetBuf(), privKey.GetSize());
    dh_agree(pNum, gNum, privNum, yNum);
    if (yNum.IsNull()) return DBuffer();
    DInt32 pLen = pNum.GetDataLength();
    if (pLen <= 0) return DBuffer();
    DBuffer out((DUInt32)pLen);
    if (out.GetSize() != (DUInt32)pLen) return DBuffer();
    yNum.Unload(out.GetBuf(), (DUInt32)pLen);
    return out;
}

DBuffer DASymCrypt::DH_Finalize(const DBuffer& p, const DBuffer& peerPub, const DBuffer& privKey)
{
    if (p.GetSize() == 0 || peerPub.GetSize() == 0 || privKey.GetSize() == 0) return DBuffer();
    DBigNumHD pNum, yNum, privNum, zNum;
    pNum.Load(p.GetBuf(), p.GetSize());
    yNum.Load(peerPub.GetBuf(), peerPub.GetSize());
    privNum.Load(privKey.GetBuf(), privKey.GetSize());
    dh_finalize(pNum, yNum, privNum, zNum);
    if (zNum.IsNull()) return DBuffer();
    DInt32 pLen = pNum.GetDataLength();
    if (pLen <= 0) return DBuffer();
    DBuffer out((DUInt32)pLen);
    if (out.GetSize() != (DUInt32)pLen) return DBuffer();
    zNum.Unload(out.GetBuf(), (DUInt32)pLen);
    return out;
}
