//
//  DBech32.cpp
//
//  Bech32 (BIP-173) + Bech32m (BIP-350). 标准 BCH-based checksum + 5-bit
//  alphabet. 实现照 BIP 参考 Python / C 端口.
//

#include "DBech32.h"
#include "Base/DStdLib.h"

namespace
{

// Bech32 alphabet (BIP-173): "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
// 32 chars, no 1/b/i/o.
static const DChar kAlphabet[33] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

// Reverse table — kCharset[c] = 5-bit value, or -1 if invalid char.
static const DInt8 kCharset[128] = { -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                                     -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                                     -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 15, -1, 10, 17, 21, 20, 26, 30, 7,
                                     5,  -1, -1, -1, -1, -1, -1, -1, 29, -1, 24, 13, 25, 9,  8,  23, -1, 18, 22,
                                     31, 27, 19, -1, 1,  0,  3,  16, 11, 28, 12, 14, 6,  4,  2,  -1, -1, -1, -1,
                                     -1, -1, 29, -1, 24, 13, 25, 9,  8,  23, -1, 18, 22, 31, 27, 19, -1, 1,  0,
                                     3,  16, 11, 28, 12, 14, 6,  4,  2,  -1, -1, -1, -1, -1 };

// 32-entry compile-time BCH generator lookup table (replaces 5-branch inner loop + 256B stack copy).
static constexpr DUInt32 PolyGenEntry(DUInt32 top) noexcept
{
    return ((top & 1u) ? 0x3b6a57b2u : 0u) ^ ((top & 2u) ? 0x26508e6du : 0u) ^ ((top & 4u) ? 0x1ea119fau : 0u) ^
           ((top & 8u) ? 0x3d4233ddu : 0u) ^ ((top & 16u) ? 0x2a1462b3u : 0u);
}

static constexpr DUInt32 kGenLut[32] = { PolyGenEntry(0),  PolyGenEntry(1),  PolyGenEntry(2),  PolyGenEntry(3),
                                         PolyGenEntry(4),  PolyGenEntry(5),  PolyGenEntry(6),  PolyGenEntry(7),
                                         PolyGenEntry(8),  PolyGenEntry(9),  PolyGenEntry(10), PolyGenEntry(11),
                                         PolyGenEntry(12), PolyGenEntry(13), PolyGenEntry(14), PolyGenEntry(15),
                                         PolyGenEntry(16), PolyGenEntry(17), PolyGenEntry(18), PolyGenEntry(19),
                                         PolyGenEntry(20), PolyGenEntry(21), PolyGenEntry(22), PolyGenEntry(23),
                                         PolyGenEntry(24), PolyGenEntry(25), PolyGenEntry(26), PolyGenEntry(27),
                                         PolyGenEntry(28), PolyGenEntry(29), PolyGenEntry(30), PolyGenEntry(31) };

static inline DUInt32 PolymodStep(DUInt32 chk, DByte val) noexcept
{
    return ((chk & 0x1ffffffu) << 5) ^ (DUInt32)val ^ kGenLut[chk >> 25];
}

// Stream HRP expansion (high 3 bits || 0 || low 5 bits) directly into BCH accumulator.
static DUInt32 PolymodHrp(const DChar* hrpLower, DInt32 hrpLen) noexcept
{
    DUInt32 chk = 1u;
    for (DInt32 i = 0; i < hrpLen; ++i)
    {
        chk = PolymodStep(chk, (DByte)((DByte)hrpLower[i] >> 5));
    }
    chk = PolymodStep(chk, 0u);
    for (DInt32 i = 0; i < hrpLen; ++i)
    {
        chk = PolymodStep(chk, (DByte)((DByte)hrpLower[i] & 31u));
    }
    return chk;
}

static DVoid CreateChecksumStreaming(DBech32::Mode mode, const DChar* hrpLower, DInt32 hrpLen, const DByte* data,
                                     DInt32 dataLen, DByte chkOut[6]) noexcept
{
    DUInt32 chk = PolymodHrp(hrpLower, hrpLen);
    for (DInt32 i = 0; i < dataLen; ++i)
    {
        chk = PolymodStep(chk, data[i]);
    }
    for (DInt32 i = 0; i < 6; ++i)
    {
        chk = PolymodStep(chk, 0u);
    }
    DUInt32 m = chk ^ (DUInt32)mode;
    for (DInt32 i = 0; i < 6; ++i)
    {
        chkOut[i] = (DByte)((m >> (5 * (5 - i))) & 31u);
    }
}

}  // namespace

DStringA DBech32::Encode(Mode mode, const DStringA& hrp, const DByte* data, DInt32 dataLen)
{
    return EncodeEx(mode, hrp, data, dataLen, MAX_BECH32_LEN);
}

DStringA DBech32::EncodeEx(Mode mode, const DStringA& hrp, const DByte* data, DInt32 dataLen, DInt32 maxTotalLen)
{
    if (mode != Mode_Bech32 && mode != Mode_Bech32m) return DStringA("");
    if (maxTotalLen < 8 || maxTotalLen > MAX_EXTENDED_LEN) return DStringA("");

    DInt32 hrpLen = hrp.GetDataLength();
    if (hrpLen < 1 || hrpLen > 83) return DStringA("");
    if (dataLen < 0 || dataLen > MAX_EXTENDED_LEN || (data == NULL && dataLen > 0)) return DStringA("");

    DInt32 totalLen = hrpLen + 1 + dataLen + 6;
    if (totalLen > maxTotalLen) return DStringA("");

    // Validate 5-bit payload range before checksum computation
    for (DInt32 i = 0; i < dataLen; ++i)
    {
        if (data[i] >= 32u) return DStringA("");
    }

    // BIP-173: HRP characters must be in [33, 126], must not mix upper and lower case,
    // and checksum is computed over lowercased HRP.
    DChar hrpLower[84];
    DBool sawLower = false;
    DBool sawUpper = false;
    for (DInt32 i = 0; i < hrpLen; ++i)
    {
        DByte uch = (DByte)hrp[i];
        if (uch < 33u || uch > 126u) return DStringA("");
        DChar c = (DChar)uch;
        if (c >= 'a' && c <= 'z')
        {
            sawLower = true;
        }
        else if (c >= 'A' && c <= 'Z')
        {
            sawUpper = true;
            c = (DChar)(c + ('a' - 'A'));
        }
        hrpLower[i] = c;
    }
    if (sawLower && sawUpper) return DStringA("");
    hrpLower[hrpLen] = 0;

    DByte chk[6];
    CreateChecksumStreaming(mode, hrpLower, hrpLen, data, dataLen, chk);

    DStringA out;
    DChar* buf = out.GetBuffer(totalLen);
    if (buf == NULL) return DStringA("");

    DInt32 p = 0;
    for (DInt32 i = 0; i < hrpLen; ++i)
        buf[p++] = hrpLower[i];
    buf[p++] = '1';
    for (DInt32 i = 0; i < dataLen; ++i)
        buf[p++] = kAlphabet[data[i]];
    for (DInt32 i = 0; i < 6; ++i)
        buf[p++] = kAlphabet[chk[i]];
    out.ReleaseBuffer(p);
    return out;
}

DBool DBech32::Decode(DCStr s, DStringA& hrp, DByte* out, DInt32 outCap, DInt32* outLen, Mode* mode)
{
    return DecodeEx(s, hrp, out, outCap, outLen, mode, MAX_BECH32_LEN);
}

DBool DBech32::DecodeEx(DCStr s, DStringA& hrp, DByte* out, DInt32 outCap, DInt32* outLen, Mode* mode,
                        DInt32 maxTotalLen)
{
    if (outLen != NULL) *outLen = 0;
    if (mode != NULL) *mode = (Mode)0;
    if (out != NULL && outCap > 0) DSecureZero(out, (DSizeT)outCap);
    hrp = DStringA("");

    if (s == NULL || outCap < 0 || maxTotalLen < 8 || maxTotalLen > MAX_EXTENDED_LEN) return false;
    if (out == NULL && outCap > 0) return false;

    // Bounded length scan up to maxTotalLen + 1 so arbitrarily long untrusted inputs reject in O(maxTotalLen)
    DInt32 sLen = 0;
    DBool hasLower = false;
    DBool hasUpper = false;
    DInt32 sepIdx = -1;
    while (s[sLen] != '\0')
    {
        if (sLen >= maxTotalLen) return false;
        DByte uch = (DByte)s[sLen];
        if (uch < 33u || uch > 126u) return false;
        if (uch >= 'a' && uch <= 'z') hasLower = true;
        if (uch >= 'A' && uch <= 'Z') hasUpper = true;
        if (uch == '1') sepIdx = sLen;
        ++sLen;
    }

    if (sLen < 8 || (hasLower && hasUpper)) return false;
    if (sepIdx < 1 || sepIdx > 83) return false;

    DInt32 hrpLen = sepIdx;
    DInt32 dataLen = sLen - sepIdx - 1;
    if (dataLen < 6) return false;

    DInt32 dataOnly = dataLen - 6;
    if (out != NULL && dataOnly > outCap) return false;

    DChar hrpLower[84];
    for (DInt32 i = 0; i < hrpLen; ++i)
    {
        DChar c = s[i];
        if (c >= 'A' && c <= 'Z') c = (DChar)(c + ('a' - 'A'));
        hrpLower[i] = c;
    }
    hrpLower[hrpLen] = 0;

    // Single-pass streaming decode + BCH polymod verification (supports both Bech32 and Bech32m)
    DUInt32 chk = PolymodHrp(hrpLower, hrpLen);
    for (DInt32 i = 0; i < dataLen; ++i)
    {
        DByte uch = (DByte)s[sepIdx + 1 + i];
        DInt8 v = (uch < 128u) ? kCharset[uch] : (DInt8)-1;
        if (v < 0)
        {
            if (out != NULL && outCap > 0) DSecureZero(out, (DSizeT)outCap);
            DSecureZero(hrpLower, sizeof(hrpLower));
            return false;
        }
        chk = PolymodStep(chk, (DByte)v);
        if (i < dataOnly && out != NULL)
        {
            out[i] = (DByte)v;
        }
    }

    Mode detected;
    if (chk == (DUInt32)Mode_Bech32)
    {
        detected = Mode_Bech32;
    }
    else if (chk == (DUInt32)Mode_Bech32m)
    {
        detected = Mode_Bech32m;
    }
    else
    {
        if (out != NULL && outCap > 0) DSecureZero(out, (DSizeT)outCap);
        DSecureZero(hrpLower, sizeof(hrpLower));
        return false;
    }

    DChar* hrpBuf = hrp.GetBuffer(hrpLen);
    if (hrpBuf == NULL)
    {
        if (out != NULL && outCap > 0) DSecureZero(out, (DSizeT)outCap);
        DSecureZero(hrpLower, sizeof(hrpLower));
        return false;
    }
    DStdLib::memcpy(hrpBuf, hrpLower, (DSizeT)hrpLen);
    hrp.ReleaseBuffer(hrpLen);

    if (mode != NULL) *mode = detected;
    if (outLen != NULL) *outLen = dataOnly;
    DSecureZero(hrpLower, sizeof(hrpLower));
    return true;
}

DStringA DBech32::EncodeSegWit(const DStringA& hrp, DInt32 witnessVer, const DByte* prog, DInt32 progLen)
{
    if (witnessVer < 0 || witnessVer > 16) return DStringA("");
    if (prog == NULL || progLen < 2 || progLen > 40) return DStringA("");
    if (witnessVer == 0 && progLen != 20 && progLen != 32) return DStringA("");

    DByte data5[68];
    data5[0] = (DByte)witnessVer;
    DInt32 convLen = Convert8To5(prog, progLen, data5 + 1, (DInt32)(sizeof(data5) - 1));
    if (convLen <= 0)
    {
        DSecureZero(data5, sizeof(data5));
        return DStringA("");
    }

    Mode mode = (witnessVer == 0) ? Mode_Bech32 : Mode_Bech32m;
    DStringA res = Encode(mode, hrp, data5, 1 + convLen);
    DSecureZero(data5, sizeof(data5));
    return res;
}

DStringA DBech32::EncodeSegWit(const DStringA& hrp, DInt32 witnessVer, const DBuffer& prog)
{
    if (prog.GetSize() > 40u) return DStringA("");
    return EncodeSegWit(hrp, witnessVer, prog.GetBuf(), (DInt32)prog.GetSize());
}

DBool DBech32::DecodeSegWit(DCStr addr, const DStringA& expectedHrp, DInt32* outWitnessVer, DByte* outProg,
                            DInt32 outProgCap, DInt32* outProgLen)
{
    if (outWitnessVer != NULL) *outWitnessVer = -1;
    if (outProgLen != NULL) *outProgLen = 0;
    if (outProg != NULL && outProgCap > 0) DSecureZero(outProg, (DSizeT)outProgCap);

    if (addr == NULL || outProgCap < 0 || (outProg == NULL && outProgCap > 0)) return false;
    DInt32 expHrpLen = expectedHrp.GetDataLength();
    if (expHrpLen < 1 || expHrpLen > 83) return false;

    DStringA decodedHrp;
    DByte data5[84];
    DInt32 data5Len = 0;
    Mode detectedMode = (Mode)0;
    if (!Decode(addr, decodedHrp, data5, (DInt32)sizeof(data5), &data5Len, &detectedMode))
    {
        DSecureZero(data5, sizeof(data5));
        return false;
    }

    // Case-insensitive match against expectedHrp (Decode returns lowercased decodedHrp)
    if (decodedHrp.GetDataLength() != expHrpLen)
    {
        DSecureZero(data5, sizeof(data5));
        return false;
    }
    for (DInt32 i = 0; i < expHrpLen; ++i)
    {
        DChar ec = expectedHrp[i];
        if (ec >= 'A' && ec <= 'Z') ec = (DChar)(ec + ('a' - 'A'));
        if (decodedHrp[i] != ec)
        {
            DSecureZero(data5, sizeof(data5));
            return false;
        }
    }

    // BIP-173 / BIP-350: require witness version + non-empty 5-bit program
    if (data5Len < 2)
    {
        DSecureZero(data5, sizeof(data5));
        return false;
    }
    DInt32 ver = (DInt32)data5[0];
    if (ver > 16)
    {
        DSecureZero(data5, sizeof(data5));
        return false;
    }
    if ((ver == 0 && detectedMode != Mode_Bech32) || (ver >= 1 && detectedMode != Mode_Bech32m))
    {
        DSecureZero(data5, sizeof(data5));
        return false;
    }

    DByte progBuf[40];
    DInt32 progLen = Convert5To8(data5 + 1, data5Len - 1, progBuf, (DInt32)sizeof(progBuf), true);
    DSecureZero(data5, sizeof(data5));
    if (progLen < 2 || progLen > 40)
    {
        DSecureZero(progBuf, sizeof(progBuf));
        return false;
    }
    if (ver == 0 && progLen != 20 && progLen != 32)
    {
        DSecureZero(progBuf, sizeof(progBuf));
        return false;
    }
    if (outProg != NULL)
    {
        if (progLen > outProgCap)
        {
            DSecureZero(progBuf, sizeof(progBuf));
            return false;
        }
        DStdLib::memcpy(outProg, progBuf, (DSizeT)progLen);
    }

    if (outWitnessVer != NULL) *outWitnessVer = ver;
    if (outProgLen != NULL) *outProgLen = progLen;
    DSecureZero(progBuf, sizeof(progBuf));
    return true;
}

DBool DBech32::DecodeSegWit(DCStr addr, const DStringA& expectedHrp, DInt32* outWitnessVer, DBuffer& outProg)
{
    outProg.SecureWipe();
    DByte progBuf[40];
    DInt32 progLen = 0;
    if (!DecodeSegWit(addr, expectedHrp, outWitnessVer, progBuf, (DInt32)sizeof(progBuf), &progLen))
    {
        DSecureZero(progBuf, sizeof(progBuf));
        return false;
    }
    outProg = DBuffer(progBuf, (DUInt32)progLen);
    DSecureZero(progBuf, sizeof(progBuf));
    return outProg.GetSize() == (DUInt32)progLen;
}

DInt32 DBech32::Convert8To5(const DByte* in, DInt32 inLen, DByte* out, DInt32 outCap)
{
    if (out != NULL && outCap > 0) DSecureZero(out, (DSizeT)outCap);
    if (inLen < 0 || outCap < 0) return -1;
    if (inLen > 0 && in == NULL) return -1;
    if (out == NULL && outCap > 0) return -1;
    if (inLen == 0) return 0;

    DUInt32 acc = 0;
    DInt32 bits = 0;
    DInt32 written = 0;
    const DUInt32 maxv = 31;
    for (DInt32 i = 0; i < inLen; i++)
    {
        acc = (acc << 8) | (DUInt32)in[i];
        bits += 8;
        while (bits >= 5)
        {
            bits -= 5;
            if (written >= outCap)
            {
                if (out != NULL && outCap > 0) DSecureZero(out, (DSizeT)outCap);
                return -1;
            }
            out[written++] = (DByte)((acc >> bits) & maxv);
        }
    }
    if (bits > 0)
    {
        if (written >= outCap)
        {
            if (out != NULL && outCap > 0) DSecureZero(out, (DSizeT)outCap);
            return -1;
        }
        out[written++] = (DByte)((acc << (5 - bits)) & maxv);
    }
    return written;
}

DInt32 DBech32::Convert5To8(const DByte* in, DInt32 inLen, DByte* out, DInt32 outCap, DBool strict)
{
    if (out != NULL && outCap > 0) DSecureZero(out, (DSizeT)outCap);
    if (inLen < 0 || outCap < 0) return -1;
    if (inLen > 0 && in == NULL) return -1;
    if (out == NULL && outCap > 0) return -1;
    if (inLen == 0) return 0;

    DUInt32 acc = 0;
    DInt32 bits = 0;
    DInt32 written = 0;
    for (DInt32 i = 0; i < inLen; i++)
    {
        if (in[i] >= 32)
        {
            if (out != NULL && outCap > 0) DSecureZero(out, (DSizeT)outCap);
            return -1;
        }
        acc = (acc << 5) | (DUInt32)in[i];
        bits += 5;
        while (bits >= 8)
        {
            bits -= 8;
            if (written >= outCap)
            {
                if (out != NULL && outCap > 0) DSecureZero(out, (DSizeT)outCap);
                return -1;
            }
            out[written++] = (DByte)((acc >> bits) & 0xFF);
        }
    }
    if (strict)
    {
        if (bits >= 5)
        {
            if (out != NULL && outCap > 0) DSecureZero(out, (DSizeT)outCap);
            return -1;
        }
        if (((acc << (8 - bits)) & 0xFF) != 0)
        {
            if (out != NULL && outCap > 0) DSecureZero(out, (DSizeT)outCap);
            return -1;
        }
    }
    return written;
}
