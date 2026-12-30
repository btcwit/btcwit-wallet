//
//  DBech32.h
//
//  Bech32 (BIP-173) + Bech32m (BIP-350) address encoding, extended BOLT-11
//  long-payload support, and SegWit v0..v16 cross-bound witness programs.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"

class DAPI DBech32
{
public:
    enum Mode
    {
        Mode_Bech32 = 1,           // BIP-173 (SegWit v0), constant = 1
        Mode_Bech32m = 0x2bc830a3  // BIP-350 (SegWit v1..v16 / Taproot), constant = 0x2bc830a3
    };

    static constexpr DInt32 MAX_BECH32_LEN = 90;      // BIP-173 / BIP-350 standard total length cap
    static constexpr DInt32 MAX_EXTENDED_LEN = 4096;  // Upper cap for EncodeEx / DecodeEx (e.g. BOLT-11)

    // Standard BIP-173 / BIP-350 5-bit payload encoding & decoding (enforces total length <= 90 chars).
    static DStringA Encode(Mode mode, const DStringA& hrp, const DByte* data, DInt32 dataLen);
    static DBool Decode(DCStr s, DStringA& hrp, DByte* out, DInt32 outCap, DInt32* outLen, Mode* mode);

    // Extended-length Bech32 / Bech32m encoding & decoding (for Lightning BOLT-11 invoices, up to maxTotalLen <= 4096).
    static DStringA EncodeEx(Mode mode, const DStringA& hrp, const DByte* data, DInt32 dataLen,
                             DInt32 maxTotalLen = MAX_EXTENDED_LEN);
    static DBool DecodeEx(DCStr s, DStringA& hrp, DByte* out, DInt32 outCap, DInt32* outLen, Mode* mode,
                          DInt32 maxTotalLen = MAX_EXTENDED_LEN);

    // High-level SegWit witness-program address API (BIP-173 + BIP-350 cross-bound):
    //   - witnessVer in [0, 16], progLen in [2, 40]
    //   - witnessVer == 0 requires Mode_Bech32 AND progLen in {20, 32} (P2WPKH / P2WSH)
    //   - witnessVer in [1, 16] requires Mode_Bech32m (e.g. Taproot v1)
    static DStringA EncodeSegWit(const DStringA& hrp, DInt32 witnessVer, const DByte* prog, DInt32 progLen);
    static DStringA EncodeSegWit(const DStringA& hrp, DInt32 witnessVer, const DBuffer& prog);

    static DBool DecodeSegWit(DCStr addr, const DStringA& expectedHrp, DInt32* outWitnessVer, DByte* outProg,
                              DInt32 outProgCap, DInt32* outProgLen);
    static DBool DecodeSegWit(DCStr addr, const DStringA& expectedHrp, DInt32* outWitnessVer, DBuffer& outProg);

    // 8-bit <-> 5-bit packing helpers
    static DInt32 Convert8To5(const DByte* in, DInt32 inLen, DByte* out, DInt32 outCap);
    static DInt32 Convert5To8(const DByte* in, DInt32 inLen, DByte* out, DInt32 outCap, DBool strict);
};
