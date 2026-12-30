//
//  DBtcSpv.cpp —— 比特币 SPV 80 字节区块头链与 PoW 校验实现
//  Created by BTCWit Contributors.
//

#include "DBtcSpv.h"
#include "Base/DStdLib.h"
#include "Crypt/Hash/DDigest.h"

namespace
{
static const char kHexLower[] = "0123456789abcdef";

static DUInt32 _ReadU32LE(const DByte* p)
{
    return (DUInt32)p[0] | ((DUInt32)p[1] << 8) | ((DUInt32)p[2] << 16) | ((DUInt32)p[3] << 24);
}

static DStringA _Hash32WireToDisplayHex(const DByte wireLE[32])
{
    char out[65];
    for (DInt32 i = 0; i < 32; ++i)
    {
        const DByte b = wireLE[31 - i];
        out[i * 2] = kHexLower[(b >> 4) & 0x0Fu];
        out[i * 2 + 1] = kHexLower[b & 0x0Fu];
    }
    out[64] = 0;
    return DStringA(out);
}

static DInt32 _HexNibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static DBool _DecodeHexExact(DCStr hex, DByte* out, DInt32 byteLen)
{
    if (!hex || !out || byteLen <= 0) return false;
    DStringA s(hex);
    s.Trim();
    if (s.GetDataLength() != byteLen * 2) return false;
    for (DInt32 i = 0; i < byteLen; ++i)
    {
        const DInt32 hi = _HexNibble(s.GetStr()[i * 2]);
        const DInt32 lo = _HexNibble(s.GetStr()[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (DByte)((hi << 4) | lo);
    }
    return true;
}
static DUInt32 _NetworkPowLimitBits(DBtcNetwork net)
{
    switch (net)
    {
        case DBTC_NET_SIGNET:
            return 0x1e0377aeu;
        case DBTC_NET_REGTEST:
            return 0x207fffffu;
        default:
            return 0x1d00ffffu;  // Mainnet / Testnet3 / Testnet4 powLimit
    }
}

static DBool _IsBE256Leq(const DByte a[32], const DByte b[32])
{
    for (DInt32 i = 0; i < 32; ++i)
    {
        if (a[i] < b[i]) return true;
        if (a[i] > b[i]) return false;
    }
    return true;
}
}  // namespace

DBtcBlockHeaderInfo::DBtcBlockHeaderInfo() : valid(false), powValid(false), version(0), timestamp(0), bits(0), nonce(0)
{
}

DBtcSpvCheckpoint DBtcSpv::GetMainnetHalving840kCheckpoint()
{
    DBtcSpvCheckpoint cp;
    cp.height = 840000ULL;
    cp.blockHashHex = "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5";
    cp.timestamp = 1713571767u;
    cp.bits = 0x17034219u;
    return cp;
}

DBtcSpvCheckpoint DBtcSpv::GetMainnetGenesisCheckpoint()
{
    DBtcSpvCheckpoint cp;
    cp.height = 0ULL;
    cp.blockHashHex = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
    cp.timestamp = 1231006505u;
    cp.bits = 0x1d00ffffu;
    return cp;
}

DBtcSpvCheckpoint DBtcSpv::GetGenesisCheckpoint(DBtcNetwork net)
{
    DBtcSpvCheckpoint cp;
    cp.height = 0ULL;
    switch (net)
    {
        case DBTC_NET_TESTNET3:
            cp.blockHashHex = "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943";
            cp.timestamp = 1296688602u;
            cp.bits = 0x1d00ffffu;
            return cp;
        case DBTC_NET_TESTNET4:
            cp.blockHashHex = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043";
            cp.timestamp = 1714777860u;
            cp.bits = 0x1d00ffffu;
            return cp;
        case DBTC_NET_SIGNET:
            cp.blockHashHex = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6";
            cp.timestamp = 1598918400u;
            cp.bits = 0x1e0377aeu;
            return cp;
        case DBTC_NET_REGTEST:
            cp.blockHashHex = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
            cp.timestamp = 1296688602u;
            cp.bits = 0x207fffffu;
            return cp;
        default:
            return GetMainnetGenesisCheckpoint();
    }
}

DBool DBtcSpv::CompactBitsToTarget256(DUInt32 nBits, DByte outTargetBE[32])
{
    if (!outTargetBE) return false;
    DStdLib::memset(outTargetBE, 0, 32);

    const DUInt32 exp = (nBits >> 24) & 0xFFu;
    const DUInt32 mant = nBits & 0x007FFFFFu;
    // Bitcoin Core arith_uint256::SetCompact: 负数标志 (0x00800000) 或零尾数或移位溢出均非法
    if (mant == 0u || (nBits & 0x00800000u) != 0u) return false;
    if (exp > 34u || (exp == 34u && mant > 0x000000FFu) || (exp == 33u && mant > 0x0000FFFFu)) return false;

    if (exp <= 3u)
    {
        const DUInt32 shifted = mant >> (8u * (3u - exp));
        if (shifted == 0u) return false;
        outTargetBE[29] = (DByte)((shifted >> 16) & 0xFFu);
        outTargetBE[30] = (DByte)((shifted >> 8) & 0xFFu);
        outTargetBE[31] = (DByte)(shifted & 0xFFu);
        return true;
    }

    const DInt32 byteShift = (DInt32)(exp - 3u);  // 距末尾 (字节 31) 向左偏移 byteShift 字节
    const DByte m0 = (DByte)((mant >> 16) & 0xFFu);
    const DByte m1 = (DByte)((mant >> 8) & 0xFFu);
    const DByte m2 = (DByte)(mant & 0xFFu);
    const DInt32 pos2 = 31 - byteShift;
    const DInt32 pos1 = pos2 - 1;
    const DInt32 pos0 = pos2 - 2;
    if (pos2 >= 0 && pos2 < 32) outTargetBE[pos2] = m2;
    if (pos1 >= 0 && pos1 < 32) outTargetBE[pos1] = m1;
    if (pos0 >= 0 && pos0 < 32) outTargetBE[pos0] = m0;
    return true;
}

DBool DBtcSpv::VerifyHeader80(const DByte header80[DBTC_BLOCK_HEADER_SIZE], DBtcBlockHeaderInfo& outInfo,
                              DStringA* errOut, DBtcNetwork net)
{
    outInfo = DBtcBlockHeaderInfo();
    if (errOut) errOut->Empty();
    if (!header80)
    {
        if (errOut) *errOut = "Block header data is empty";
        return false;
    }

    outInfo.version = (DInt32)_ReadU32LE(header80);
    outInfo.prevBlockHashHex = _Hash32WireToDisplayHex(header80 + 4);
    outInfo.merkleRootHex = _Hash32WireToDisplayHex(header80 + 36);
    outInfo.timestamp = _ReadU32LE(header80 + 68);
    outInfo.bits = _ReadU32LE(header80 + 72);
    outInfo.nonce = _ReadU32LE(header80 + 76);

    DByte h1[32], h2Wire[32], h2BE[32];
    DDigest::SHA256Span(header80, DBTC_BLOCK_HEADER_SIZE, h1);
    DDigest::SHA256Span(h1, 32, h2Wire);
    for (DInt32 i = 0; i < 32; ++i)
        h2BE[i] = h2Wire[31 - i];
    outInfo.blockHashHex = _Hash32WireToDisplayHex(h2Wire);

    DByte targetBE[32];
    if (!CompactBitsToTarget256(outInfo.bits, targetBE))
    {
        outInfo.message = "Invalid or overflowing block header nBits difficulty field";
        if (errOut) *errOut = outInfo.message;
        return false;
    }

    // 校验目标难度不超过对应网络的 PoW 下限 (拦截伪造极低难度 nBits 如 0x207fffff 充当主网区块头)
    DByte powLimitBE[32];
    if (!CompactBitsToTarget256(_NetworkPowLimitBits(net), powLimitBE) || !_IsBE256Leq(targetBE, powLimitBE))
    {
        outInfo.message = "Block header nBits target exceeds network maximum PoW limit";
        if (errOut) *errOut = outInfo.message;
        return false;
    }

    // 校验 Proof-of-Work: blockHashBE <= targetBE
    const DBool leq = _IsBE256Leq(h2BE, targetBE);
    outInfo.powValid = leq;
    outInfo.valid = leq;
    if (!leq)
    {
        outInfo.message = "Block header Proof-of-Work verification failed (block hash exceeds nBits target)";
        if (errOut) *errOut = outInfo.message;
        return false;
    }
    outInfo.message = "80-byte block header parsed and Proof-of-Work verified";
    return true;
}

DBool DBtcSpv::VerifyHeaderHex(DCStr header160Hex, DBtcBlockHeaderInfo& outInfo, DStringA* errOut, DBtcNetwork net)
{
    DByte raw80[DBTC_BLOCK_HEADER_SIZE];
    if (!_DecodeHexExact(header160Hex, raw80, DBTC_BLOCK_HEADER_SIZE))
    {
        outInfo = DBtcBlockHeaderInfo();
        outInfo.message = "Block header hex must be 160 characters (80 bytes)";
        if (errOut) *errOut = outInfo.message;
        return false;
    }
    return VerifyHeader80(raw80, outInfo, errOut, net);
}

DBool DBtcSpv::VerifyHeaderChain(const DByte* headersConcat, DInt32 headerCount, DCStr expectedPrevHashHex,
                                 DStringA* outTipHashHex, DStringA* errOut, DBtcNetwork net)
{
    if (outTipHashHex) outTipHashHex->Empty();
    if (errOut) errOut->Empty();
    if (!headersConcat || headerCount <= 0 || headerCount > 10000)
    {
        if (errOut) *errOut = "Invalid block header chain count";
        return false;
    }
    DStringA expectPrev(expectedPrevHashHex ? expectedPrevHashHex : "");
    expectPrev.Trim();
    DStringA lastHash;
    for (DInt32 i = 0; i < headerCount; ++i)
    {
        DBtcBlockHeaderInfo info;
        if (!VerifyHeader80(headersConcat + i * DBTC_BLOCK_HEADER_SIZE, info, errOut, net)) return false;
        if (i == 0)
        {
            if (!expectPrev.IsEmpty() && info.prevBlockHashHex.CompareNoCase(expectPrev.GetStr()) != 0)
            {
                if (errOut) *errOut = "First header prevBlockHash does not match expected anchor block hash";
                return false;
            }
        }
        else if (info.prevBlockHashHex.CompareNoCase(lastHash.GetStr()) != 0)
        {
            if (errOut) *errOut = "Broken header chain: prevBlockHash does not match previous block hash";
            return false;
        }
        lastHash = info.blockHashHex;
    }
    if (outTipHashHex) *outTipHashHex = lastHash;
    return true;
}

DBool DBtcSpv::VerifyTxInclusionWithHeader80(DCStr txidHex, DUInt32 posInBlock, const DStringA* siblingsHex,
                                             DInt32 siblingCount, const DByte header80[DBTC_BLOCK_HEADER_SIZE],
                                             DBtcBlockHeaderInfo* outHdrInfo, DBtcMerkleStep* stepsOut, DInt32 maxSteps,
                                             DInt32* stepCountOut, DStringA* errOut, DBtcNetwork net)
{
    if (errOut) errOut->Empty();
    DBtcBlockHeaderInfo hdr;
    if (!VerifyHeader80(header80, hdr, errOut, net)) return false;
    if (outHdrInfo) *outHdrInfo = hdr;

    if (!DBtcInspector::VerifyMerkleProof(txidHex, posInBlock, siblingsHex, siblingCount, hdr.merkleRootHex.GetStr(),
                                          stepsOut, maxSteps, stepCountOut, NULL))
    {
        if (errOut) *errOut = "SPV Merkle proof failed: computed root does not match 80-byte header merkleRoot";
        return false;
    }
    return true;
}
