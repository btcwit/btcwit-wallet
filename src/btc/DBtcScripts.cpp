//
//  DBtcScripts.cpp —— 比特币可编程脚本与时间锁金库引擎 (CLTV / CSV 遗产金库 / HTLC 哈希时间锁)
//  Created by BTCWit Contributors.
//

#include "DBtcScripts.h"
#include "Base/DStdLib.h"
#include "Crypt/ECC/DECP256K1.h"
#include "Crypt/Hash/DDigest.h"
#include "btc/DBtcAddress.h"
#include "btc/DBtcInspector.h"

namespace
{
static const char kHexLower[] = "0123456789abcdef";

static DStringA _ToHex(const DByte* p, DInt32 n)
{
    DStringA out;
    out.Reserve((DUInt32)(n * 2 + 1));
    for (DInt32 i = 0; i < n; ++i)
    {
        char pair[3] = { kHexLower[p[i] >> 4], kHexLower[p[i] & 0x0Fu], 0 };
        out.Append(pair);
    }
    return out;
}

static DBool _CheckPub33(const DByte pk33[33])
{
    if (!pk33 || (pk33[0] != 0x02u && pk33[0] != 0x03u)) return false;
    DByte pk64[64];
    return DECP256K1::DecompressPubKey(pk33, pk64);
}

static DBool _PushBytes(DByte* buf, DInt32 cap, DInt32& pos, const DByte* data, DInt32 len)
{
    if (len < 0 || len > 75) return false;
    if (len == 0)
    {
        if (pos + 1 > cap) return false;
        buf[pos++] = 0x00u;
        return true;
    }
    if (len == 1 && data[0] >= 1u && data[0] <= 16u)
    {
        if (pos + 1 > cap) return false;
        buf[pos++] = (DByte)(0x50u + data[0]);  // OP_1..OP_16 minimal push
        return true;
    }
    if (pos + 1 + len > cap) return false;
    buf[pos++] = (DByte)len;
    DStdLib::memcpy(buf + pos, data, (DSizeT)len);
    pos += len;
    return true;
}

static DVoid _PutU32LE(DByte* p, DUInt32 v)
{
    p[0] = (DByte)(v & 0xFFu);
    p[1] = (DByte)((v >> 8) & 0xFFu);
    p[2] = (DByte)((v >> 16) & 0xFFu);
    p[3] = (DByte)((v >> 24) & 0xFFu);
}

static DVoid _PutU64LE(DByte* p, DUInt64 v)
{
    for (DInt32 i = 0; i < 8; ++i)
        p[i] = (DByte)((v >> (i * 8)) & 0xFFu);
}

static const DUInt64 kMaxBtcScriptFeeRateSatVb = 1000000ULL;

static DBool _VerifySignerMatchesPub33(const DByte sk32[32], const DByte expectedPub33[33])
{
    DByte pub64[64], pub33[33];
    if (!DECP256K1::DerivePublicKey(sk32, pub64)) return false;
    DECP256K1::CompressPubKey(pub64, pub33);
    DByte diff = 0;
    for (DInt32 i = 0; i < 33; ++i)
        diff |= (DByte)(pub33[i] ^ expectedPub33[i]);
    return diff == 0u;
}

static DBool _VerifyDestAddressNetwork(DCStr toAddress, DBool expectTestnet, DStringA* errOut)
{
    DBtcAddrInfo info;
    if (!DBtcAddress::ParseAddress(toAddress, info) || info.scriptPubKeyLen <= 0 ||
        info.scriptPubKeyLen > DBTC_MAX_SCRIPT_SIZE)
    {
        if (errOut) *errOut = "Invalid recipient address format";
        return false;
    }
    if (info.isTestnet != expectTestnet)
    {
        if (errOut) *errOut = "Recipient address network (mainnet/testnet) does not match timelock vault";
        return false;
    }
    return true;
}

static DBool _AssembleP2WSHSpendTx(const DBtcUtxo& inp, const DBtcOutput& outp, DUInt32 txVersion, DUInt32 lockTime,
                                   const DByte* const* stackItems, const DInt32* stackLens, DInt32 stackCount,
                                   DBtcSignedTx& out)
{
    out = DBtcSignedTx();
    if (inp.valueSats < outp.valueSats)
    {
        out.message = "Input amount is less than output amount";
        return false;
    }
    DByte outSpk[DBTC_MAX_SCRIPT_SIZE];
    DInt32 outSpkLen = 0;
    if (outp.scriptPubKeyLen < 0 || outp.scriptPubKeyLen > DBTC_MAX_SCRIPT_SIZE)
    {
        out.message = "Output script length is invalid or exceeds limit";
        return false;
    }
    if (outp.scriptPubKeyLen > 0)
    {
        outSpkLen = outp.scriptPubKeyLen;
        DStdLib::memcpy(outSpk, outp.scriptPubKey, (DSizeT)outSpkLen);
    }
    else if (!DBtcTx::AddressToScriptPubKey(outp.address.GetStr(), outSpk, &outSpkLen) || outSpkLen <= 0 ||
             outSpkLen > DBTC_MAX_SCRIPT_SIZE)
    {
        out.message = "Invalid recipient address";
        return false;
    }

    // 1. Base Tx (计算 txid)
    DByte baseBuf[2048];
    DInt32 bpos = 0;
    _PutU32LE(baseBuf + bpos, txVersion);
    bpos += 4;
    baseBuf[bpos++] = 1u;  // 1 input
    for (DInt32 b = 0; b < 32; ++b)
        baseBuf[bpos++] = inp.txid[31 - b];
    _PutU32LE(baseBuf + bpos, inp.vout);
    bpos += 4;
    baseBuf[bpos++] = 0x00u;  // empty scriptSig
    _PutU32LE(baseBuf + bpos, inp.sequence);
    bpos += 4;
    baseBuf[bpos++] = 1u;  // 1 output
    _PutU64LE(baseBuf + bpos, outp.valueSats);
    bpos += 8;
    DInt32 cs = DBtcTx::EncodeCompactSize((DUInt64)outSpkLen, baseBuf + bpos, 9);
    bpos += cs;
    DStdLib::memcpy(baseBuf + bpos, outSpk, (DSizeT)outSpkLen);
    bpos += outSpkLen;
    _PutU32LE(baseBuf + bpos, lockTime);
    bpos += 4;

    DByte txidLE[32];
    DBtcTx::Hash256(baseBuf, bpos, txidLE);
    for (DInt32 b = 0; b < 32; ++b)
        out.txid[b] = txidLE[31 - b];
    out.txidHex = DBtcTx::TxidToHex(out.txid);
    out.baseLen = bpos;

    // 2. SegWit Wire Tx
    DInt32 wpos = 0;
    DByte* w = out.rawBytes;
    const DInt32 cap = (DInt32)sizeof(out.rawBytes);
    _PutU32LE(w + wpos, txVersion);
    wpos += 4;
    w[wpos++] = 0x00u;
    w[wpos++] = 0x01u;
    // Copy inputs + outputs from baseBuf[4 .. bpos-4)
    const DInt32 midLen = bpos - 8;
    if (wpos + midLen + 64 > cap) return false;
    DStdLib::memcpy(w + wpos, baseBuf + 4, (DSizeT)midLen);
    wpos += midLen;

    // Witness stack
    cs = DBtcTx::EncodeCompactSize((DUInt64)stackCount, w + wpos, cap - wpos);
    if (cs <= 0) return false;
    wpos += cs;
    for (DInt32 k = 0; k < stackCount; ++k)
    {
        cs = DBtcTx::EncodeCompactSize((DUInt64)stackLens[k], w + wpos, cap - wpos);
        if (cs <= 0 || wpos + cs + stackLens[k] + 4 > cap) return false;
        wpos += cs;
        if (stackLens[k] > 0)
        {
            DStdLib::memcpy(w + wpos, stackItems[k], (DSizeT)stackLens[k]);
            wpos += stackLens[k];
        }
    }
    _PutU32LE(w + wpos, lockTime);
    wpos += 4;

    out.rawLen = wpos;
    out.vsize = (DUInt32)((out.baseLen * 3 + out.rawLen + 3) / 4);
    out.totalInSats = inp.valueSats;
    out.totalOutSats = outp.valueSats;
    out.feeSats = inp.valueSats - outp.valueSats;
    out.usedInputCount = 1;
    out.finalOutputCount = 1;
    out.ok = true;
    return true;
}
}  // namespace

DBtcScriptVault::DBtcScriptVault()
    : ok(false), kind(DBTC_SCRIPT_CLTV), isTestnet(false), lockValue(0), witnessScriptLen(0)
{
    DStdLib::memset(primaryPub33, 0, sizeof(primaryPub33));
    DStdLib::memset(secondaryPub33, 0, sizeof(secondaryPub33));
    DStdLib::memset(hashLock32, 0, sizeof(hashLock32));
    DStdLib::memset(witnessScript, 0, sizeof(witnessScript));
    DStdLib::memset(scriptPubKey, 0, sizeof(scriptPubKey));
}

DInt32 DBtcScripts::EncodeScriptNum(DInt64 val, DByte out[9])
{
    if (!out || val == 0) return 0;
    const DBool neg = (val < 0);
    DUInt64 absV = neg ? (DUInt64)(-val) : (DUInt64)val;
    DInt32 n = 0;
    while (absV > 0)
    {
        out[n++] = (DByte)(absV & 0xFFu);
        absV >>= 8;
    }
    if ((out[n - 1] & 0x80u) != 0)
    {
        out[n++] = neg ? 0x80u : 0x00u;
    }
    else if (neg)
    {
        out[n - 1] |= 0x80u;
    }
    return n;
}

DBool DBtcScripts::BuildCltvVault(const DByte ownerPub33[33], DUInt32 lockTime, DBool testnet, DBtcScriptVault& out,
                                  DStringA* errOut)
{
    out = DBtcScriptVault();
    if (!_CheckPub33(ownerPub33) || lockTime == 0u)
    {
        if (errOut) *errOut = "Invalid CLTV parameters (requires a valid 33-byte compressed public key and non-zero lock height/timestamp)";
        return false;
    }
    DByte numBuf[9];
    const DInt32 numLen = EncodeScriptNum((DInt64)lockTime, numBuf);
    DInt32 pos = 0;
    if (!_PushBytes(out.witnessScript, DBTC_MULTISIG_MAX_WITNESS_SCRIPT, pos, numBuf, numLen)) return false;
    out.witnessScript[pos++] = 0xB1u;  // OP_CHECKLOCKTIMEVERIFY
    out.witnessScript[pos++] = 0x75u;  // OP_DROP
    if (!_PushBytes(out.witnessScript, DBTC_MULTISIG_MAX_WITNESS_SCRIPT, pos, ownerPub33, 33)) return false;
    out.witnessScript[pos++] = 0xACu;  // OP_CHECKSIG

    out.kind = DBTC_SCRIPT_CLTV;
    out.isTestnet = testnet;
    out.lockValue = lockTime;
    DStdLib::memcpy(out.primaryPub33, ownerPub33, 33);
    out.witnessScriptLen = pos;
    if (!DBtcMultisig::WitnessScriptToScriptPubKey(out.witnessScript, pos, out.scriptPubKey, &out.address, testnet))
    {
        if (errOut) *errOut = "Failed to compute CLTV P2WSH address";
        return false;
    }
    out.scriptAsm = DBtcInspector::DisassembleScript(out.witnessScript, pos);
    out.witnessScriptHex = _ToHex(out.witnessScript, pos);
    DChar sbuf[128];
    DStdLib::snprintf(sbuf, (DInt32)sizeof(sbuf), "CLTV absolute timelock (%s %u)",
                      lockTime < 500000000u ? "block height #" : "Unix timestamp", (unsigned)lockTime);
    out.summary = sbuf;
    out.ok = true;
    return true;
}

DBool DBtcScripts::BuildCsvRecoveryVault(const DByte ownerPub33[33], const DByte heirPub33[33], DUInt32 relativeBlocks,
                                         DBool testnet, DBtcScriptVault& out, DStringA* errOut)
{
    out = DBtcScriptVault();
    if (!_CheckPub33(ownerPub33) || !_CheckPub33(heirPub33) || relativeBlocks == 0u || relativeBlocks > 65535u)
    {
        if (errOut) *errOut = "Invalid CSV inheritance vault parameters (relative delay must be 1..65535 blocks with two valid public keys)";
        return false;
    }
    if (DStdLib::memcmp(ownerPub33, heirPub33, 33) == 0)
    {
        if (errOut) *errOut = "Primary key and backup recovery key must be different";
        return false;
    }
    DByte numBuf[9];
    const DInt32 numLen = EncodeScriptNum((DInt64)relativeBlocks, numBuf);
    DInt32 pos = 0;
    out.witnessScript[pos++] = 0x63u;  // OP_IF
    if (!_PushBytes(out.witnessScript, DBTC_MULTISIG_MAX_WITNESS_SCRIPT, pos, ownerPub33, 33)) return false;
    out.witnessScript[pos++] = 0xACu;  // OP_CHECKSIG
    out.witnessScript[pos++] = 0x67u;  // OP_ELSE
    if (!_PushBytes(out.witnessScript, DBTC_MULTISIG_MAX_WITNESS_SCRIPT, pos, numBuf, numLen)) return false;
    out.witnessScript[pos++] = 0xB2u;  // OP_CHECKSEQUENCEVERIFY
    out.witnessScript[pos++] = 0x75u;  // OP_DROP
    if (!_PushBytes(out.witnessScript, DBTC_MULTISIG_MAX_WITNESS_SCRIPT, pos, heirPub33, 33)) return false;
    out.witnessScript[pos++] = 0xACu;  // OP_CHECKSIG
    out.witnessScript[pos++] = 0x68u;  // OP_ENDIF

    out.kind = DBTC_SCRIPT_CSV_VAULT;
    out.isTestnet = testnet;
    out.lockValue = relativeBlocks;
    DStdLib::memcpy(out.primaryPub33, ownerPub33, 33);
    DStdLib::memcpy(out.secondaryPub33, heirPub33, 33);
    out.witnessScriptLen = pos;
    if (!DBtcMultisig::WitnessScriptToScriptPubKey(out.witnessScript, pos, out.scriptPubKey, &out.address, testnet))
        return false;
    out.scriptAsm = DBtcInspector::DisassembleScript(out.witnessScript, pos);
    out.witnessScriptHex = _ToHex(out.witnessScript, pos);
    DChar sbuf[128];
    DStdLib::snprintf(sbuf, (DInt32)sizeof(sbuf), "CSV recovery/inheritance vault (owner immediate / backup after %u blocks)",
                      (unsigned)relativeBlocks);
    out.summary = sbuf;
    out.ok = true;
    return true;
}

DBool DBtcScripts::BuildHtlcVault(const DByte recipientPub33[33], const DByte senderRefundPub33[33],
                                  const DByte paymentHash32[32], DUInt32 refundLockTime, DBool testnet,
                                  DBtcScriptVault& out, DStringA* errOut)
{
    out = DBtcScriptVault();
    if (!_CheckPub33(recipientPub33) || !_CheckPub33(senderRefundPub33) || !paymentHash32 || refundLockTime == 0u)
    {
        if (errOut) *errOut = "Invalid HTLC contract parameters";
        return false;
    }
    DByte numBuf[9];
    const DInt32 numLen = EncodeScriptNum((DInt64)refundLockTime, numBuf);
    DInt32 pos = 0;
    out.witnessScript[pos++] = 0x63u;  // OP_IF
    out.witnessScript[pos++] = 0xA8u;  // OP_SHA256
    if (!_PushBytes(out.witnessScript, DBTC_MULTISIG_MAX_WITNESS_SCRIPT, pos, paymentHash32, 32)) return false;
    out.witnessScript[pos++] = 0x88u;  // OP_EQUALVERIFY
    if (!_PushBytes(out.witnessScript, DBTC_MULTISIG_MAX_WITNESS_SCRIPT, pos, recipientPub33, 33)) return false;
    out.witnessScript[pos++] = 0xACu;  // OP_CHECKSIG
    out.witnessScript[pos++] = 0x67u;  // OP_ELSE
    if (!_PushBytes(out.witnessScript, DBTC_MULTISIG_MAX_WITNESS_SCRIPT, pos, numBuf, numLen)) return false;
    out.witnessScript[pos++] = 0xB1u;  // OP_CHECKLOCKTIMEVERIFY
    out.witnessScript[pos++] = 0x75u;  // OP_DROP
    if (!_PushBytes(out.witnessScript, DBTC_MULTISIG_MAX_WITNESS_SCRIPT, pos, senderRefundPub33, 33)) return false;
    out.witnessScript[pos++] = 0xACu;  // OP_CHECKSIG
    out.witnessScript[pos++] = 0x68u;  // OP_ENDIF

    out.kind = DBTC_SCRIPT_HTLC;
    out.isTestnet = testnet;
    out.lockValue = refundLockTime;
    DStdLib::memcpy(out.primaryPub33, recipientPub33, 33);
    DStdLib::memcpy(out.secondaryPub33, senderRefundPub33, 33);
    DStdLib::memcpy(out.hashLock32, paymentHash32, 32);
    out.witnessScriptLen = pos;
    if (!DBtcMultisig::WitnessScriptToScriptPubKey(out.witnessScript, pos, out.scriptPubKey, &out.address, testnet))
        return false;
    out.scriptAsm = DBtcInspector::DisassembleScript(out.witnessScript, pos);
    out.witnessScriptHex = _ToHex(out.witnessScript, pos);
    DChar sbuf[128];
    DStdLib::snprintf(sbuf, (DInt32)sizeof(sbuf), "HTLC hash time-locked contract (claim with preimage / refund after #%u)",
                      (unsigned)refundLockTime);
    out.summary = sbuf;
    out.ok = true;
    return true;
}

DBool DBtcScripts::SpendCltvVault(const DBtcScriptVault& vault, const DByte ownerSk32[32], const DBtcUtxo& utxo,
                                  DCStr toAddress, DUInt64 feeRateSatVb, DBtcSignedTx& out, DStringA* errOut)
{
    if (!vault.ok || vault.kind != DBTC_SCRIPT_CLTV || !ownerSk32 || !toAddress)
    {
        if (errOut) *errOut = "Invalid CLTV spend parameters";
        return false;
    }
    if (!_VerifySignerMatchesPub33(ownerSk32, vault.primaryPub33))
    {
        if (errOut) *errOut = "Signing private key does not match the public key locked in the CLTV vault";
        return false;
    }
    if (!_VerifyDestAddressNetwork(toAddress, vault.isTestnet, errOut)) return false;
    if (feeRateSatVb > kMaxBtcScriptFeeRateSatVb)
    {
        if (errOut) *errOut = "Fee rate exceeds safety limit (1000000 sat/vB)";
        return false;
    }
    const DUInt64 rate = feeRateSatVb > 0 ? feeRateSatVb : 2ULL;
    const DUInt64 fee = 130ULL * rate;
    if (fee > ~0ULL - DBTC_DUST_THRESHOLD_SATS || utxo.valueSats <= fee + DBTC_DUST_THRESHOLD_SATS)
    {
        if (errOut) *errOut = "CLTV UTXO balance is insufficient to cover miner fee";
        return false;
    }
    DBtcUtxo inp = utxo;
    inp.sequence = 0xFFFFFFFEu;  // 启用 nLockTime
    DBtcOutput outp;
    outp.address = toAddress;
    outp.valueSats = utxo.valueSats - fee;

    DByte sighash[32], derSig[73];
    DInt32 derLen = 0;
    if (!DBtcMultisig::ComputeP2WSHSigHash(2u, &inp, 1, 0, vault.witnessScript, vault.witnessScriptLen, &outp, 1,
                                           vault.lockValue, 0x01u, sighash) ||
        !DBtcMultisig::SignP2WSHInput(ownerSk32, sighash, derSig, derLen, NULL))
    {
        DSecureZero(sighash, sizeof(sighash));
        if (errOut) *errOut = "CLTV signing failed";
        return false;
    }
    DSecureZero(sighash, sizeof(sighash));

    const DByte* items[2] = { derSig, vault.witnessScript };
    const DInt32 lens[2] = { derLen, vault.witnessScriptLen };
    return _AssembleP2WSHSpendTx(inp, outp, 2u, vault.lockValue, items, lens, 2, out);
}

DBool DBtcScripts::SpendCsvRecoveryVault(const DBtcScriptVault& vault, const DByte signerSk32[32],
                                         DBool useRecoveryPath, const DBtcUtxo& utxo, DCStr toAddress,
                                         DUInt64 feeRateSatVb, DBtcSignedTx& out, DStringA* errOut)
{
    if (!vault.ok || vault.kind != DBTC_SCRIPT_CSV_VAULT || !signerSk32 || !toAddress)
    {
        if (errOut) *errOut = "Invalid CSV vault spend parameters";
        return false;
    }
    if (!_VerifySignerMatchesPub33(signerSk32, useRecoveryPath ? vault.secondaryPub33 : vault.primaryPub33))
    {
        if (errOut) *errOut = "Signing private key does not match the selected CSV vault branch public key";
        return false;
    }
    if (!_VerifyDestAddressNetwork(toAddress, vault.isTestnet, errOut)) return false;
    if (feeRateSatVb > kMaxBtcScriptFeeRateSatVb)
    {
        if (errOut) *errOut = "Fee rate exceeds safety limit (1000000 sat/vB)";
        return false;
    }
    const DUInt64 rate = feeRateSatVb > 0 ? feeRateSatVb : 2ULL;
    const DUInt64 fee = 150ULL * rate;
    if (fee > ~0ULL - DBTC_DUST_THRESHOLD_SATS || utxo.valueSats <= fee + DBTC_DUST_THRESHOLD_SATS)
    {
        if (errOut) *errOut = "CSV vault UTXO balance is insufficient to cover miner fee";
        return false;
    }
    DBtcUtxo inp = utxo;
    // 主密钥立即花用 RBF 序列号; 恢复密钥必须将 nSequence 设为相对区块数 (bit 31 = 0, bit 22 = 0)
    inp.sequence = useRecoveryPath ? (vault.lockValue & 0x0000FFFFu) : DBTC_DEFAULT_SEQUENCE;
    DBtcOutput outp;
    outp.address = toAddress;
    outp.valueSats = utxo.valueSats - fee;

    DByte sighash[32], derSig[73];
    DInt32 derLen = 0;
    if (!DBtcMultisig::ComputeP2WSHSigHash(2u, &inp, 1, 0, vault.witnessScript, vault.witnessScriptLen, &outp, 1, 0u,
                                           0x01u, sighash) ||
        !DBtcMultisig::SignP2WSHInput(signerSk32, sighash, derSig, derLen, NULL))
    {
        DSecureZero(sighash, sizeof(sighash));
        if (errOut) *errOut = "CSV vault signing failed";
        return false;
    }
    DSecureZero(sighash, sizeof(sighash));

    const DByte branchTrue = 0x01u;
    const DByte* items[3] = { derSig, useRecoveryPath ? NULL : &branchTrue, vault.witnessScript };
    const DInt32 lens[3] = { derLen, useRecoveryPath ? 0 : 1, vault.witnessScriptLen };
    return _AssembleP2WSHSpendTx(inp, outp, 2u, 0u, items, lens, 3, out);
}

DBool DBtcScripts::SpendHtlcVault(const DBtcScriptVault& vault, const DByte signerSk32[32], DBool isRefund,
                                  const DByte* preimage, DInt32 preimageLen, const DBtcUtxo& utxo, DCStr toAddress,
                                  DUInt64 feeRateSatVb, DBtcSignedTx& out, DStringA* errOut)
{
    if (!vault.ok || vault.kind != DBTC_SCRIPT_HTLC || !signerSk32 || !toAddress)
    {
        if (errOut) *errOut = "Invalid HTLC spend parameters";
        return false;
    }
    if (!_VerifySignerMatchesPub33(signerSk32, isRefund ? vault.secondaryPub33 : vault.primaryPub33))
    {
        if (errOut) *errOut = "Signing private key does not match the selected HTLC branch public key";
        return false;
    }
    if (!_VerifyDestAddressNetwork(toAddress, vault.isTestnet, errOut)) return false;
    if (!isRefund)
    {
        if (!preimage || preimageLen <= 0 || preimageLen > 256)
        {
            if (errOut) *errOut = "HTLC claim requires a valid preimage";
            return false;
        }
        DUInt32 h[SHA256_RESULT_SIZE];
        DDigest::sha256_hash((DByte*)preimage, preimageLen, h);
        if (DStdLib::memcmp((const DByte*)h, vault.hashLock32, 32) != 0)
        {
            if (errOut) *errOut = "Preimage SHA-256 hash does not match HTLC hash lock";
            return false;
        }
    }
    if (feeRateSatVb > kMaxBtcScriptFeeRateSatVb)
    {
        if (errOut) *errOut = "Fee rate exceeds safety limit (1000000 sat/vB)";
        return false;
    }
    const DUInt64 rate = feeRateSatVb > 0 ? feeRateSatVb : 2ULL;
    const DUInt64 fee = 165ULL * rate;
    if (fee > ~0ULL - DBTC_DUST_THRESHOLD_SATS || utxo.valueSats <= fee + DBTC_DUST_THRESHOLD_SATS)
    {
        if (errOut) *errOut = "HTLC UTXO balance is insufficient to cover miner fee";
        return false;
    }
    DBtcUtxo inp = utxo;
    inp.sequence = isRefund ? 0xFFFFFFFEu : DBTC_DEFAULT_SEQUENCE;
    const DUInt32 lt = isRefund ? vault.lockValue : 0u;
    DBtcOutput outp;
    outp.address = toAddress;
    outp.valueSats = utxo.valueSats - fee;

    DByte sighash[32], derSig[73];
    DInt32 derLen = 0;
    if (!DBtcMultisig::ComputeP2WSHSigHash(2u, &inp, 1, 0, vault.witnessScript, vault.witnessScriptLen, &outp, 1, lt,
                                           0x01u, sighash) ||
        !DBtcMultisig::SignP2WSHInput(signerSk32, sighash, derSig, derLen, NULL))
    {
        DSecureZero(sighash, sizeof(sighash));
        if (errOut) *errOut = "HTLC signing failed";
        return false;
    }
    DSecureZero(sighash, sizeof(sighash));

    if (!isRefund)
    {
        const DByte branchTrue = 0x01u;
        const DByte* items[4] = { derSig, preimage, &branchTrue, vault.witnessScript };
        const DInt32 lens[4] = { derLen, preimageLen, 1, vault.witnessScriptLen };
        return _AssembleP2WSHSpendTx(inp, outp, 2u, lt, items, lens, 4, out);
    }
    else
    {
        const DByte* items[3] = { derSig, NULL, vault.witnessScript };
        const DInt32 lens[3] = { derLen, 0, vault.witnessScriptLen };
        return _AssembleP2WSHSpendTx(inp, outp, 2u, lt, items, lens, 3, out);
    }
}
