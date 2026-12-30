//
//  DBtcNode.cpp
//  Created by BTCWit Contributors.
//

#include "DBtcNode.h"
#include "DBtcMultisig.h"
#include "DBtcPrivacy.h"
#include "Async/DEventLoop.h"
#include "Async/DScheduler.h"
#include "Base/DStdLib.h"
#include "Client/DHttpClient.h"
#include "Data/Serialize/DJson.h"
#include "Net/Base/DNet.h"
#include "btc/DWeb3NetLog.h"
#include "btc/DWeb3Proxy.h"

static const DUInt32 kDefaultTimeoutMs = 15000;
static const DUInt32 kMaxBtcHttpBodyBytes = 64u * 1024u * 1024u;  // 64 MB 响应体硬上限
static const DDouble kMaxExactInt = 9007199254740992.0;           // 2^53
static const char kHexLower[] = "0123456789abcdef";

DBtcNodeConfig::DBtcNodeConfig() : timeoutMs(0) {}

DBtcNodeConfig::DBtcNodeConfig(const DBtcNodeConfig& other)
    : baseUrl(other.baseUrl),
      apiKey(other.apiKey.GetStr(), other.apiKey.GetDataLength()),
      proxyUrl(other.proxyUrl.GetStr(), other.proxyUrl.GetDataLength()),
      timeoutMs(other.timeoutMs)
{
}

DBtcNodeConfig& DBtcNodeConfig::operator=(const DBtcNodeConfig& other)
{
    if (this != &other)
    {
        baseUrl = other.baseUrl;
        apiKey.Zero();
        apiKey = DStringA(other.apiKey.GetStr(), other.apiKey.GetDataLength());
        proxyUrl.Zero();
        proxyUrl = DStringA(other.proxyUrl.GetStr(), other.proxyUrl.GetDataLength());
        timeoutMs = other.timeoutMs;
    }
    return *this;
}

DBtcBroadcast::DBtcBroadcast() : ok(false), httpStatus(0), txidMatches(false) {}

DBtcTxReceipt::DBtcTxReceipt() : found(false), confirmed(false), blockHeight(0) {}

DBtcAddressStats::DBtcAddressStats()
    : confirmedSats(0),
      mempoolDeltaSats(0),
      totalSats(0),
      fundedTxoCount(0),
      spentTxoCount(0),
      txCount(0),
      mempoolFundedCount(0),
      mempoolSpentCount(0)
{
}

DBtcOutspend::DBtcOutspend() : spent(false), spentByVin(0), confirmed(false) {}

DBtcBlockInfo::DBtcBlockInfo() : found(false), height(0), timestamp(0), txCount(0), sizeBytes(0), weightUnits(0) {}

DBtcMerkleProofData::DBtcMerkleProofData() : found(false), blockHeight(0), posInBlock(0), siblingCount(0) {}

DBtcAddrTxItem::DBtcAddrTxItem() : blockHeight(0), blockTime(0), netDeltaSats(0) {}

DBtcTxFullDetail::DBtcTxFullDetail()
    : found(false),
      confirmed(false),
      feeSats(0),
      totalInSats(0),
      totalOutSats(0),
      weightUnits(0),
      sizeBytes(0),
      vsize(0),
      feeRateSatVb(0),
      tipHeight(0),
      blockHeight(0),
      blockTime(0),
      confirmations(0),
      mempoolFastFee(0),
      mempoolHalfFee(0),
      mempoolHourFee(0),
      inputPrevCount(0),
      outspendCount(0),
      merkleVerified(false),
      merkleStepCount(0)
{
    DStdLib::memset(inputPrevValues, 0, sizeof(inputPrevValues));
}

DVoid DBtcTxFullDetail::Reset()
{
    found = false;
    confirmed = false;
    txidHex.Empty();
    feeSats = 0;
    totalInSats = 0;
    totalOutSats = 0;
    weightUnits = 0;
    sizeBytes = 0;
    vsize = 0;
    feeRateSatVb = 0;
    tipHeight = 0;
    blockHeight = 0;
    blockHash.Empty();
    blockTime = 0;
    confirmations = 0;
    mempoolFastFee = 0;
    mempoolHalfFee = 0;
    mempoolHourFee = 0;
    mempoolEtaDesc.Empty();
    DStdLib::memset(inputPrevValues, 0, sizeof(inputPrevValues));
    for (DInt32 i = 0; i < inputPrevCount && i < DBTC_INSPECT_MAX_INPUTS; ++i)
        inputPrevAddrs[i].Empty();
    inputPrevCount = 0;
    for (DInt32 i = 0; i < outspendCount && i < DBTC_INSPECT_MAX_OUTPUTS; ++i)
        outspends[i] = DBtcOutspend();
    outspendCount = 0;
    blockInfo = DBtcBlockInfo();
    merkleProof = DBtcMerkleProofData();
    merkleVerified = false;
    computedMerkleRoot.Empty();
    for (DInt32 i = 0; i < merkleStepCount && i < DBTC_INSPECT_MAX_MERKLE_DEPTH; ++i)
        merkleSteps[i] = DBtcMerkleStep();
    merkleStepCount = 0;
    decoded.Reset();
    message.Empty();
}

static DBool printable_ascii(const DStringA& s)
{
    for (DInt32 i = 0; i < s.GetDataLength(); i++)
    {
        DByte c = (DByte)s.GetStr()[i];
        if (c < 0x21 || c > 0x7E) return false;
    }
    return true;
}

static DBool build_url(const DBtcNodeConfig& cfg, DCStr suffix, DStringA& urlOut)
{
    if (cfg.baseUrl.GetDataLength() == 0 || !printable_ascii(cfg.baseUrl)) return false;
    urlOut = cfg.baseUrl;
    while (urlOut.GetDataLength() > 0 && urlOut.GetStr()[urlOut.GetDataLength() - 1] == '/')
    {
        urlOut = DStringA(urlOut.GetStr(), urlOut.GetDataLength() - 1);
    }
    if (suffix != NULL && suffix[0] != 0)
    {
        if (suffix[0] != '/') urlOut.Append("/");
        urlOut.Append(suffix);
    }
    return true;
}

static DBool add_headers(DHttpClient& http, const DBtcNodeConfig& cfg)
{
    http.AddHeader("Accept: application/json, text/plain, */*");
    if (cfg.apiKey.GetDataLength() == 0) return true;
    if (!printable_ascii(cfg.apiKey)) return false;
    DStringA h("Authorization: Bearer ");
    h.Append(cfg.apiKey.GetStr());
    http.AddHeader(h.GetStr());
    h.Zero();
    return true;
}

static DStringA body_str(const DHttpResponse& resp)
{
    if (resp.body.GetSize() == 0 || resp.body.GetSize() > kMaxBtcHttpBodyBytes) return DStringA();
    return DStringA((DCStr)resp.body.GetBuf(), (DInt32)resp.body.GetSize());
}

static DStringA http_status_msg(DInt32 status)
{
    DStringA s("BTC node returned HTTP ");
    s.Append(status);
    return s;
}

static DBool json_u64(const DJsonValue* v, DUInt64* out)
{
    if (v == NULL || DJson::Get_type(v) != DJSON_TYPE_NUMBER) return false;
    DDouble d = DJson::Get_number(v);
    if (!(d >= 0.0 && d <= kMaxExactInt)) return false;
    DUInt64 u = (DUInt64)(d + 0.5);
    *out = u;
    return true;
}

static DStringA json_str(const DJsonValue* obj, DCStr key)
{
    DJsonValue* v = DJson::Find_object_value(obj, key);
    if (v == NULL || DJson::Get_type(v) != DJSON_TYPE_STRING) return DStringA();
    return DStringA(DJson::Get_string(v), (DInt32)DJson::Get_string_length(v));
}

// ============================================================================
// 纯逻辑 (可离线单测)
// ============================================================================

DStringA DBtcNode::BuildBroadcastHexBody(const DByte* rawTx, DInt32 rawLen)
{
    if (rawTx == NULL || rawLen <= 0) return DStringA();
    DStringA out;
    out.Reserve((DUInt32)(rawLen * 2 + 1));
    for (DInt32 i = 0; i < rawLen; i++)
    {
        char pair[3];
        pair[0] = kHexLower[rawTx[i] >> 4];
        pair[1] = kHexLower[rawTx[i] & 0x0F];
        pair[2] = 0;
        out.Append(pair);
    }
    return out;
}

DBool DBtcNode::ParseAddressStats(DCStr json, DBtcAddressStats& out, DStringA& err)
{
    out = DBtcAddressStats();
    if (json == NULL)
    {
        err = "empty response";
        return false;
    }
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK)
    {
        err = "invalid JSON in address response";
        return false;
    }
    if (DJson::Get_type(&root) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        err = "address response is not a JSON object";
        return false;
    }

    DJsonValue* chainStats = DJson::Find_object_value(&root, "chain_stats");
    if (chainStats == NULL || DJson::Get_type(chainStats) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        err = "missing chain_stats in address response";
        return false;
    }

    DUInt64 cFunded = 0, cSpent = 0;
    if (!json_u64(DJson::Find_object_value(chainStats, "funded_txo_sum"), &cFunded) ||
        !json_u64(DJson::Find_object_value(chainStats, "spent_txo_sum"), &cSpent))
    {
        DJson::FreeValue(&root);
        err = "invalid funded_txo_sum / spent_txo_sum";
        return false;
    }
    out.confirmedSats = (cFunded >= cSpent) ? (cFunded - cSpent) : 0;

    DUInt64 u = 0;
    if (json_u64(DJson::Find_object_value(chainStats, "funded_txo_count"), &u))
        out.fundedTxoCount = (u > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (DUInt32)u;
    if (json_u64(DJson::Find_object_value(chainStats, "spent_txo_count"), &u))
        out.spentTxoCount = (u > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (DUInt32)u;
    if (json_u64(DJson::Find_object_value(chainStats, "tx_count"), &u))
        out.txCount = (u > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (DUInt32)u;

    DJsonValue* memStats = DJson::Find_object_value(&root, "mempool_stats");
    if (memStats != NULL && DJson::Get_type(memStats) == DJSON_TYPE_JSON)
    {
        DUInt64 mFunded = 0, mSpent = 0;
        if (json_u64(DJson::Find_object_value(memStats, "funded_txo_sum"), &mFunded) &&
            json_u64(DJson::Find_object_value(memStats, "spent_txo_sum"), &mSpent))
        {
            out.mempoolDeltaSats = (DInt64)mFunded - (DInt64)mSpent;
        }
        if (json_u64(DJson::Find_object_value(memStats, "funded_txo_count"), &u))
            out.mempoolFundedCount = (u > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (DUInt32)u;
        if (json_u64(DJson::Find_object_value(memStats, "spent_txo_count"), &u))
            out.mempoolSpentCount = (u > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (DUInt32)u;
    }

    DInt64 net = (DInt64)out.confirmedSats + out.mempoolDeltaSats;
    out.totalSats = (net > 0) ? (DUInt64)net : 0ULL;
    DJson::FreeValue(&root);
    return true;
}

DBool DBtcNode::ParseAddressBalance(DCStr json, DUInt64& confirmedSats, DInt64& mempoolDeltaSats, DUInt64& totalSatsOut,
                                    DStringA& err)
{
    DBtcAddressStats stats;
    if (!ParseAddressStats(json, stats, err))
    {
        confirmedSats = 0;
        mempoolDeltaSats = 0;
        totalSatsOut = 0;
        return false;
    }
    confirmedSats = stats.confirmedSats;
    mempoolDeltaSats = stats.mempoolDeltaSats;
    totalSatsOut = stats.totalSats;
    return true;
}

DBool DBtcNode::ParseUtxoList(DCStr json, DBtcUtxo* utxosOut, DInt32 maxUtxos, DInt32& countOut, DStringA& err)
{
    countOut = 0;
    if (json == NULL || utxosOut == NULL || maxUtxos <= 0)
    {
        err = "invalid arguments";
        return false;
    }
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK)
    {
        err = "invalid JSON in UTXO list";
        return false;
    }
    if (DJson::Get_type(&root) != DJSON_TYPE_ARRAY)
    {
        DJson::FreeValue(&root);
        err = "UTXO response is not a JSON array";
        return false;
    }

    DSizeT arrLen = DJson::Get_array_size(&root);
    DInt32 nOut = 0;
    for (DSizeT i = 0; i < arrLen && nOut < maxUtxos; i++)
    {
        DJsonValue* elem = DJson::Get_array_element(&root, i);
        if (elem == NULL || DJson::Get_type(elem) != DJSON_TYPE_JSON) continue;

        DStringA txidHex = json_str(elem, "txid");
        DUInt64 vout64 = 0, valSats = 0;
        if (!DBtcTx::TxidFromHex(txidHex.GetStr(), utxosOut[nOut].txid)) continue;
        if (!json_u64(DJson::Find_object_value(elem, "vout"), &vout64)) continue;
        if (vout64 > 0xFFFFFFFFULL)
        {
            DJson::FreeValue(&root);
            err = "UTXO vout overflows uint32";
            return false;
        }
        if (!json_u64(DJson::Find_object_value(elem, "value"), &valSats) || valSats == 0) continue;

        utxosOut[nOut].vout = (DUInt32)vout64;
        utxosOut[nOut].valueSats = valSats;
        utxosOut[nOut].sequence = DBTC_DEFAULT_SEQUENCE;
        nOut++;
    }
    countOut = nOut;
    DJson::FreeValue(&root);
    return true;
}

DBool DBtcNode::ParseFeeEstimates(DCStr json, DUInt64& fastestSatVb, DUInt64& halfHourSatVb, DUInt64& hourSatVb,
                                  DStringA& err)
{
    fastestSatVb = 0;
    halfHourSatVb = 0;
    hourSatVb = 0;
    if (json == NULL)
    {
        err = "empty fee response";
        return false;
    }
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK || DJson::Get_type(&root) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        err = "invalid JSON in fee response";
        return false;
    }

    // 1. Mempool.space 格式: {"fastestFee":12,"halfHourFee":10,"hourFee":8}
    if (json_u64(DJson::Find_object_value(&root, "fastestFee"), &fastestSatVb))
    {
        if (!json_u64(DJson::Find_object_value(&root, "halfHourFee"), &halfHourSatVb)) halfHourSatVb = fastestSatVb;
        if (!json_u64(DJson::Find_object_value(&root, "hourFee"), &hourSatVb)) hourSatVb = halfHourSatVb;
        if (fastestSatVb == 0) fastestSatVb = 1;
        if (halfHourSatVb == 0) halfHourSatVb = 1;
        if (hourSatVb == 0) hourSatVb = 1;
        DJson::FreeValue(&root);
        return true;
    }

    // 2. Esplora /fee-estimates 格式: {"1":12.5,"3":10.2,"6":8.0}
    if (json_u64(DJson::Find_object_value(&root, "1"), &fastestSatVb))
    {
        if (!json_u64(DJson::Find_object_value(&root, "3"), &halfHourSatVb)) halfHourSatVb = fastestSatVb;
        if (!json_u64(DJson::Find_object_value(&root, "6"), &hourSatVb)) hourSatVb = halfHourSatVb;
        if (fastestSatVb == 0) fastestSatVb = 1;
        if (halfHourSatVb == 0) halfHourSatVb = 1;
        if (hourSatVb == 0) hourSatVb = 1;
        DJson::FreeValue(&root);
        return true;
    }

    DJson::FreeValue(&root);
    err = "missing fee fields in response";
    return false;
}

DBool DBtcNode::ParseBroadcast(DCStr body, DInt32 httpStatus, DBtcBroadcast& out)
{
    out = DBtcBroadcast();
    out.httpStatus = httpStatus;
    if (body == NULL)
    {
        out.message = http_status_msg(httpStatus);
        return false;
    }

    // 去除首尾空白
    const char* p = body;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        p++;
    DInt32 len = (DInt32)DStdLib::strlen(p);
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t' || p[len - 1] == '\r' || p[len - 1] == '\n'))
        len--;

    DStringA trimmed(p, len);
    if (httpStatus >= 200 && httpStatus < 300)
    {
        DByte dummy[32];
        if (trimmed.GetDataLength() == 64 && DBtcTx::TxidFromHex(trimmed.GetStr(), dummy))
        {
            out.ok = true;
            out.txid = trimmed;
            out.message = "SUCCESS";
            return true;
        }
        out.message = "Node returned a non-64-char hex broadcast response";
        return false;
    }

    out.message = (trimmed.GetDataLength() > 0) ? trimmed : http_status_msg(httpStatus);
    return false;
}

DBool DBtcNode::ParseTxStatus(DCStr json, DBtcTxReceipt& out)
{
    out = DBtcTxReceipt();
    if (json == NULL || json[0] == 0) return false;
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK || DJson::Get_type(&root) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        return false;
    }

    DJsonValue* confVal = DJson::Find_object_value(&root, "confirmed");
    if (confVal == NULL ||
        (DJson::Get_type(confVal) != DJSON_TYPE_TRUE && DJson::Get_type(confVal) != DJSON_TYPE_FALSE))
    {
        DJson::FreeValue(&root);
        return false;
    }

    out.found = true;
    out.confirmed = (DJson::Get_type(confVal) == DJSON_TYPE_TRUE);
    if (out.confirmed)
    {
        json_u64(DJson::Find_object_value(&root, "block_height"), &out.blockHeight);
        out.blockHash = json_str(&root, "block_hash");
    }
    DJson::FreeValue(&root);
    return true;
}

DBool DBtcNode::ParseTxSummaryJson(DCStr json, DBtcTxFullDetail& out, DStringA& err)
{
    if (!json || !json[0])
    {
        err = "empty tx JSON";
        return false;
    }
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK || DJson::Get_type(&root) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        err = "invalid tx JSON";
        return false;
    }
    out.found = true;
    DStringA txid = json_str(&root, "txid");
    if (!txid.IsEmpty()) out.txidHex = txid;

    DUInt64 u = 0;
    if (json_u64(DJson::Find_object_value(&root, "fee"), &u)) out.feeSats = u;
    if (json_u64(DJson::Find_object_value(&root, "weight"), &u)) out.weightUnits = (DUInt32)u;
    if (json_u64(DJson::Find_object_value(&root, "size"), &u)) out.sizeBytes = (DUInt32)u;
    if (out.weightUnits > 0) out.vsize = (out.weightUnits + 3u) / 4u;
    if (out.vsize > 0 && out.feeSats > 0) out.feeRateSatVb = (out.feeSats + out.vsize - 1ULL) / out.vsize;

    DJsonValue* st = DJson::Find_object_value(&root, "status");
    if (st && DJson::Get_type(st) == DJSON_TYPE_JSON)
    {
        DJsonValue* confV = DJson::Find_object_value(st, "confirmed");
        out.confirmed = (confV != NULL && DJson::Get_type(confV) == DJSON_TYPE_TRUE);
        if (json_u64(DJson::Find_object_value(st, "block_height"), &u)) out.blockHeight = u;
        if (json_u64(DJson::Find_object_value(st, "block_time"), &u)) out.blockTime = u;
        out.blockHash = json_str(st, "block_hash");
    }

    DJsonValue* vin = DJson::Find_object_value(&root, "vin");
    out.inputPrevCount = 0;
    out.totalInSats = 0;
    if (vin && DJson::Get_type(vin) == DJSON_TYPE_ARRAY)
    {
        DSizeT n = DJson::Get_array_size(vin);
        for (DSizeT i = 0; i < n && out.inputPrevCount < DBTC_INSPECT_MAX_INPUTS; ++i)
        {
            DJsonValue* elem = DJson::Get_array_element(vin, i);
            DJsonValue* prev =
                (elem && DJson::Get_type(elem) == DJSON_TYPE_JSON) ? DJson::Find_object_value(elem, "prevout") : NULL;
            DUInt64 pv = 0;
            DStringA pa;
            if (prev && DJson::Get_type(prev) == DJSON_TYPE_JSON)
            {
                if (json_u64(DJson::Find_object_value(prev, "value"), &pv))
                {
                    if (out.totalInSats <= 0xFFFFFFFFFFFFFFFFULL - pv) out.totalInSats += pv;
                }
                pa = json_str(prev, "scriptpubkey_address");
            }
            out.inputPrevValues[out.inputPrevCount] = pv;
            out.inputPrevAddrs[out.inputPrevCount] = pa;
            ++out.inputPrevCount;
        }
    }

    DJsonValue* vout = DJson::Find_object_value(&root, "vout");
    out.totalOutSats = 0;
    if (vout && DJson::Get_type(vout) == DJSON_TYPE_ARRAY)
    {
        DSizeT n = DJson::Get_array_size(vout);
        for (DSizeT i = 0; i < n; ++i)
        {
            DJsonValue* elem = DJson::Get_array_element(vout, i);
            DUInt64 ov = 0;
            if (elem && DJson::Get_type(elem) == DJSON_TYPE_JSON &&
                json_u64(DJson::Find_object_value(elem, "value"), &ov))
            {
                if (out.totalOutSats <= 0xFFFFFFFFFFFFFFFFULL - ov) out.totalOutSats += ov;
            }
        }
    }

    DJson::FreeValue(&root);
    return true;
}

DBool DBtcNode::ParseMerkleProofJson(DCStr json, DBtcMerkleProofData& out, DStringA& err)
{
    out = DBtcMerkleProofData();
    if (!json || !json[0])
    {
        err = "empty merkle-proof JSON";
        return false;
    }
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK || DJson::Get_type(&root) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        err = "invalid merkle-proof JSON";
        return false;
    }
    DUInt64 bh = 0, pos = 0;
    if (!json_u64(DJson::Find_object_value(&root, "block_height"), &bh) ||
        !json_u64(DJson::Find_object_value(&root, "pos"), &pos))
    {
        DJson::FreeValue(&root);
        err = "missing block_height / pos in merkle-proof";
        return false;
    }
    out.blockHeight = bh;
    out.posInBlock = (DUInt32)pos;
    DJsonValue* arr = DJson::Find_object_value(&root, "merkle");
    if (!arr || DJson::Get_type(arr) != DJSON_TYPE_ARRAY)
    {
        DJson::FreeValue(&root);
        err = "missing merkle array";
        return false;
    }
    DSizeT n = DJson::Get_array_size(arr);
    if (n > (DSizeT)DBTC_INSPECT_MAX_MERKLE_DEPTH)
    {
        DJson::FreeValue(&root);
        err = "merkle proof depth exceeds limit";
        return false;
    }
    for (DSizeT i = 0; i < n; ++i)
    {
        DJsonValue* el = DJson::Get_array_element(arr, i);
        if (!el || DJson::Get_type(el) != DJSON_TYPE_STRING)
        {
            DJson::FreeValue(&root);
            err = "invalid merkle sibling element";
            return false;
        }
        out.siblings[out.siblingCount++] = DStringA(DJson::Get_string(el), (DInt32)DJson::Get_string_length(el));
    }
    out.found = true;
    DJson::FreeValue(&root);
    return true;
}

DBool DBtcNode::ParseBlockInfoJson(DCStr json, DBtcBlockInfo& out, DStringA& err)
{
    out = DBtcBlockInfo();
    if (!json || !json[0])
    {
        err = "empty block JSON";
        return false;
    }
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK || DJson::Get_type(&root) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        err = "invalid block JSON";
        return false;
    }
    out.blockHash = json_str(&root, "id");
    out.merkleRoot = json_str(&root, "merkle_root");
    out.prevBlockHash = json_str(&root, "previousblockhash");
    DUInt64 u = 0;
    if (json_u64(DJson::Find_object_value(&root, "height"), &u)) out.height = u;
    if (json_u64(DJson::Find_object_value(&root, "timestamp"), &u)) out.timestamp = u;
    if (json_u64(DJson::Find_object_value(&root, "tx_count"), &u)) out.txCount = (DUInt32)u;
    if (json_u64(DJson::Find_object_value(&root, "size"), &u)) out.sizeBytes = (DUInt32)u;
    if (json_u64(DJson::Find_object_value(&root, "weight"), &u)) out.weightUnits = (DUInt32)u;
    out.found = !out.merkleRoot.IsEmpty();
    DJson::FreeValue(&root);
    return out.found;
}

DBool DBtcNode::ParseOutspendsJson(DCStr json, DBtcOutspend* outspends, DInt32 maxCount, DInt32& countOut,
                                   DStringA& err)
{
    countOut = 0;
    if (!json || !outspends || maxCount <= 0)
    {
        err = "invalid arguments";
        return false;
    }
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK || DJson::Get_type(&root) != DJSON_TYPE_ARRAY)
    {
        DJson::FreeValue(&root);
        err = "invalid outspends JSON";
        return false;
    }
    DSizeT n = DJson::Get_array_size(&root);
    for (DSizeT i = 0; i < n && countOut < maxCount; ++i)
    {
        DJsonValue* el = DJson::Get_array_element(&root, i);
        DBtcOutspend& os = outspends[countOut++];
        os = DBtcOutspend();
        if (!el || DJson::Get_type(el) != DJSON_TYPE_JSON) continue;
        DJsonValue* spV = DJson::Find_object_value(el, "spent");
        os.spent = (spV != NULL && DJson::Get_type(spV) == DJSON_TYPE_TRUE);
        if (os.spent)
        {
            os.spentByTxid = json_str(el, "txid");
            DUInt64 vinU = 0;
            if (json_u64(DJson::Find_object_value(el, "vin"), &vinU)) os.spentByVin = (DUInt32)vinU;
            DJsonValue* st = DJson::Find_object_value(el, "status");
            if (st && DJson::Get_type(st) == DJSON_TYPE_JSON)
            {
                DJsonValue* cV = DJson::Find_object_value(st, "confirmed");
                os.confirmed = (cV != NULL && DJson::Get_type(cV) == DJSON_TYPE_TRUE);
            }
        }
    }
    DJson::FreeValue(&root);
    return true;
}

// ============================================================================
// IO: 协程版
// ============================================================================

static DBool co_get_json(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr path, DHttpResponse& resp, DStringA& err)
{
    if (loop == NULL)
    {
        err = "no event loop";
        return false;
    }
    DStringA url;
    if (!build_url(cfg, path, url))
    {
        err = "BTC node URL is empty or contains invalid characters";
        return false;
    }
    DHttpClient http(loop);
    http.SetMaxRedirects(0);
    const DUInt64 t0 = DTime::MonotonicMs();
    if (!DWeb3ApplyProxy(http, cfg.proxyUrl.GetStr(), url.GetStr(), &err))
    {
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "GET";
        lr.operation = path ? path : "";
        lr.rawUrl = url.GetStr();
        lr.rawProxy = cfg.proxyUrl.GetStr();
        lr.durationMs = DTime::MonotonicMs() - t0;
        lr.ok = false;
        lr.error = err.GetStr();
        DWeb3NetLogEmit(lr);
        return false;
    }
    if (!add_headers(http, cfg))
    {
        err = "API key contains invalid characters";
        return false;
    }
    if (!http.CoGet(url.GetStr(), resp, cfg.timeoutMs > 0 ? cfg.timeoutMs : kDefaultTimeoutMs))
    {
        err = "Unable to connect to BTC node; check network or RPC URL";
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "GET";
        lr.operation = path ? path : "";
        lr.rawUrl = url.GetStr();
        lr.rawProxy = cfg.proxyUrl.GetStr();
        lr.durationMs = DTime::MonotonicMs() - t0;
        lr.ok = false;
        lr.error = err.GetStr();
        DWeb3NetLogEmit(lr);
        return false;
    }
    const DUInt64 elapsed = DTime::MonotonicMs() - t0;
    if (resp.body.GetSize() > kMaxBtcHttpBodyBytes)
    {
        err = "BTC node response is too large";
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "GET";
        lr.operation = path ? path : "";
        lr.rawUrl = url.GetStr();
        lr.rawProxy = cfg.proxyUrl.GetStr();
        lr.statusCode = resp.status;
        lr.durationMs = elapsed;
        lr.ok = false;
        lr.error = err.GetStr();
        DWeb3NetLogEmit(lr);
        return false;
    }
    {
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "GET";
        lr.operation = path ? path : "";
        lr.rawUrl = url.GetStr();
        lr.rawProxy = cfg.proxyUrl.GetStr();
        lr.statusCode = resp.status;
        lr.durationMs = elapsed;
        lr.ok = (resp.status >= 200 && resp.status < 300);
        lr.responseBody = resp.body.GetSize() > 0 ? (DCStr)resp.body.GetBuf() : "";
        lr.responseLen = (DInt32)resp.body.GetSize();
        DStringA stErr = lr.ok ? DStringA() : http_status_msg(resp.status);
        lr.error = stErr.GetStr();
        DWeb3NetLogEmit(lr);
    }
    return true;
}

DBool DBtcNode::CoGetAddressStats(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr address, DBtcAddressStats& out,
                                  DStringA* err)
{
    out = DBtcAddressStats();
    DStringA e;
    if (address == NULL || !DBtcAddress::Validate(address, NULL, NULL))
    {
        e = "invalid Bitcoin address";
        if (err != NULL) *err = e;
        return false;
    }
    DStringA path("/address/");
    path.Append(address);
    DHttpResponse resp;
    if (!co_get_json(loop, cfg, path.GetStr(), resp, e))
    {
        if (err != NULL) *err = e;
        return false;
    }
    if (resp.status < 200 || resp.status >= 300)
    {
        e = http_status_msg(resp.status);
        if (err != NULL) *err = e;
        return false;
    }
    if (!ParseAddressStats(body_str(resp).GetStr(), out, e))
    {
        if (err != NULL) *err = e;
        return false;
    }
    return true;
}

DBool DBtcNode::CoGetBalance(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr address, DUInt64& totalSatsOut,
                             DUInt64* confirmedSatsOut, DStringA* err)
{
    totalSatsOut = 0;
    if (confirmedSatsOut != NULL) *confirmedSatsOut = 0;
    DBtcAddressStats stats;
    if (!CoGetAddressStats(loop, cfg, address, stats, err)) return false;
    totalSatsOut = stats.totalSats;
    if (confirmedSatsOut != NULL) *confirmedSatsOut = stats.confirmedSats;
    return true;
}

DBool DBtcNode::CoGetUtxos(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr address, DBtcUtxo* utxosOut,
                           DInt32 maxUtxos, DInt32& countOut, DStringA* err)
{
    countOut = 0;
    DStringA e;
    if (address == NULL || !DBtcAddress::Validate(address, NULL, NULL))
    {
        e = "invalid Bitcoin address";
        if (err != NULL) *err = e;
        return false;
    }
    DStringA path("/address/");
    path.Append(address);
    path.Append("/utxo");
    DHttpResponse resp;
    if (!co_get_json(loop, cfg, path.GetStr(), resp, e))
    {
        if (err != NULL) *err = e;
        return false;
    }
    if (resp.status < 200 || resp.status >= 300)
    {
        e = http_status_msg(resp.status);
        if (err != NULL) *err = e;
        return false;
    }
    if (!ParseUtxoList(body_str(resp).GetStr(), utxosOut, maxUtxos, countOut, e))
    {
        if (err != NULL) *err = e;
        return false;
    }
    return true;
}

DBool DBtcNode::CoGetRecommendedFee(DEventLoop* loop, const DBtcNodeConfig& cfg, DUInt64& fastestSatVb,
                                    DUInt64& halfHourSatVb, DUInt64& hourSatVb, DStringA* err)
{
    DStringA e;
    DHttpResponse resp;
    if (co_get_json(loop, cfg, "/v1/fees/recommended", resp, e) && resp.status >= 200 && resp.status < 300)
    {
        if (ParseFeeEstimates(body_str(resp).GetStr(), fastestSatVb, halfHourSatVb, hourSatVb, e))
        {
            return true;
        }
    }
    // 兼容标准 Esplora /fee-estimates 端点
    if (co_get_json(loop, cfg, "/fee-estimates", resp, e) && resp.status >= 200 && resp.status < 300)
    {
        if (ParseFeeEstimates(body_str(resp).GetStr(), fastestSatVb, halfHourSatVb, hourSatVb, e))
        {
            return true;
        }
    }
    if (err != NULL) *err = e;
    return false;
}

DBool DBtcNode::CoGetTransactionStatus(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr txidHex, DBtcTxReceipt& out)
{
    out = DBtcTxReceipt();
    DByte dummy[32];
    if (txidHex == NULL || !DBtcTx::TxidFromHex(txidHex, dummy))
    {
        out.message = "invalid 64-char hex txid";
        return false;
    }
    DStringA path("/tx/");
    path.Append(txidHex);
    path.Append("/status");
    DHttpResponse resp;
    DStringA e;
    if (!co_get_json(loop, cfg, path.GetStr(), resp, e))
    {
        out.message = e;
        return false;
    }
    if (resp.status == 404)
    {
        out.found = false;
        out.confirmed = false;
        out.message = "Transaction not found in mempool or chain";
        return true;
    }
    if (resp.status < 200 || resp.status >= 300)
    {
        out.message = http_status_msg(resp.status);
        return false;
    }
    if (!ParseTxStatus(body_str(resp).GetStr(), out))
    {
        out.message = "invalid status JSON from node";
        return false;
    }
    return true;
}

DBool DBtcNode::CoGetTxFullDetail(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr txidHex, DBool testnet,
                                  DBtcTxFullDetail& out)
{
    out.Reset();
    DByte dummy[32];
    if (!loop || !txidHex || !DBtcTx::TxidFromHex(txidHex, dummy))
    {
        out.message = "Invalid 64-character hex TxID";
        return false;
    }
    out.txidHex = DBtcTx::TxidToHex(dummy);

    // 1. GET /tx/:txid (核心交易元数据 + prevout + 确认状态)
    DStringA txPath("/tx/");
    txPath.Append(out.txidHex);
    DHttpResponse resp;
    DStringA e;
    if (!co_get_json(loop, cfg, txPath.GetStr(), resp, e))
    {
        out.message = e;
        return false;
    }
    if (resp.status == 404)
    {
        out.found = false;
        out.message = "Transaction not found on node (may not be broadcast yet or evicted from mempool)";
        return true;
    }
    if (resp.status < 200 || resp.status >= 300)
    {
        out.message = http_status_msg(resp.status);
        return false;
    }
    if (!ParseTxSummaryJson(body_str(resp).GetStr(), out, e))
    {
        out.message = e;
        return false;
    }

    // 2. GET /tx/:txid/hex (原始字节流 → 本地完整解剖)
    {
        DStringA hexPath = txPath + "/hex";
        DHttpResponse hr;
        DStringA he;
        if (co_get_json(loop, cfg, hexPath.GetStr(), hr, he) && hr.status >= 200 && hr.status < 300)
        {
            DStringA hexText = body_str(hr);
            hexText.Trim();
            DBtcInspector::DecodeRawTxHex(hexText.GetStr(), testnet, out.decoded, NULL);
        }
    }

    // 3. GET /tx/:txid/outspends (追踪每笔输出的当前花费去向)
    {
        DStringA osPath = txPath + "/outspends";
        DHttpResponse orsp;
        DStringA oe;
        if (co_get_json(loop, cfg, osPath.GetStr(), orsp, oe) && orsp.status >= 200 && orsp.status < 300)
        {
            ParseOutspendsJson(body_str(orsp).GetStr(), out.outspends, DBTC_INSPECT_MAX_OUTPUTS, out.outspendCount, oe);
        }
    }

    // 4. GET /blocks/tip/height (计算确认数)
    {
        DHttpResponse tipR;
        DStringA te;
        if (co_get_json(loop, cfg, "/blocks/tip/height", tipR, te) && tipR.status >= 200 && tipR.status < 300)
        {
            DStringA tipStr = body_str(tipR);
            tipStr.Trim();
            DUInt64 tipVal = 0;
            DBool digitsOk = !tipStr.IsEmpty();
            for (DInt32 i = 0; i < tipStr.GetDataLength(); ++i)
            {
                char c = tipStr.GetStr()[i];
                if (c < '0' || c > '9')
                {
                    digitsOk = false;
                    break;
                }
                const DUInt64 d = (DUInt64)(c - '0');
                if (tipVal > (~0ULL - d) / 10ULL)
                {
                    digitsOk = false;
                    break;
                }
                tipVal = tipVal * 10ULL + d;
            }
            if (digitsOk) out.tipHeight = tipVal;
        }
    }

    if (out.confirmed)
    {
        if (out.tipHeight >= out.blockHeight && out.blockHeight > 0)
            out.confirmations = out.tipHeight - out.blockHeight + 1ULL;
        else
            out.confirmations = 1ULL;

        // 5. 已打包：拉取区块头 + Merkle Proof 并在本地独立 SHA256d 验真!
        DBool blockHashValid = (out.blockHash.GetDataLength() == 64);
        for (DInt32 i = 0; blockHashValid && i < 64; ++i)
        {
            const char c = out.blockHash.GetStr()[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) blockHashValid = false;
        }
        if (blockHashValid)
        {
            DStringA blkPath("/block/");
            blkPath.Append(out.blockHash);
            DHttpResponse br;
            DStringA be;
            if (co_get_json(loop, cfg, blkPath.GetStr(), br, be) && br.status >= 200 && br.status < 300)
            {
                ParseBlockInfoJson(body_str(br).GetStr(), out.blockInfo, be);
            }
        }
        DStringA mpPath = txPath + "/merkle-proof";
        DHttpResponse mpr;
        DStringA mpe;
        if (co_get_json(loop, cfg, mpPath.GetStr(), mpr, mpe) && mpr.status >= 200 && mpr.status < 300)
        {
            if (ParseMerkleProofJson(body_str(mpr).GetStr(), out.merkleProof, mpe) && out.blockInfo.found)
            {
                out.merkleVerified = DBtcInspector::VerifyMerkleProof(
                    out.txidHex.GetStr(), out.merkleProof.posInBlock, out.merkleProof.siblings,
                    out.merkleProof.siblingCount, out.blockInfo.merkleRoot.GetStr(), out.merkleSteps,
                    DBTC_INSPECT_MAX_MERKLE_DEPTH, &out.merkleStepCount, &out.computedMerkleRoot);
            }
        }
    }
    else
    {
        // 6. 内存池中：拉取实时推荐费率评估排队位置
        DUInt64 f = 0, h = 0, hr = 0;
        if (CoGetRecommendedFee(loop, cfg, f, h, hr, NULL))
        {
            out.mempoolFastFee = f;
            out.mempoolHalfFee = h;
            out.mempoolHourFee = hr;
            if (out.feeRateSatVb >= f && f > 0)
                out.mempoolEtaDesc = "High priority - Est. next block (~10 min)";
            else if (out.feeRateSatVb >= h && h > 0)
                out.mempoolEtaDesc = "Standard queue - Est. within ~30 min";
            else if (out.feeRateSatVb >= hr && hr > 0)
                out.mempoolEtaDesc = "Economy queue - Est. within ~1 hour";
            else
                out.mempoolEtaDesc = "Low fee rate - Consider RBF or CPFP fee bump";
        }
    }
    return true;
}

DBool DBtcNode::CoBroadcastRawTx(DEventLoop* loop, const DBtcNodeConfig& cfg, const DByte* rawTx, DInt32 rawLen,
                                 DBtcBroadcast& out)
{
    out = DBtcBroadcast();
    if (loop == NULL || rawTx == NULL || rawLen <= 0)
    {
        out.message = "invalid raw transaction";
        return false;
    }

    // 广播前本地做全类型结构与签名自检 (P2WPKH / P2TR / P2WSH / Legacy / Nested / 脚本 / TRUC v3)
    DByte localTxid[DBTC_TXID_SIZE];
    DByte signerH160[DBTC_HASH160_SIZE];
    DInt32 nIn = 0, nOut = 0;
    DStringA valErr;
    DBool validSigned =
        DBtcTx::InspectSignedP2WPKH(rawTx, rawLen, NULL, 0, nIn, NULL, 0, nOut, signerH160, localTxid, NULL, NULL) ||
        DBtcTx::InspectSignedTaproot(rawTx, rawLen, NULL, NULL, 0, nIn, NULL, 0, nOut, localTxid, NULL, NULL) ||
        DBtcMultisig::InspectSignedP2WSH(rawTx, rawLen, localTxid, &nIn, &nOut) ||
        DBtcInspector::ValidateForBroadcast(rawTx, rawLen, localTxid, &nIn, &nOut, &valErr);
    if (!validSigned)
    {
        out.message = valErr.IsEmpty() ? DStringA("local signed transaction check failed") : valErr;
        return false;
    }
    DStringA localTxidHex = DBtcTx::TxidToHex(localTxid);

    DStringA url;
    if (!build_url(cfg, "/tx", url))
    {
        out.message = "Invalid BTC node URL";
        return false;
    }
    DHttpClient http(loop);
    http.SetMaxRedirects(0);
    const DUInt64 t0 = DTime::MonotonicMs();
    if (!DWeb3ApplyProxy(http, cfg.proxyUrl.GetStr(), url.GetStr(), &out.message))
    {
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "POST";
        lr.operation = "/tx";
        lr.rawUrl = url.GetStr();
        lr.rawProxy = cfg.proxyUrl.GetStr();
        lr.durationMs = DTime::MonotonicMs() - t0;
        lr.ok = false;
        lr.error = out.message.GetStr();
        DWeb3NetLogEmit(lr);
        return false;
    }
    if (!add_headers(http, cfg))
    {
        out.message = "API key contains invalid characters";
        return false;
    }
    DStringA hexBody = BuildBroadcastHexBody(rawTx, rawLen);
    DHttpResponse resp;
    if (!http.CoPost(url.GetStr(), (const DByte*)hexBody.GetStr(), hexBody.GetDataLength(), "text/plain", resp,
                     cfg.timeoutMs > 0 ? cfg.timeoutMs : kDefaultTimeoutMs))
    {
        out.message = "Unable to connect to BTC node for broadcast";
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "POST";
        lr.operation = "/tx";
        lr.rawUrl = url.GetStr();
        lr.rawProxy = cfg.proxyUrl.GetStr();
        lr.durationMs = DTime::MonotonicMs() - t0;
        lr.ok = false;
        lr.requestBody = hexBody.GetStr();
        lr.requestLen = hexBody.GetDataLength();
        lr.error = out.message.GetStr();
        DWeb3NetLogEmit(lr);
        return false;
    }
    const DUInt64 elapsed = DTime::MonotonicMs() - t0;
    if (resp.body.GetSize() > kMaxBtcHttpBodyBytes)
    {
        out.httpStatus = resp.status;
        out.message = "BTC node response is too large";
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "POST";
        lr.operation = "/tx";
        lr.rawUrl = url.GetStr();
        lr.rawProxy = cfg.proxyUrl.GetStr();
        lr.statusCode = resp.status;
        lr.durationMs = elapsed;
        lr.ok = false;
        lr.requestBody = hexBody.GetStr();
        lr.requestLen = hexBody.GetDataLength();
        lr.error = out.message.GetStr();
        DWeb3NetLogEmit(lr);
        return false;
    }

    DStringA respText = body_str(resp);
    DBool ok = ParseBroadcast(respText.GetStr(), resp.status, out);
    {
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "POST";
        lr.operation = "/tx";
        lr.rawUrl = url.GetStr();
        lr.rawProxy = cfg.proxyUrl.GetStr();
        lr.statusCode = resp.status;
        lr.durationMs = elapsed;
        lr.ok = ok;
        lr.requestBody = hexBody.GetStr();
        lr.requestLen = hexBody.GetDataLength();
        lr.responseBody = respText.GetStr();
        lr.responseLen = respText.GetDataLength();
        lr.error = ok ? "" : out.message.GetStr();
        DWeb3NetLogEmit(lr);
    }
    if (ok)
    {
        out.txidMatches = (DStdLib::stricmp(out.txid.GetStr(), localTxidHex.GetStr()) == 0);
    }
    return ok;
}

DBool DBtcNode::CoTransferBtc(DEventLoop* loop, const DBtcNodeConfig& cfg, const DByte sk[DBTC_PRIVKEY_SIZE],
                              DCStr toAddress, DUInt64 amountSats, DUInt64 feeRateSatVb, DBtcSignedTx& signedOut,
                              DBtcBroadcast& broadcastOut)
{
    signedOut = DBtcSignedTx();
    broadcastOut = DBtcBroadcast();

    DBtcAddrInfo toInfo;
    if (sk == NULL || toAddress == NULL || !DBtcAddress::ParseAddress(toAddress, toInfo))
    {
        broadcastOut.message = "invalid recipient Bitcoin address";
        return false;
    }
    DStringA fromAddr = DBtcAddress::FromPrivateKey(sk, toInfo.isTestnet, false);
    if (fromAddr.IsEmpty())
    {
        broadcastOut.message = "invalid Bitcoin private key";
        return false;
    }

    DBtcUtxo utxos[DBTC_MAX_INPUTS];
    DInt32 utxoCount = 0;
    DStringA err;
    if (!CoGetUtxos(loop, cfg, fromAddr.GetStr(), utxos, DBTC_MAX_INPUTS, utxoCount, &err))
    {
        broadcastOut.message = err;
        return false;
    }
    if (utxoCount <= 0)
    {
        broadcastOut.message = "No spendable UTXOs at sender address (zero balance)";
        return false;
    }

    if (feeRateSatVb == 0)
    {
        DUInt64 fast = 2, half = 2, hour = 1;
        if (CoGetRecommendedFee(loop, cfg, fast, half, hour, NULL) && half > 0)
        {
            feeRateSatVb = half;
        }
        else
        {
            feeRateSatVb = 2;
        }
    }

    DBtcOutput recip;
    recip.address = toInfo.canonical;
    recip.valueSats = amountSats;
    if (!DBtcTx::SelectCoinsAndBuildP2WPKH(sk, utxos, utxoCount, &recip, 1, feeRateSatVb, fromAddr.GetStr(), signedOut))
    {
        broadcastOut.message = signedOut.message;
        return false;
    }

    return CoBroadcastRawTx(loop, cfg, signedOut.rawBytes, signedOut.rawLen, broadcastOut);
}

// ============================================================================
// IO: 阻塞版 (自建事件循环 + 调度器)
// ============================================================================

template <typename Fn>
struct BtcBlockingCtx
{
    DEventLoop* loop;
    Fn* fn;
    DBool ok;
};

template <typename Fn>
static DVoid btc_blocking_entry(DVoid* ud)
{
    BtcBlockingCtx<Fn>* ctx = (BtcBlockingCtx<Fn>*)ud;
    ctx->ok = (*ctx->fn)(ctx->loop);
    ctx->loop->Stop();
}

template <typename Fn>
static DBool run_blocking(Fn fn)
{
    DNet::Init();
    DEventLoop loop;
    DScheduler sched(&loop);
    BtcBlockingCtx<Fn> ctx = { &loop, &fn, false };
    sched.Spawn(&btc_blocking_entry<Fn>, &ctx, 256 * 1024);
    if (sched.GetAliveCount() > 0) loop.Run();
    return ctx.ok;
}

DBool DBtcNode::GetBalance(const DBtcNodeConfig& cfg, DCStr address, DUInt64& totalSatsOut, DUInt64* confirmedSatsOut,
                           DStringA* err)
{
    return run_blocking([&](DEventLoop* loop)
                        { return CoGetBalance(loop, cfg, address, totalSatsOut, confirmedSatsOut, err); });
}

DBool DBtcNode::GetAddressStats(const DBtcNodeConfig& cfg, DCStr address, DBtcAddressStats& out, DStringA* err)
{
    return run_blocking([&](DEventLoop* loop) { return CoGetAddressStats(loop, cfg, address, out, err); });
}

DBool DBtcNode::GetUtxos(const DBtcNodeConfig& cfg, DCStr address, DBtcUtxo* utxosOut, DInt32 maxUtxos,
                         DInt32& countOut, DStringA* err)
{
    return run_blocking([&](DEventLoop* loop)
                        { return CoGetUtxos(loop, cfg, address, utxosOut, maxUtxos, countOut, err); });
}

DBool DBtcNode::GetRecommendedFee(const DBtcNodeConfig& cfg, DUInt64& fastestSatVb, DUInt64& halfHourSatVb,
                                  DUInt64& hourSatVb, DStringA* err)
{
    return run_blocking([&](DEventLoop* loop)
                        { return CoGetRecommendedFee(loop, cfg, fastestSatVb, halfHourSatVb, hourSatVb, err); });
}

DBool DBtcNode::GetTransactionStatus(const DBtcNodeConfig& cfg, DCStr txidHex, DBtcTxReceipt& out)
{
    return run_blocking([&](DEventLoop* loop) { return CoGetTransactionStatus(loop, cfg, txidHex, out); });
}

DBool DBtcNode::GetTxFullDetail(const DBtcNodeConfig& cfg, DCStr txidHex, DBool testnet, DBtcTxFullDetail& out)
{
    return run_blocking([&](DEventLoop* loop) { return CoGetTxFullDetail(loop, cfg, txidHex, testnet, out); });
}

DBool DBtcNode::BroadcastRawTx(const DBtcNodeConfig& cfg, const DByte* rawTx, DInt32 rawLen, DBtcBroadcast& out)
{
    return run_blocking([&](DEventLoop* loop) { return CoBroadcastRawTx(loop, cfg, rawTx, rawLen, out); });
}

DBool DBtcNode::ParseAddressTxsJson(DCStr json, DCStr targetAddress, DBtcAddrTxItem* outItems, DInt32 maxItems,
                                    DInt32& outCount, DStringA* err)
{
    outCount = 0;
    if (err) err->Empty();
    if (!json || !targetAddress || !targetAddress[0] || !outItems || maxItems <= 0)
    {
        if (err) *err = "invalid address txs params";
        return false;
    }
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK)
    {
        if (err) *err = "invalid address txs JSON";
        return false;
    }
    if (DJson::Get_type(&root) != DJSON_TYPE_ARRAY)
    {
        DJson::FreeValue(&root);
        if (err) *err = "address txs JSON is not array";
        return false;
    }
    const DStringA wantAddr(targetAddress);
    const DSizeT n = DJson::Get_array_size(&root);
    for (DSizeT i = 0; i < n && outCount < maxItems; ++i)
    {
        const DJsonValue* tx = DJson::Get_array_element(&root, i);
        if (!tx || DJson::Get_type(tx) != DJSON_TYPE_JSON) continue;
        const DStringA txid = json_str(tx, "txid");
        if (txid.GetDataLength() != 64) continue;

        DInt64 height = 0;
        DUInt64 btime = 0;
        const DJsonValue* st = DJson::Find_object_value(tx, "status");
        if (st && DJson::Get_type(st) == DJSON_TYPE_JSON)
        {
            const DJsonValue* confV = DJson::Find_object_value(st, "confirmed");
            if (confV && DJson::Get_type(confV) == DJSON_TYPE_TRUE)
            {
                DUInt64 h = 0;
                if (json_u64(DJson::Find_object_value(st, "block_height"), &h))
                    height = (h > 0x7FFFFFFFFFFFFFFFULL) ? 0x7FFFFFFFFFFFFFFFLL : (DInt64)h;
                json_u64(DJson::Find_object_value(st, "block_time"), &btime);
            }
        }

        static const DUInt64 kMaxBtcSats = 2100000000000000ULL;
        DUInt64 spentSum = 0ULL;
        DUInt64 recvSum = 0ULL;
        const DJsonValue* vins = DJson::Find_object_value(tx, "vin");
        if (vins && DJson::Get_type(vins) == DJSON_TYPE_ARRAY)
        {
            const DSizeT vn = DJson::Get_array_size(vins);
            for (DSizeT k = 0; k < vn; ++k)
            {
                const DJsonValue* vin = DJson::Get_array_element(vins, k);
                if (!vin || DJson::Get_type(vin) != DJSON_TYPE_JSON) continue;
                const DJsonValue* prev = DJson::Find_object_value(vin, "prevout");
                if (!prev || DJson::Get_type(prev) != DJSON_TYPE_JSON) continue;
                if (json_str(prev, "scriptpubkey_address") == wantAddr)
                {
                    DUInt64 pv = 0;
                    if (!json_u64(DJson::Find_object_value(prev, "value"), &pv) || pv > kMaxBtcSats ||
                        pv > kMaxBtcSats - spentSum)
                    {
                        DJson::FreeValue(&root);
                        if (err) *err = "address tx vin amount invalid or exceeds 21M BTC";
                        return false;
                    }
                    spentSum += pv;
                }
            }
        }
        const DJsonValue* vouts = DJson::Find_object_value(tx, "vout");
        if (vouts && DJson::Get_type(vouts) == DJSON_TYPE_ARRAY)
        {
            const DSizeT on = DJson::Get_array_size(vouts);
            for (DSizeT k = 0; k < on; ++k)
            {
                const DJsonValue* vout = DJson::Get_array_element(vouts, k);
                if (!vout || DJson::Get_type(vout) != DJSON_TYPE_JSON) continue;
                if (json_str(vout, "scriptpubkey_address") == wantAddr)
                {
                    DUInt64 ov = 0;
                    if (!json_u64(DJson::Find_object_value(vout, "value"), &ov) || ov > kMaxBtcSats ||
                        ov > kMaxBtcSats - recvSum)
                    {
                        DJson::FreeValue(&root);
                        if (err) *err = "address tx vout amount invalid or exceeds 21M BTC";
                        return false;
                    }
                    recvSum += ov;
                }
            }
        }

        const DInt64 delta = (recvSum >= spentSum) ? (DInt64)(recvSum - spentSum) : -(DInt64)(spentSum - recvSum);
        DBtcAddrTxItem& item = outItems[outCount++];
        item.txidHex = txid;
        item.blockHeight = height;
        item.blockTime = btime;
        item.netDeltaSats = delta;
    }
    DJson::FreeValue(&root);
    return true;
}

DBool DBtcNode::CoGetAddressTxs(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr address, DBtcAddrTxItem* outItems,
                                DInt32 maxItems, DInt32& outCount, DStringA* err)
{
    outCount = 0;
    if (!address || !address[0] || !outItems || maxItems <= 0)
    {
        if (err) *err = "Invalid address transaction history request parameters";
        return false;
    }
    const DInt32 addrLen = (DInt32)DStdLib::strlen(address);
    if (addrLen <= 0 || addrLen > 128 || DStdLib::strstr(address, "..") != NULL)
    {
        if (err) *err = "Invalid Bitcoin address (contains illegal path sequence)";
        return false;
    }
    for (DInt32 i = 0; i < addrLen; ++i)
    {
        const DByte c = (DByte)address[i];
        if (c <= 0x20u || c >= 0x7Fu || c == '/' || c == '\\' || c == '?' || c == '#')
        {
            if (err) *err = "Invalid Bitcoin address (contains illegal URL path characters)";
            return false;
        }
    }
    if (!DBtcAddress::Validate(address, NULL, NULL))
    {
        if (err) *err = "invalid Bitcoin address";
        return false;
    }
    DStringA path("/address/");
    path.Append(address);
    path.Append("/txs");
    DHttpResponse resp;
    DStringA e;
    if (!co_get_json(loop, cfg, path.GetStr(), resp, e) || resp.status < 200 || resp.status >= 300)
    {
        if (err) *err = e.IsEmpty() ? http_status_msg(resp.status) : e;
        return false;
    }
    const DStringA body = body_str(resp);
    return ParseAddressTxsJson(body.GetStr(), address, outItems, maxItems, outCount, err);
}

DBool DBtcNode::GetAddressTxs(const DBtcNodeConfig& cfg, DCStr address, DBtcAddrTxItem* outItems, DInt32 maxItems,
                              DInt32& outCount, DStringA* err)
{
    return run_blocking([&](DEventLoop* loop)
                        { return CoGetAddressTxs(loop, cfg, address, outItems, maxItems, outCount, err); });
}

DBool DBtcNode::CoGetTipHeaderHex(DEventLoop* loop, const DBtcNodeConfig& cfg, DUInt64& outHeight,
                                  DStringA& outHeader160Hex, DStringA* err)
{
    outHeight = 0;
    outHeader160Hex.Empty();
    DStringA e;
    DHttpResponse respH;
    if (!co_get_json(loop, cfg, "/blocks/tip/height", respH, e) || respH.status < 200 || respH.status >= 300)
    {
        if (err) *err = e.IsEmpty() ? http_status_msg(respH.status) : e;
        return false;
    }
    DStringA hStr = body_str(respH);
    hStr.Trim();
    DUInt64 h = 0;
    if (hStr.IsEmpty())
    {
        if (err) *err = "Node returned empty tip block height";
        return false;
    }
    for (DInt32 i = 0; i < hStr.GetDataLength(); ++i)
    {
        const DChar c = hStr.GetStr()[i];
        if (c < '0' || c > '9')
        {
            if (err) *err = "Node returned invalid tip block height format";
            return false;
        }
        const DUInt64 d = (DUInt64)(c - '0');
        if (h > (~0ULL - d) / 10ULL)
        {
            if (err) *err = "Node returned overflowing tip block height";
            return false;
        }
        h = h * 10ULL + d;
    }

    DChar hPath[64];
    DStdLib::snprintf(hPath, (DInt32)sizeof(hPath), "/block-height/%llu", (unsigned long long)h);
    DHttpResponse respHash;
    if (!co_get_json(loop, cfg, hPath, respHash, e) || respHash.status < 200 || respHash.status >= 300)
    {
        if (err) *err = e.IsEmpty() ? http_status_msg(respHash.status) : e;
        return false;
    }
    DStringA hashStr = body_str(respHash);
    hashStr.Trim();
    if (hashStr.GetDataLength() != 64)
    {
        if (err) *err = "Node returned invalid block hash length";
        return false;
    }
    for (DInt32 i = 0; i < 64; ++i)
    {
        const DChar c = hashStr.GetStr()[i];
        const DBool okHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!okHex)
        {
            if (err) *err = "Node returned block hash with invalid characters";
            return false;
        }
    }

    DStringA hdrPath("/block/");
    hdrPath.Append(hashStr);
    hdrPath.Append("/header");
    DHttpResponse respHdr;
    if (!co_get_json(loop, cfg, hdrPath.GetStr(), respHdr, e) || respHdr.status < 200 || respHdr.status >= 300)
    {
        if (err) *err = e.IsEmpty() ? http_status_msg(respHdr.status) : e;
        return false;
    }
    DStringA hdrHex = body_str(respHdr);
    hdrHex.Trim();
    if (hdrHex.GetDataLength() != 160)
    {
        if (err) *err = "Node returned invalid 80-byte raw block header length";
        return false;
    }
    outHeight = h;
    outHeader160Hex = hdrHex;
    return true;
}

DBool DBtcNode::CoGetFiatPricesJson(DEventLoop* loop, const DBtcNodeConfig& cfg, DStringA& outJson, DStringA* err)
{
    outJson.Empty();
    DStringA e;
    DHttpResponse resp;
    if (!co_get_json(loop, cfg, "/v1/prices", resp, e) || resp.status < 200 || resp.status >= 300)
    {
        if (err) *err = e.IsEmpty() ? http_status_msg(resp.status) : e;
        return false;
    }
    outJson = body_str(resp);
    outJson.Trim();
    if (outJson.IsEmpty() || outJson.GetStr()[0] != '{')
    {
        if (err) *err = "Invalid fiat exchange rate API response format";
        return false;
    }
    return true;
}

DBool DBtcNode::TransferBtc(const DBtcNodeConfig& cfg, const DByte sk[DBTC_PRIVKEY_SIZE], DCStr toAddress,
                            DUInt64 amountSats, DUInt64 feeRateSatVb, DBtcSignedTx& signedOut,
                            DBtcBroadcast& broadcastOut)
{
    return run_blocking(
        [&](DEventLoop* loop)
        { return CoTransferBtc(loop, cfg, sk, toAddress, amountSats, feeRateSatVb, signedOut, broadcastOut); });
}

DBool DBtcNode::GetTipHeaderHex(const DBtcNodeConfig& cfg, DUInt64& outHeight, DStringA& outHeader160Hex, DStringA* err)
{
    return run_blocking([&](DEventLoop* loop)
                        { return CoGetTipHeaderHex(loop, cfg, outHeight, outHeader160Hex, err); });
}

DBool DBtcNode::CoPostPayJoinPsbt(DEventLoop* loop, DCStr pjEndpointUrl, DCStr proxyUrl, DCStr fallbackPsbtBase64,
                                  DUInt64 minFeeRateSatVb, DStringA& outProposalPsbtBase64, DStringA* err)
{
    outProposalPsbtBase64.Empty();
    if (!pjEndpointUrl || !pjEndpointUrl[0] || !fallbackPsbtBase64 || !fallbackPsbtBase64[0])
    {
        if (err) *err = "PayJoin endpoint or fallback PSBT is empty";
        return false;
    }
    DStringA url(pjEndpointUrl);
    url.Trim();
    if (!DBtcPrivacy::IsSafePayJoinEndpoint(url.GetStr()))
    {
        if (err) *err = "Unsafe BIP-78 PayJoin endpoint (only https://, .onion, or loopback allowed)";
        return false;
    }
    const DBool hasQuery = (DStdLib::strchr(url.GetStr(), '?') != NULL);
    DChar qBuf[64];
    DStdLib::snprintf(qBuf, (DInt32)sizeof(qBuf), "%cv=1&minfeerate=%llu", hasQuery ? '&' : '?',
                      (unsigned long long)(minFeeRateSatVb > 0 ? minFeeRateSatVb : 1ULL));
    url.Append(qBuf);

    DHttpClient http(loop);
    http.SetMaxRedirects(0);  // BIP-78 敏感请求严禁重定向 (遵循 A+ 安全规范)
    DStringA pxErr;
    if (!DWeb3ApplyProxy(http, proxyUrl ? proxyUrl : "", url.GetStr(), &pxErr))
    {
        if (err) *err = pxErr;
        return false;
    }
    http.AddHeader("Content-Type: text/plain");
    http.AddHeader("Accept: text/plain, */*");

    DHttpResponse resp;
    const DUInt64 t0 = DTime::MonotonicMs();
    const DBool ok = http.CoPost(url.GetStr(), (const DByte*)fallbackPsbtBase64,
                                 (DInt32)DStdLib::strlen(fallbackPsbtBase64), "text/plain", resp, 15000u);
    const DUInt64 elapsed = DTime::MonotonicMs() - t0;
    {
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "POST";
        lr.operation = "BIP-78 PayJoin";
        lr.rawUrl = url.GetStr();
        lr.rawProxy = proxyUrl ? proxyUrl : "";
        lr.statusCode = resp.status;
        lr.durationMs = elapsed;
        lr.ok = ok && resp.status >= 200 && resp.status < 300;
        lr.responseBody = resp.body.GetSize() > 0 ? (DCStr)resp.body.GetBuf() : "";
        lr.responseLen = (DInt32)resp.body.GetSize();
        DWeb3NetLogEmit(lr);
    }
    if (!ok || resp.status < 200 || resp.status >= 300)
    {
        if (err) *err = ok ? http_status_msg(resp.status) : DStringA("Unable to connect to BIP-78 PayJoin receiver endpoint");
        return false;
    }
    outProposalPsbtBase64 = body_str(resp);
    outProposalPsbtBase64.Trim();
    if (outProposalPsbtBase64.GetDataLength() < 16)
    {
        if (err) *err = "PayJoin server returned empty proposal PSBT";
        return false;
    }
    return true;
}

DBool DBtcNode::GetFiatPricesJson(const DBtcNodeConfig& cfg, DStringA& outJson, DStringA* err)
{
    return run_blocking([&](DEventLoop* loop) { return CoGetFiatPricesJson(loop, cfg, outJson, err); });
}

DBool DBtcNode::PostPayJoinPsbt(DCStr pjEndpointUrl, DCStr proxyUrl, DCStr fallbackPsbtBase64, DUInt64 minFeeRateSatVb,
                                DStringA& outProposalPsbtBase64, DStringA* err)
{
    return run_blocking(
        [&](DEventLoop* loop)
        {
            return CoPostPayJoinPsbt(loop, pjEndpointUrl, proxyUrl, fallbackPsbtBase64, minFeeRateSatVb,
                                     outProposalPsbtBase64, err);
        });
}

DBool DBtcNode::CoPostPayJoinV2Ohttp(DEventLoop* loop, DCStr ohttpRelayUrl, DCStr proxyUrl, const DByte* encapReqBytes,
                                     DInt32 encapReqLen, DBuffer& outEncapResp, DStringA* err)
{
    outEncapResp = DBuffer();
    if (!ohttpRelayUrl || !ohttpRelayUrl[0] || !encapReqBytes || encapReqLen < 55 || encapReqLen > 256 * 1024 + 55)
    {
        if (err) *err = "Invalid BIP-77 OHTTP relay URL or encapsulated request length";
        return false;
    }
    DStringA url(ohttpRelayUrl);
    url.Trim();
    if (!DBtcPrivacy::IsSafePayJoinEndpoint(url.GetStr()))
    {
        if (err) *err = "Unsafe BIP-77 OHTTP relay endpoint (only https://, .onion, or loopback allowed)";
        return false;
    }

    DHttpClient http(loop);
    http.SetMaxRedirects(0);  // BIP-77 / RFC 9458 敏感请求严禁重定向
    DStringA pxErr;
    if (!DWeb3ApplyProxy(http, proxyUrl ? proxyUrl : "", url.GetStr(), &pxErr))
    {
        if (err) *err = pxErr;
        return false;
    }
    http.AddHeader("Content-Type: message/ohttp-req");
    http.AddHeader("Accept: message/ohttp-res");

    DHttpResponse resp;
    const DUInt64 t0 = DTime::MonotonicMs();
    const DBool ok = http.CoPost(url.GetStr(), encapReqBytes, encapReqLen, "message/ohttp-req", resp, 20000u);
    const DUInt64 elapsed = DTime::MonotonicMs() - t0;
    {
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "POST";
        lr.operation = "BIP-77 PayJoin v2 (OHTTP)";
        lr.rawUrl = url.GetStr();
        lr.rawProxy = proxyUrl ? proxyUrl : "";
        lr.statusCode = resp.status;
        lr.durationMs = elapsed;
        lr.ok = ok && resp.status >= 200 && resp.status < 300;
        DChar sum[96];
        DStdLib::snprintf(sum, (DInt32)sizeof(sum), "ohttp-req=%dB ohttp-res=%uB", encapReqLen,
                          (unsigned)resp.body.GetSize());
        lr.responseBody = sum;
        lr.responseLen = (DInt32)DStdLib::strlen(sum);
        DWeb3NetLogEmit(lr);
    }
    if (!ok || resp.status < 200 || resp.status >= 300)
    {
        if (err) *err = ok ? http_status_msg(resp.status) : DStringA("Unable to connect to BIP-77 OHTTP relay gateway");
        return false;
    }
    if (resp.body.GetSize() < 48u || resp.body.GetSize() > 512u * 1024u)
    {
        if (err) *err = "OHTTP relay returned truncated ciphertext, exceeded limit (>512KB), or receiver has not responded yet";
        return false;
    }
    outEncapResp = resp.body;
    if (outEncapResp.GetSize() != resp.body.GetSize())
    {
        outEncapResp = DBuffer();
        if (err) *err = "Out of memory";
        return false;
    }
    return true;
}

DBool DBtcNode::PostPayJoinV2Ohttp(DCStr ohttpRelayUrl, DCStr proxyUrl, const DByte* encapReqBytes, DInt32 encapReqLen,
                                   DBuffer& outEncapResp, DStringA* err)
{
    return run_blocking(
        [&](DEventLoop* loop)
        { return CoPostPayJoinV2Ohttp(loop, ohttpRelayUrl, proxyUrl, encapReqBytes, encapReqLen, outEncapResp, err); });
}
