//
//  DBIP32.cpp
//
//  BIP-32 master key + CKD-priv. 用 DHMAC-SHA512 + DECP256K1。
//
//  常数时间 (2026-09): 私钥派生 (MasterFromSeed / DeriveChildPriv) 不按私钥 / 链码分支 —— 子私钥 (I_L + k_par) mod n
//  用掩码选择, 合法性检查都做完再分支, 压缩公钥前缀不写成 ?:; 中间值 (I、子私钥、硬化派生时含父私钥的 HMAC 输入) 用完擦掉。
//  机械检查: dream_test --ctime-k1 (Scripts/ctime_run.sh)。WIF / 扩展私钥序列化走 Base58 大数除法, 不是常数时间 (导出私钥才用)。
//

#include "DBIP32.h"
#include "DHMAC.h"
#include "DECP256K1.h"
#include "DSecureCompare.h"
#include "DRIPEMD160.h"
#include "BitCoin/DBase58.h"
#include "Base/DStdLib.h"

namespace
{

// secp256k1 曲线阶 n (BIP-32 §3.2 用于 (I_L + k_par) mod n)
//   n = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE BAAEDCE6 AF48A03B BFD25E8C D0364141
static const DByte SECP256K1_N[32] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                       0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48,
                                       0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41 };

static const DByte BITCOIN_SEED[] = { 'B', 'i', 't', 'c', 'o', 'i', 'n', ' ', 's', 'e', 'e', 'd' };

// 把 32-byte big-endian 私钥序列化成 33-byte 压缩 pubkey:
//   0x02 if Y 偶, 0x03 if Y 奇, 然后 X (32 byte)
static DBool serP_compressed(const DByte priv[32], DByte out33[33])
{
    DByte pkUncomp[64];  // X || Y, big-endian
    DBool ok = DECP256K1::DerivePublicKey(priv, pkUncomp);
    if (!ok)
    {
        DSecureZero(pkUncomp, sizeof(pkUncomp));
        return false;
    }
    out33[0] = (DByte)(0x02 | (pkUncomp[63] & 1));  // Y 偶 → 0x02, 奇 → 0x03 (不写成 ?:, 免得编成按奇偶分支)
    for (DInt32 i = 0; i < 32; i++)
        out33[1 + i] = pkUncomp[i];
    DSecureZero(pkUncomp, sizeof(pkUncomp));
    return true;
}

// 32-bit BE 序列化 i 到 4 byte
static DVoid put_u32_be(DUInt32 v, DByte out[4])
{
    out[0] = (DByte)((v >> 24) & 0xFF);
    out[1] = (DByte)((v >> 16) & 0xFF);
    out[2] = (DByte)((v >> 8) & 0xFF);
    out[3] = (DByte)(v & 0xFF);
}

// 计算 (a + b) mod n, 各 32 byte big-endian. 假设 a, b < n (故 a+b < 2n, 至多减一次 n)。
// 纯 256-bit 字节运算, 不依赖 Math 的 bignum —— 让 BitCoin 只依赖 Base + Crypt。
// 常数时间 (a 是 I_L、b 是父私钥, 都是秘密): 和与 "和 - n" 都算出来, 按进位 / 借位用掩码选, 不比较、不分支。
// 和 ≥ n ⇔ 进位 (和 ≥ 2^256 > n) 或者减 n 不借位; 有进位时 "和 - n" 按 2^256 回绕正好是真值 (真值 < n < 2^256)。
static DVoid add_mod_n(const DByte a[32], const DByte b[32], const DByte n[32], DByte out[32])
{
    DByte sum[32], diff[32];
    DUInt32 carry = 0;
    for (DInt32 i = 31; i >= 0; --i)
    {
        DUInt32 t = (DUInt32)a[i] + (DUInt32)b[i] + carry;
        sum[i] = (DByte)t;
        carry = t >> 8;
    }
    DUInt32 borrow = 0;
    for (DInt32 i = 31; i >= 0; --i)
    {
        DUInt32 t = (DUInt32)sum[i] - (DUInt32)n[i] - borrow;
        diff[i] = (DByte)t;
        borrow = (t >> 8) & 1u;  // 差为负时 32 位回绕, 第 8 位是 1
    }
    DSecureCompare::SelectBytes((DByte)(carry | (borrow ^ 1u)), diff, sum, out, 32);
    DSecureZero(sum, sizeof(sum));
    DSecureZero(diff, sizeof(diff));
}

}  // namespace

DBool DBIP32::MasterFromSeed(const DByte* seed, DInt32 seedLen, DByte priv[DBIP32_KEY_SIZE],
                             DByte chain[DBIP32_KEY_SIZE])
{
    if (seed == NULL || priv == NULL || chain == NULL || priv == chain || seedLen < 16 || seedLen > 64)
        return false;  // BIP-32 §3.1: seed 128..512 bit

    // I = HMAC-SHA512("Bitcoin seed", seed)
    DByte I[64];
    DHMAC::HMAC_SHA512(BITCOIN_SEED, 12, seed, seedLen, I);

    // I_L = I[0..31], I_R = I[32..63]
    // 验证 I_L 在 [1, n-1] (1 ≤ priv < n, 不为 0); 两个检查都做完再分支 (不用 || 短路, 免得按 I_L 的值走不同路)
    DBool valid = ((DSecureCompare::IsZero(I, 32) ^ 1) & DSecureCompare::LessThan(I, SECP256K1_N, 32)) != 0;
    if (valid)
    {
        for (DInt32 i = 0; i < 32; i++)
            priv[i] = I[i];
        for (DInt32 i = 0; i < 32; i++)
            chain[i] = I[32 + i];
    }
    DSecureZero(I, sizeof(I));
    return valid;
}

DBool DBIP32::DeriveChildPriv(const DByte parent_priv[DBIP32_KEY_SIZE], const DByte parent_chain[DBIP32_KEY_SIZE],
                              DUInt32 index, DByte child_priv[DBIP32_KEY_SIZE], DByte child_chain[DBIP32_KEY_SIZE])
{
    if (parent_priv == NULL || parent_chain == NULL || child_priv == NULL || child_chain == NULL ||
        child_priv == child_chain)
        return false;

    // Validate parent_priv is in [1, n-1] upfront
    DBool parent_valid =
        ((DSecureCompare::IsZero(parent_priv, 32) ^ 1) & DSecureCompare::LessThan(parent_priv, SECP256K1_N, 32)) != 0;
    if (!parent_valid) return false;

    // 拼 HMAC input:
    //   hardened (i >= 2^31): 0x00 || ser_256(k_par) || ser_32(i)  → 1+32+4 = 37 byte
    //   non-hardened:        ser_P(K_par) || ser_32(i)             → 33+4   = 37 byte
    DByte hmacInput[37];
    DInt32 inLen = 0;

    DBool hardened = (index & DBIP32_HARDENED) != 0;
    if (hardened)
    {
        hmacInput[0] = 0x00;
        for (DInt32 i = 0; i < 32; i++)
            hmacInput[1 + i] = parent_priv[i];
        inLen = 33;
    }
    else
    {
        DByte comp[33];
        if (!serP_compressed(parent_priv, comp)) return false;
        for (DInt32 i = 0; i < 33; i++)
            hmacInput[i] = comp[i];
        DSecureZero(comp, sizeof(comp));
        inLen = 33;
    }
    put_u32_be(index, hmacInput + inLen);
    inLen += 4;

    // I = HMAC-SHA512(c_par, hmacInput)
    DByte I[64];
    DHMAC::HMAC_SHA512(parent_chain, 32, hmacInput, inLen, I);

    // k_child = (I_L + k_par) mod n
    DByte k_child[32];
    add_mod_n(I, parent_priv, SECP256K1_N, k_child);

    // BIP-32 §3.2 "if parse256(IL) ≥ n or ki = 0, retry": 两个检查都做完再分支 (不短路; 结论本身是公开的, 概率 < 2^-127)
    DBool valid = (DSecureCompare::LessThan(I, SECP256K1_N, 32) & (DSecureCompare::IsZero(k_child, 32) ^ 1)) != 0;
    if (valid)
    {
        for (DInt32 i = 0; i < 32; i++)
            child_priv[i] = k_child[i];
        for (DInt32 i = 0; i < 32; i++)
            child_chain[i] = I[32 + i];
    }
    DSecureZero(I, sizeof(I));
    DSecureZero(k_child, sizeof(k_child));
    DSecureZero(hmacInput, sizeof(hmacInput));  // 硬化派生时里面是父私钥
    return valid;
}

DBool DBIP32::Fingerprint(const DByte priv[DBIP32_KEY_SIZE], DByte fingerprint[4])
{
    if (priv == NULL || fingerprint == NULL) return false;

    // BIP-32 §3: Identifier = HASH160(serP(K))
    //   fingerprint = first 4 bytes of identifier (BE).
    DByte comp[33];
    if (!serP_compressed(priv, comp)) return false;
    DByte id[20];
    DRIPEMD160::Hash160(comp, 33, id);
    fingerprint[0] = id[0];
    fingerprint[1] = id[1];
    fingerprint[2] = id[2];
    fingerprint[3] = id[3];
    DSecureZero(comp, sizeof(comp));
    DSecureZero(id, sizeof(id));
    return true;
}

DBool DBIP32::DeriveChildPub(const DByte parent_pub[33], const DByte parent_chain[DBIP32_KEY_SIZE], DUInt32 index,
                             DByte child_pub[33], DByte child_chain[DBIP32_KEY_SIZE])
{
    if (parent_pub == NULL || parent_chain == NULL || child_pub == NULL || child_chain == NULL ||
        child_pub == child_chain)
        return false;

    // hardened 不能从 pub 派生
    if (index & DBIP32_HARDENED) return false;
    if (parent_pub[0] != 0x02 && parent_pub[0] != 0x03) return false;

    // 1. HMAC input: serP(K_par) || ser_32(i) — 33+4 = 37 byte
    DByte hmacInput[37];
    for (DInt32 i = 0; i < 33; i++)
        hmacInput[i] = parent_pub[i];
    put_u32_be(index, hmacInput + 33);

    // 2. I = HMAC-SHA512(c_par, hmacInput)
    DByte I[64];
    DHMAC::HMAC_SHA512(parent_chain, 32, hmacInput, 37, I);

    // 3. 验证 I_L < n
    if (DSecureCompare::LessThan(I, SECP256K1_N, 32) == 0)
    {
        DSecureZero(I, sizeof(I));
        DSecureZero(hmacInput, sizeof(hmacInput));
        return false;
    }

    // 4. 解压 parent_pub → 64 byte (X || Y)
    DByte parent_xy[64];
    if (!DECP256K1::DecompressPubKey(parent_pub, parent_xy))
    {
        DSecureZero(I, sizeof(I));
        DSecureZero(hmacInput, sizeof(hmacInput));
        return false;
    }

    // 5. K_child = I_L * G + K_par  (point add)
    DByte child_xy[64];
    if (DSecureCompare::IsZero(I, 32) != 0)
    {
        for (DInt32 i = 0; i < 64; i++)
            child_xy[i] = parent_xy[i];
    }
    else if (!DECP256K1::PointAddScalarG(I, parent_xy, child_xy))
    {
        DSecureZero(I, sizeof(I));
        DSecureZero(hmacInput, sizeof(hmacInput));
        DSecureZero(parent_xy, sizeof(parent_xy));
        return false;
    }

    // 6. 压缩 + 输出
    DECP256K1::CompressPubKey(child_xy, child_pub);
    for (DInt32 i = 0; i < 32; i++)
        child_chain[i] = I[32 + i];

    DSecureZero(I, sizeof(I));
    DSecureZero(hmacInput, sizeof(hmacInput));
    DSecureZero(parent_xy, sizeof(parent_xy));
    DSecureZero(child_xy, sizeof(child_xy));
    return true;
}

// ============================================================================
// BIP-32 §11 Extended Key serialization
// ============================================================================

DStringA DBIP32::SerializeExtKey(DUInt32 version, DByte depth, const DByte parentFp[4], DUInt32 childNum,
                                 const DByte chain[DBIP32_KEY_SIZE], const DByte keyData[33])
{
    if (parentFp == NULL || chain == NULL || keyData == NULL) return DStringA("");

    DByte bin[DBIP32_EXTKEY_BIN_SIZE];  // 78 bytes
    DInt32 p = 0;

    // 4B version BE
    bin[p++] = (DByte)((version >> 24) & 0xFF);
    bin[p++] = (DByte)((version >> 16) & 0xFF);
    bin[p++] = (DByte)((version >> 8) & 0xFF);
    bin[p++] = (DByte)(version & 0xFF);

    // 1B depth
    bin[p++] = depth;

    // 4B parent fingerprint
    bin[p++] = parentFp[0];
    bin[p++] = parentFp[1];
    bin[p++] = parentFp[2];
    bin[p++] = parentFp[3];

    // 4B child number BE
    bin[p++] = (DByte)((childNum >> 24) & 0xFF);
    bin[p++] = (DByte)((childNum >> 16) & 0xFF);
    bin[p++] = (DByte)((childNum >> 8) & 0xFF);
    bin[p++] = (DByte)(childNum & 0xFF);

    // 32B chain
    for (DInt32 i = 0; i < 32; i++)
        bin[p++] = chain[i];

    // 33B key
    for (DInt32 i = 0; i < 33; i++)
        bin[p++] = keyData[i];

    DStringA ret = DBase58::EncodeCheck(bin, DBIP32_EXTKEY_BIN_SIZE);
    DSecureZero(bin, sizeof(bin));
    return ret;
}

DInt32 DBIP32::ParsePath(DCStr path, DUInt32* indices, DInt32 maxIndices)
{
    if (path == NULL || path[0] == 0 || indices == NULL || maxIndices <= 0) return -1;

    DInt32 p = 0;

    // Optional leading "m" or "M".
    if (path[0] == 'm' || path[0] == 'M')
    {
        p = 1;
        if (path[p] == 0) return 0;  // 仅 "m" → empty path, 0 indices.
        if (path[p] != '/') return -1;
        p++;
        if (path[p] == 0) return -1;  // "m/" trailing '/' is invalid.
    }

    DInt32 written = 0;

    while (path[p] != 0)
    {
        // 解析一个 segment: 数字 [可选 ' 或 H/h]
        DUInt64 val = 0;
        DBool sawDigit = false;
        while (path[p] >= '0' && path[p] <= '9')
        {
            val = val * 10 + (DUInt64)(path[p] - '0');
            sawDigit = true;
            // overflow guard: index 必须 < 2^31
            if (val > 0x7FFFFFFFu) return -1;
            p++;
        }
        if (!sawDigit) return -1;  // segment 无 digit
        if (val > 0x7FFFFFFFu) return -1;

        DUInt32 idx = (DUInt32)val;
        if (path[p] == '\'' || path[p] == 'H' || path[p] == 'h')
        {
            idx |= DBIP32_HARDENED;
            p++;
        }

        if (written >= maxIndices) return -1;
        indices[written++] = idx;

        if (path[p] == '/')
        {
            p++;
            if (path[p] == 0) return -1;  // 末尾 trailing '/'
            continue;
        }
        if (path[p] == 0) break;
        return -1;  // 非 / 非 EOS, parse error
    }

    return written;
}

DBool DBIP32::DerivePrivByPath(const DByte master_priv[DBIP32_KEY_SIZE], const DByte master_chain[DBIP32_KEY_SIZE],
                               DCStr path, DByte out_priv[DBIP32_KEY_SIZE], DByte out_chain[DBIP32_KEY_SIZE])
{
    if (master_priv == NULL || master_chain == NULL || path == NULL || out_priv == NULL || out_chain == NULL ||
        out_priv == out_chain)
        return false;

    if (((DSecureCompare::IsZero(master_priv, 32) ^ 1) & DSecureCompare::LessThan(master_priv, SECP256K1_N, 32)) == 0)
        return false;

    static const DInt32 kMaxDepth = 32;
    DUInt32 indices[kMaxDepth];
    DInt32 n = ParsePath(path, indices, kMaxDepth);
    if (n < 0) return false;

    // Start from master, 按顺序 step through 每个 index. 中间各代私钥是秘密, 出口统一擦。
    DByte cur_priv[32], cur_chain[32];
    DByte next_priv[32], next_chain[32];
    for (DInt32 i = 0; i < 32; i++)
        cur_priv[i] = master_priv[i];
    for (DInt32 i = 0; i < 32; i++)
        cur_chain[i] = master_chain[i];

    DBool ok = true;
    for (DInt32 step = 0; step < n; step++)
    {
        if (!DeriveChildPriv(cur_priv, cur_chain, indices[step], next_priv, next_chain))
        {
            ok = false;
            break;
        }
        for (DInt32 i = 0; i < 32; i++)
            cur_priv[i] = next_priv[i];
        for (DInt32 i = 0; i < 32; i++)
            cur_chain[i] = next_chain[i];
    }

    if (ok)
    {
        for (DInt32 i = 0; i < 32; i++)
            out_priv[i] = cur_priv[i];
        for (DInt32 i = 0; i < 32; i++)
            out_chain[i] = cur_chain[i];
    }
    DSecureZero(cur_priv, sizeof(cur_priv));
    DSecureZero(cur_chain, sizeof(cur_chain));
    DSecureZero(next_priv, sizeof(next_priv));
    DSecureZero(next_chain, sizeof(next_chain));
    return ok;
}

DBool DBIP32::ParseExtKey(DCStr str, DUInt32* version, DByte* depth, DByte parentFp[4], DUInt32* childNum,
                          DByte chain[DBIP32_KEY_SIZE], DByte keyData[33])
{
    if (str == NULL) return false;

    DByte bin[DBIP32_EXTKEY_BIN_SIZE];
    DInt32 n = DBase58::DecodeCheck(str, bin, DBIP32_EXTKEY_BIN_SIZE);
    if (n != DBIP32_EXTKEY_BIN_SIZE)
    {
        DSecureZero(bin, sizeof(bin));  // bin 可能装着私钥 (xprv), 各出口都擦
        return false;
    }

    DInt32 p = 0;
    DUInt32 ver =
        ((DUInt32)bin[p] << 24) | ((DUInt32)bin[p + 1] << 16) | ((DUInt32)bin[p + 2] << 8) | (DUInt32)bin[p + 3];
    p += 4;

    // 验证 version 是已知 xprv / xpub / tprv / tpub
    if (ver != DBIP32_VERSION_MAINNET_PRV && ver != DBIP32_VERSION_MAINNET_PUB && ver != DBIP32_VERSION_TESTNET_PRV &&
        ver != DBIP32_VERSION_TESTNET_PUB)
    {
        DSecureZero(bin, sizeof(bin));
        return false;
    }

    DByte d = bin[p];
    p += 1;

    DUInt32 fp =
        ((DUInt32)bin[p] << 24) | ((DUInt32)bin[p + 1] << 16) | ((DUInt32)bin[p + 2] << 8) | (DUInt32)bin[p + 3];
    DInt32 fpPos = p;
    p += 4;

    DUInt32 cn =
        ((DUInt32)bin[p] << 24) | ((DUInt32)bin[p + 1] << 16) | ((DUInt32)bin[p + 2] << 8) | (DUInt32)bin[p + 3];
    p += 4;

    // BIP-32: depth == 0 的主扩展密钥必须满足 parentFp == 0 且 childNum == 0
    if (d == 0 && (fp != 0 || cn != 0))
    {
        DSecureZero(bin, sizeof(bin));
        return false;
    }

    DInt32 chainPos = p;
    p += 32;

    // 33B key — 验证 prefix 与合法性
    DByte keyPrefix = bin[p];
    DBool isPriv = (ver == DBIP32_VERSION_MAINNET_PRV || ver == DBIP32_VERSION_TESTNET_PRV);
    if (isPriv)
    {
        if (keyPrefix != 0x00 || DSecureCompare::IsZero(bin + p + 1, 32) != 0 ||
            DSecureCompare::LessThan(bin + p + 1, SECP256K1_N, 32) == 0)
        {
            DSecureZero(bin, sizeof(bin));
            return false;
        }
    }
    else
    {
        if (keyPrefix != 0x02 && keyPrefix != 0x03)
        {
            DSecureZero(bin, sizeof(bin));
            return false;
        }
        DByte testXY[64];
        if (!DECP256K1::DecompressPubKey(bin + p, testXY))
        {
            DSecureZero(bin, sizeof(bin));
            return false;
        }
        DSecureZero(testXY, sizeof(testXY));
    }

    if (version) *version = ver;
    if (depth) *depth = d;
    if (parentFp)
    {
        parentFp[0] = bin[fpPos + 0];
        parentFp[1] = bin[fpPos + 1];
        parentFp[2] = bin[fpPos + 2];
        parentFp[3] = bin[fpPos + 3];
    }
    if (childNum) *childNum = cn;
    if (chain)
        for (DInt32 i = 0; i < 32; i++)
            chain[i] = bin[chainPos + i];
    if (keyData)
        for (DInt32 i = 0; i < 33; i++)
            keyData[i] = bin[p + i];

    DSecureZero(bin, sizeof(bin));
    return true;
}

// ============================================================================
// Bitcoin WIF (Wallet Import Format)
// ============================================================================

DStringA DBIP32::SerializeWIF(const DByte priv[DBIP32_KEY_SIZE], DByte versionByte, DBool compressed)
{
    if (priv == NULL) return DStringA("");
    if (((DSecureCompare::IsZero(priv, 32) ^ 1) & DSecureCompare::LessThan(priv, SECP256K1_N, 32)) == 0)
        return DStringA("");

    DByte payload[34];  // 1 (ver) + 32 (priv) + 1 (compressed flag)
    payload[0] = versionByte;
    for (DInt32 i = 0; i < 32; i++)
        payload[1 + i] = priv[i];
    DInt32 plen = 33;
    if (compressed)
    {
        payload[33] = 0x01;
        plen = 34;
    }
    DStringA ret = DBase58::EncodeCheck(payload, plen);
    DSecureZero(payload, sizeof(payload));
    return ret;
}

DBool DBIP32::ParseWIF(DCStr wif, DByte priv[DBIP32_KEY_SIZE], DByte* versionByte, DBool* compressed)
{
    if (wif == NULL || priv == NULL) return false;

    DByte payload[34];  // 里面是私钥, 校验全过才拷给 priv, 各出口都擦
    DInt32 n = DBase58::DecodeCheck(wif, payload, 34);
    if (n != 33 && n != 34)
    {
        DSecureZero(payload, sizeof(payload));
        return false;
    }

    DBool comp = false;
    if (n == 34)
    {
        if (payload[33] != 0x01)  // compressed flag must be 0x01
        {
            DSecureZero(payload, sizeof(payload));
            return false;
        }
        comp = true;
    }

    // 验证私钥有效性 (1 <= priv < n)
    DBool priv_valid =
        ((DSecureCompare::IsZero(payload + 1, 32) ^ 1) & DSecureCompare::LessThan(payload + 1, SECP256K1_N, 32)) != 0;
    if (!priv_valid)
    {
        DSecureZero(payload, sizeof(payload));
        return false;
    }

    if (versionByte) *versionByte = payload[0];
    for (DInt32 i = 0; i < 32; i++)
        priv[i] = payload[1 + i];
    if (compressed) *compressed = comp;

    DSecureZero(payload, sizeof(payload));
    return true;
}

DStringA DBIP32::EncodeAddress(const DByte* input, DInt32 inputLen, DByte versionByte)
{
    if (input == NULL || inputLen <= 0) return DStringA("");

    // payload = versionByte || HASH160(input)  (1 + 20 = 21 byte)
    DByte payload[21];
    payload[0] = versionByte;
    DRIPEMD160::Hash160(input, inputLen, payload + 1);

    return DBase58::EncodeCheck(payload, 21);
}

DBool DBIP32::MasterFromSeed(const DBuffer& seed, DBuffer& outPriv, DBuffer& outChain)
{
    if (&outPriv == &outChain || seed.IsNull() || seed.GetSize() < 16 || seed.GetSize() > 64)
    {
        if (&outPriv != &seed) outPriv.SecureWipe();
        if (&outChain != &seed) outChain.SecureWipe();
        return false;
    }
    DByte tmpKey[DBIP32_KEY_SIZE];
    DByte tmpChain[DBIP32_KEY_SIZE];
    if (!MasterFromSeed(seed.GetBuf(), (DInt32)seed.GetSize(), tmpKey, tmpChain))
    {
        DSecureZero(tmpKey, sizeof(tmpKey));
        DSecureZero(tmpChain, sizeof(tmpChain));
        if (&outPriv != &seed) outPriv.SecureWipe();
        if (&outChain != &seed) outChain.SecureWipe();
        return false;
    }
    DBuffer bufPriv(tmpKey, DBIP32_KEY_SIZE);
    DBuffer bufChain(tmpChain, DBIP32_KEY_SIZE);
    DSecureZero(tmpKey, sizeof(tmpKey));
    DSecureZero(tmpChain, sizeof(tmpChain));
    if (bufPriv.GetSize() != DBIP32_KEY_SIZE || bufChain.GetSize() != DBIP32_KEY_SIZE)
    {
        bufPriv.SecureWipe();
        bufChain.SecureWipe();
        if (&outPriv != &seed) outPriv.SecureWipe();
        if (&outChain != &seed) outChain.SecureWipe();
        return false;
    }
    outPriv.SecureWipe();
    outChain.SecureWipe();
    outPriv = static_cast<DBuffer&&>(bufPriv);
    outChain = static_cast<DBuffer&&>(bufChain);
    return true;
}

DBool DBIP32::DeriveChildPriv(const DBuffer& parent_priv, const DBuffer& parent_chain, DUInt32 index,
                              DBuffer& child_priv, DBuffer& child_chain)
{
    if (&child_priv == &child_chain || parent_priv.GetSize() != DBIP32_KEY_SIZE ||
        parent_chain.GetSize() != DBIP32_KEY_SIZE)
    {
        if (&child_priv != &parent_priv && &child_priv != &parent_chain) child_priv.SecureWipe();
        if (&child_chain != &parent_priv && &child_chain != &parent_chain) child_chain.SecureWipe();
        return false;
    }
    DByte tmpKey[DBIP32_KEY_SIZE];
    DByte tmpChain[DBIP32_KEY_SIZE];
    if (!DeriveChildPriv(parent_priv.GetBuf(), parent_chain.GetBuf(), index, tmpKey, tmpChain))
    {
        DSecureZero(tmpKey, sizeof(tmpKey));
        DSecureZero(tmpChain, sizeof(tmpChain));
        if (&child_priv != &parent_priv && &child_priv != &parent_chain) child_priv.SecureWipe();
        if (&child_chain != &parent_priv && &child_chain != &parent_chain) child_chain.SecureWipe();
        return false;
    }
    DBuffer bufPriv(tmpKey, DBIP32_KEY_SIZE);
    DBuffer bufChain(tmpChain, DBIP32_KEY_SIZE);
    DSecureZero(tmpKey, sizeof(tmpKey));
    DSecureZero(tmpChain, sizeof(tmpChain));
    if (bufPriv.GetSize() != DBIP32_KEY_SIZE || bufChain.GetSize() != DBIP32_KEY_SIZE)
    {
        bufPriv.SecureWipe();
        bufChain.SecureWipe();
        if (&child_priv != &parent_priv && &child_priv != &parent_chain) child_priv.SecureWipe();
        if (&child_chain != &parent_priv && &child_chain != &parent_chain) child_chain.SecureWipe();
        return false;
    }
    child_priv.SecureWipe();
    child_chain.SecureWipe();
    child_priv = static_cast<DBuffer&&>(bufPriv);
    child_chain = static_cast<DBuffer&&>(bufChain);
    return true;
}

DBool DBIP32::DeriveChildPub(const DBuffer& parent_pub, const DBuffer& parent_chain, DUInt32 index, DBuffer& child_pub,
                             DBuffer& child_chain)
{
    if (&child_pub == &child_chain || parent_pub.GetSize() != 33 || parent_chain.GetSize() != DBIP32_KEY_SIZE)
    {
        if (&child_pub != &parent_pub && &child_pub != &parent_chain) child_pub.SecureWipe();
        if (&child_chain != &parent_pub && &child_chain != &parent_chain) child_chain.SecureWipe();
        return false;
    }
    DByte tmpKey[33];
    DByte tmpChain[DBIP32_KEY_SIZE];
    if (!DeriveChildPub(parent_pub.GetBuf(), parent_chain.GetBuf(), index, tmpKey, tmpChain))
    {
        DSecureZero(tmpKey, sizeof(tmpKey));
        DSecureZero(tmpChain, sizeof(tmpChain));
        if (&child_pub != &parent_pub && &child_pub != &parent_chain) child_pub.SecureWipe();
        if (&child_chain != &parent_pub && &child_chain != &parent_chain) child_chain.SecureWipe();
        return false;
    }
    DBuffer bufPub(tmpKey, 33);
    DBuffer bufChain(tmpChain, DBIP32_KEY_SIZE);
    DSecureZero(tmpKey, sizeof(tmpKey));
    DSecureZero(tmpChain, sizeof(tmpChain));
    if (bufPub.GetSize() != 33 || bufChain.GetSize() != DBIP32_KEY_SIZE)
    {
        bufPub.SecureWipe();
        bufChain.SecureWipe();
        if (&child_pub != &parent_pub && &child_pub != &parent_chain) child_pub.SecureWipe();
        if (&child_chain != &parent_pub && &child_chain != &parent_chain) child_chain.SecureWipe();
        return false;
    }
    child_pub.SecureWipe();
    child_chain.SecureWipe();
    child_pub = static_cast<DBuffer&&>(bufPub);
    child_chain = static_cast<DBuffer&&>(bufChain);
    return true;
}

DBool DBIP32::DerivePrivByPath(const DBuffer& master_priv, const DBuffer& master_chain, DCStr path, DBuffer& out_priv,
                               DBuffer& out_chain)
{
    if (&out_priv == &out_chain || master_priv.GetSize() != DBIP32_KEY_SIZE ||
        master_chain.GetSize() != DBIP32_KEY_SIZE || path == NULL)
    {
        if (&out_priv != &master_priv && &out_priv != &master_chain) out_priv.SecureWipe();
        if (&out_chain != &master_priv && &out_chain != &master_chain) out_chain.SecureWipe();
        return false;
    }
    DByte tmpKey[DBIP32_KEY_SIZE];
    DByte tmpChain[DBIP32_KEY_SIZE];
    if (!DerivePrivByPath(master_priv.GetBuf(), master_chain.GetBuf(), path, tmpKey, tmpChain))
    {
        DSecureZero(tmpKey, sizeof(tmpKey));
        DSecureZero(tmpChain, sizeof(tmpChain));
        if (&out_priv != &master_priv && &out_priv != &master_chain) out_priv.SecureWipe();
        if (&out_chain != &master_priv && &out_chain != &master_chain) out_chain.SecureWipe();
        return false;
    }
    DBuffer bufPriv(tmpKey, DBIP32_KEY_SIZE);
    DBuffer bufChain(tmpChain, DBIP32_KEY_SIZE);
    DSecureZero(tmpKey, sizeof(tmpKey));
    DSecureZero(tmpChain, sizeof(tmpChain));
    if (bufPriv.GetSize() != DBIP32_KEY_SIZE || bufChain.GetSize() != DBIP32_KEY_SIZE)
    {
        bufPriv.SecureWipe();
        bufChain.SecureWipe();
        if (&out_priv != &master_priv && &out_priv != &master_chain) out_priv.SecureWipe();
        if (&out_chain != &master_priv && &out_chain != &master_chain) out_chain.SecureWipe();
        return false;
    }
    out_priv.SecureWipe();
    out_chain.SecureWipe();
    out_priv = static_cast<DBuffer&&>(bufPriv);
    out_chain = static_cast<DBuffer&&>(bufChain);
    return true;
}

DBool DBIP32::DerivePrivByPath(const DBuffer& master_priv, const DBuffer& master_chain, const DStringA& path,
                               DBuffer& out_priv, DBuffer& out_chain)
{
    return DerivePrivByPath(master_priv, master_chain, path.GetStr(), out_priv, out_chain);
}

DBool DBIP32::DerivePrivByPath(const DByte master_priv[DBIP32_KEY_SIZE], const DByte master_chain[DBIP32_KEY_SIZE],
                               const DStringA& path, DByte out_priv[DBIP32_KEY_SIZE], DByte out_chain[DBIP32_KEY_SIZE])
{
    return DerivePrivByPath(master_priv, master_chain, path.GetStr(), out_priv, out_chain);
}

DStringA DBIP32::SerializeWIF(const DBuffer& priv, DByte versionByte, DBool compressed)
{
    if (priv.GetSize() != DBIP32_KEY_SIZE) return DStringA("");
    return SerializeWIF(priv.GetBuf(), versionByte, compressed);
}

DBool DBIP32::ParseWIF(DCStr wif, DBuffer& outPriv, DByte* versionByte, DBool* compressed)
{
    outPriv.SecureWipe();
    if (wif == NULL)
    {
        return false;
    }
    DByte p[DBIP32_KEY_SIZE];
    if (!ParseWIF(wif, p, versionByte, compressed))
    {
        return false;
    }
    outPriv = DBuffer(p, DBIP32_KEY_SIZE);
    DSecureZero(p, sizeof(p));
    if (outPriv.GetSize() != DBIP32_KEY_SIZE)
    {
        outPriv.SecureWipe();
        return false;
    }
    return true;
}

DBool DBIP32::ParseWIF(const DStringA& wif, DBuffer& outPriv, DByte* versionByte, DBool* compressed)
{
    return ParseWIF(wif.GetStr(), outPriv, versionByte, compressed);
}

DBool DBIP32::ParseWIF(const DStringA& wif, DByte priv[DBIP32_KEY_SIZE], DByte* versionByte, DBool* compressed)
{
    return ParseWIF(wif.GetStr(), priv, versionByte, compressed);
}

DStringA DBIP32::EncodeAddress(const DBuffer& input, DByte versionByte)
{
    if (input.IsNull() || input.GetSize() == 0 || input.GetSize() > (DUInt32)D_INT_MAX) return DStringA("");
    return EncodeAddress(input.GetBuf(), (DInt32)input.GetSize(), versionByte);
}
