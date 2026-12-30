//
//  DBIP32.h
//
//  BIP-32: Hierarchical Deterministic (HD) Wallets — secp256k1 私钥派生
//  树, 一个 master seed 派生无限多 child 私钥, 节省 backup 复杂度.
//
//  应用:
//    - Bitcoin / Ethereum HD wallet (BIP-39 助记词 → BIP-32 master seed →
//      BIP-44 path 派生 m/44'/60'/0'/0/i)
//    - 商业 wallet (Trezor / Ledger / MetaMask / Coinbase Wallet)
//    - 任何需要 deterministic key tree 的协议
//
//  本档实现:
//    - Master key from seed: HMAC-SHA512("Bitcoin seed", seed) (seed 长度见 MasterFromSeed)
//    - Child Key Derivation (CKD-priv): 私钥 → 子私钥, 支持 hardened
//      (i ≥ 2^31) 和 non-hardened (i < 2^31)
//
//  另有 (后来补的): CKD-pub (公钥 → 子公钥, 仅 non-hardened)、xprv / xpub 序列化 (Base58Check)、WIF、
//  path 字符串解析与一键派生 (ParsePath / DerivePrivByPath, "m/44'/195'/0'/0/0" 这种 BIP-44 风格路径)。
//  BIP-39 助记词 → 种子见 BitCoin/DBIP39。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"

#define DBIP32_KEY_SIZE 32           // 私钥 / chain_code 各 32 byte
#define DBIP32_HARDENED 0x80000000U  // i >= 2^31 → hardened

// Extended key version codes (BIP-32 §11):
//   xprv / xpub = mainnet, tprv / tpub = testnet
#define DBIP32_VERSION_MAINNET_PRV 0x0488ADE4U  // xprv
#define DBIP32_VERSION_MAINNET_PUB 0x0488B21EU  // xpub
#define DBIP32_VERSION_TESTNET_PRV 0x04358394U  // tprv
#define DBIP32_VERSION_TESTNET_PUB 0x043587CFU  // tpub

// 78-byte serialized extended key (before Base58Check)
#define DBIP32_EXTKEY_BIN_SIZE 78

class DAPI DBIP32
{
public:
    // Master Key Generation (BIP-32 §3.1):
    //   I = HMAC-SHA512(key="Bitcoin seed", data=seed)
    //   master_priv = I[0..31];  master_chain = I[32..63]
    //   返回 false 如 I_L 不在有效范围 (1 ≤ priv < n) — 极小概率, caller
    //   应回调用更长 seed.
    //   seed: 强制 BIP-32 §3.1 的 128..512 bit (16..64 byte), 其它长度返回 false
    //   (BIP-39 出的种子是 64 byte)
    static DBool MasterFromSeed(const DByte* seed, DInt32 seedLen, DByte priv[DBIP32_KEY_SIZE],
                                DByte chain[DBIP32_KEY_SIZE]);

    // Child Key Derivation, 私钥 → 子私钥 (BIP-32 §3.2 CKD-priv):
    //   parent_priv:  父私钥 (32 byte)
    //   parent_chain: 父 chain code (32 byte)
    //   index:        i ∈ [0, 2^32). i ≥ 2^31 (DBIP32_HARDENED 标志位) =
    //                 hardened (用 priv 而非 pub 派生, 不能从 pub 派生子 pub)
    //   child_priv:   输出 32 byte
    //   child_chain:  输出 32 byte
    //
    //   返回 false 如:
    //     - I_L ≥ n (curve order, 极小概率)
    //     - child_priv == 0 (极小概率)
    //   caller 应当 retry 用 i+1 (per BIP-32).
    static DBool DeriveChildPriv(const DByte parent_priv[DBIP32_KEY_SIZE], const DByte parent_chain[DBIP32_KEY_SIZE],
                                 DUInt32 index, DByte child_priv[DBIP32_KEY_SIZE], DByte child_chain[DBIP32_KEY_SIZE]);

    // BIP-32 §3 Key Identifiers — fingerprint = first 4 bytes of HASH160 of
    // serialized compressed public key (33 byte: 0x02/0x03 || X).
    //   parent_priv:  32-byte secp256k1 priv key
    //   fingerprint:  输出 4 字节 BE
    // 用于 extended-key (xprv / xpub) serialization 中 parent fingerprint 字段.
    // 返回 false 如 priv 无效 (≥ n 或 == 0).
    static DBool Fingerprint(const DByte priv[DBIP32_KEY_SIZE], DByte fingerprint[4]);

    // BIP-32 §3.2 CKD-pub — Child Key Derivation, 公钥 → 子公钥 (non-hardened).
    //   parent_pub:    父 33-byte 压缩 pubkey (0x02/0x03 || X)
    //   parent_chain:  父 chain code (32 byte)
    //   index:         i ∈ [0, 2^31). hardened (i ≥ 2^31) 不能从 pub 派生 —
    //                  返回 false.
    //   child_pub:     输出 33 byte 压缩 pubkey
    //   child_chain:   输出 32 byte chain code
    //
    // 用途: watch-only wallet (xpub-only). holder 可以派生 receive address,
    //   不能 spend. 配合 BIP-44 path 派生 receive / change 链.
    //
    // 返回 false 如:
    //   - index ≥ 2^31 (hardened)
    //   - parent_pub 不是有效压缩 pubkey
    //   - I_L ≥ n (极小概率)
    //   - child_pub == 点 at infinity (即 I_L * G == -K_par, 极小概率)
    static DBool DeriveChildPub(const DByte parent_pub[33], const DByte parent_chain[DBIP32_KEY_SIZE], DUInt32 index,
                                DByte child_pub[33], DByte child_chain[DBIP32_KEY_SIZE]);

    // BIP-32 §11 Extended Key serialization. 78-byte 二进制布局:
    //   4B version (BE)
    //   1B depth
    //   4B parent fingerprint (BE; root = 0x00000000)
    //   4B child number i (BE; root = 0x00000000)
    //   32B chain code
    //   33B key data:
    //     priv:  0x00 || k (32 byte)
    //     pub:   0x02/0x03 || X (33 byte, compressed)
    //
    // SerializeExtKey: 拼 78 byte → Base58Check encode → xprv/xpub 字符串.
    //   version: 决定是 xprv vs xpub vs tprv vs tpub. 必须和 keyData 内容
    //            (priv 用 xprv/tprv, pub 用 xpub/tpub) 匹配, caller 责任.
    static DStringA SerializeExtKey(DUInt32 version, DByte depth, const DByte parentFp[4], DUInt32 childNum,
                                    const DByte chain[DBIP32_KEY_SIZE], const DByte keyData[33]);

    // Reverse: parse xprv/xpub Base58Check 字符串 → 78 byte fields.
    // 返回 false 如:
    //   - Base58Check decode 失败 (invalid char / checksum mismatch)
    //   - 解码长度 != 78
    //   - version 不是已知 xprv/xpub/tprv/tpub
    //   - priv key 的 prefix byte != 0x00
    //   - pub key 的 prefix byte ∉ {0x02, 0x03}
    // (depth/parentFp/childNum 范围未限制 — caller 自己检查 path 一致性.)
    static DBool ParseExtKey(DCStr str, DUInt32* version, DByte* depth, DByte parentFp[4], DUInt32* childNum,
                             DByte chain[DBIP32_KEY_SIZE], DByte keyData[33]);

    // BIP-32 path string parsing — "m/44'/0'/0'/0/0" 风格.
    //
    // 规则 (与实现一致):
    //   - 开头的 "m"/"M" 可有可无 (没有时直接就是 index 列表). 之后是 / 分隔的 index.
    //   - 末尾 ' 或 H/h 标 hardened, index |= 0x80000000.
    //   - index 是 0..(2^31 - 1) 的十进制数, 接受前导 0 (按数值算), 0 本身合法.
    //
    // 输入:
    //   path:   ASCII 字符串 (DCStr). NULL → 错误.
    //   indices: 输出数组, 写入每段 index (含 hardened flag bit).
    //   maxIndices: indices 数组容量.
    //
    // 返回写出 index 数; 失败 (NULL / 不以 m 开始 / index 超界 / maxIndices
    //   太小 / parse error) 返回 -1.
    //
    // 例: ParsePath("m/0'/1") → 写 [0x80000000, 1], 返回 2.
    static DInt32 ParsePath(DCStr path, DUInt32* indices, DInt32 maxIndices);

    // 一键 path 派生: master → 任意深度的 child priv.
    //   master_priv / master_chain: 32 byte each (来自 MasterFromSeed).
    //   path: BIP-32 path 字符串 (含或不含 leading "m/", "m" 单独表示 master).
    //   out_priv / out_chain: 输出 32 byte each.
    //
    // 返回 false 如:
    //   - path parse error
    //   - 路径过深 (硬上限 32 层)
    //   - 任一中间 CKD-priv 失败 (极小概率)
    //
    // 例: m/44'/0'/0'/0/0 → BIP-44 mainnet 比特币 receive address #0
    //     m/0'/1/2'/2/1000000000 → BIP-32 Test Vector 1 终点
    static DBool DerivePrivByPath(const DByte master_priv[DBIP32_KEY_SIZE], const DByte master_chain[DBIP32_KEY_SIZE],
                                  DCStr path, DByte out_priv[DBIP32_KEY_SIZE], DByte out_chain[DBIP32_KEY_SIZE]);

    // Bitcoin WIF (Wallet Import Format) — secp256k1 私钥导入 / 导出格式.
    //   payload = version_byte || priv_key_32 [|| 0x01 if compressed]
    //   version_byte: 0x80 (mainnet), 0xEF (testnet)
    //   compressed: true ⇒ 输出 derived address 用 compressed pubkey;
    //               WIF 字符串末尾 '1' 标识 (52 字符)
    //               false ⇒ 51 字符
    //   WIF = Base58Check(payload)
    //
    // 示例 mainnet uncompressed WIF: "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
    // 示例 mainnet compressed   WIF: "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617"
    static DStringA SerializeWIF(const DByte priv[DBIP32_KEY_SIZE], DByte versionByte, DBool compressed);

    // WIF 解析 + 验证 checksum + 提取 priv + version + compressed flag.
    // 失败 (invalid Base58 / checksum 错 / 长度非 33 也非 34 / 末尾非 0x01) 返回 false.
    static DBool ParseWIF(DCStr wif, DByte priv[DBIP32_KEY_SIZE], DByte* versionByte, DBool* compressed);

    // Bitcoin address derivation — 一键 (HASH160 → Base58Check) wrapper.
    //   addr = Base58Check(versionByte || HASH160(input))
    //
    // 典型用法:
    //   - mainnet P2PKH:  ver = 0x00, input = compressed pubkey (33B)
    //                     → "1..." address
    //   - testnet P2PKH:  ver = 0x6F, input = compressed pubkey (33B)
    //                     → "m..." or "n..." address
    //   - mainnet P2SH:   ver = 0x05, input = script_hash (20B)
    //                     → "3..." address
    //   - testnet P2SH:   ver = 0xC4, input = script_hash (20B)
    //                     → "2..." address
    //
    static DStringA EncodeAddress(const DByte* input, DInt32 inputLen, DByte versionByte);

    // —— 现代 DBuffer / DStringA 便捷重载 ——
    static DBool MasterFromSeed(const DBuffer& seed, DBuffer& outPriv, DBuffer& outChain);
    static DBool DeriveChildPriv(const DBuffer& parent_priv, const DBuffer& parent_chain, DUInt32 index,
                                 DBuffer& child_priv, DBuffer& child_chain);
    static DBool DeriveChildPub(const DBuffer& parent_pub, const DBuffer& parent_chain, DUInt32 index,
                                DBuffer& child_pub, DBuffer& child_chain);
    static DBool DerivePrivByPath(const DBuffer& master_priv, const DBuffer& master_chain, DCStr path,
                                  DBuffer& out_priv, DBuffer& out_chain);
    static DBool DerivePrivByPath(const DBuffer& master_priv, const DBuffer& master_chain, const DStringA& path,
                                  DBuffer& out_priv, DBuffer& out_chain);
    static DBool DerivePrivByPath(const DByte master_priv[DBIP32_KEY_SIZE], const DByte master_chain[DBIP32_KEY_SIZE],
                                  const DStringA& path, DByte out_priv[DBIP32_KEY_SIZE],
                                  DByte out_chain[DBIP32_KEY_SIZE]);
    static DStringA SerializeWIF(const DBuffer& priv, DByte versionByte, DBool compressed);
    static DBool ParseWIF(DCStr wif, DBuffer& outPriv, DByte* versionByte, DBool* compressed);
    static DBool ParseWIF(const DStringA& wif, DBuffer& outPriv, DByte* versionByte, DBool* compressed);
    static DBool ParseWIF(const DStringA& wif, DByte priv[DBIP32_KEY_SIZE], DByte* versionByte, DBool* compressed);
    static DStringA EncodeAddress(const DBuffer& input, DByte versionByte);
};
