//
//  DBIP39.h —— BIP-39 助记词 (英文词表)
//  Created by BTCWit Contributors.
//
//  BIP-39: 128..256 位熵 + SHA-256 的前 ENT/32 位 (校验和) 每 11 位对一个词 → 12 / 15 / 18 / 21 / 24 个词;
//  助记词 + passphrase 经 PBKDF2-HMAC-SHA512 (2048 轮, salt = "mnemonic" + passphrase) 得 64 字节种子, 喂给 BIP-32
//  (DBIP32::MasterFromSeed)。TRON 钱包 (TronLink 等) 再按 m/44'/195'/0'/0/i 派生。
//
//  词表: 只做英文 (用户 2026-09-30 定) —— bitcoin/bips 仓库 bip-0039/english.txt, 由 Scripts/gen_bip39_wordlist.py 生成
//  DBIP39Wordlist_en.inc (生成时核对 SHA-256 = 2f5eed53…dbda, 2048 词、升序、前 4 个字母互不相同)。
//  规范化: BIP-39 要求助记词与 passphrase 先做 NFKD。英文助记词是纯 ASCII (NFKD 不变); passphrase **只收 ASCII**
//  (用户 2026-09-30 定), 含非 ASCII 字节就返回 false —— Dream 还没有 NFKD (DUnicodeNorm 只做 NFC / NFD), 宁可拒,
//  也不算出跟别的钱包不一样的种子。
//  秘密: 熵 / 助记词 / 种子。词 ↔ 下标都扫全表、按掩码选 (不按秘密下标取表项, 查词不因内容提前退出), 中间缓冲用完即
//  DSecureZero。助记词字符串的长度随词而变, 这点隐藏不了。
//  判据: trezor/python-mnemonic 的 vectors.json (BIP-39 文档指向的官方向量) 英文 24 组: 熵 ↔ 助记词、助记词 + "TREZOR"
//  → 种子 → 主密钥 xprv; 另有独立 Python 参考实现 (Scripts/gen_bip39_fixture.py) 补的 15 / 21 词与各种 passphrase。
//
#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"

#define DBIP39_SEED_SIZE 64
#define DBIP39_MAX_ENTROPY 32

class DAPI DBIP39
{
public:
    // 熵 (16 / 20 / 24 / 28 / 32 字节) → 助记词 (12..24 个小写词, 单个空格分隔)。长度不对返回 false。
    static DBool EntropyToMnemonic(const DByte* entropy, DInt32 len, DStringA& mnemonic);
    static DBool EntropyToMnemonic(const DBuffer& entropy, DStringA& mnemonic);

    // 助记词 → 熵, 只认规范写法 (EntropyToMnemonic 的输出形式): 小写英文词、词间恰一个空格、首尾没有空白; 词数是
    // 12 / 15 / 18 / 21 / 24、每个词都在词表里、校验和对。entropy 至少 DBIP39_MAX_ENTROPY 字节, *len 出参 (字节数)。
    // 任一条不满足返回 false (用户输入的大小写 / 多余空白由上层先规范好)。
    static DBool MnemonicToEntropy(DCStr mnemonic, DByte* entropy, DInt32* len);
    static DBool MnemonicToEntropy(DCStr mnemonic, DBuffer& outEntropy);
    static DBool MnemonicToEntropy(const DStringA& mnemonic, DBuffer& outEntropy);

    // = MnemonicToEntropy 能成功
    static DBool Validate(DCStr mnemonic);
    static DBool Validate(const DStringA& mnemonic);

    // 助记词 + passphrase → 64 字节种子: PBKDF2-HMAC-SHA512(password = 助记词, salt = "mnemonic" + passphrase, 2048, 64)。
    // 按 BIP-39 这一步不校验助记词 (要校验先调 Validate), 助记词原样参与 —— 要跟别的钱包一致就传规范写法。
    // passphrase 可为 NULL (= "")。助记词或 passphrase 含非 ASCII 字节返回 false (见文件头 "规范化")。
    static DBool MnemonicToSeed(DCStr mnemonic, DCStr passphrase, DByte seed[DBIP39_SEED_SIZE]);
    static DBool MnemonicToSeed(DCStr mnemonic, DCStr passphrase, DBuffer& outSeed);
    static DBool MnemonicToSeed(const DStringA& mnemonic, const DStringA& passphrase, DBuffer& outSeed);

    // 用系统 CSPRNG (DBaseAPI::SecureRandom) 取熵并转成助记词。words: 12 / 15 / 18 / 21 / 24, 其它返回 false。
    static DBool Generate(DInt32 words, DStringA& mnemonic);
};
