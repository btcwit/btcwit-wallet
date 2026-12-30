//
//  DECP256K1.h
//
//  secp256k1 — Bitcoin / Ethereum 主曲线 (Koblitz curve, a = 0, b = 7).
//
//  Spec: SEC 2 §2.4.1 (Certicom Research).
//
//  应用:
//    - Bitcoin: P2PKH / P2SH / SegWit signature, Lightning Network
//    - Ethereum: secp256k1 signature on transactions, EIP-155 / EIP-1559
//    - Schnorr (BIP-340) — 同曲线，sign 算法不同 (后续 PR)
//    - Stellar / Filecoin / 大量公链 wallet
//
//  与 secp256r1 (P-256) 的区别:
//    - 不同 prime p = 2^256 - 2^32 - 977 (vs P-256 用 NIST 复杂 prime)
//    - a = 0 (P-256 是 a = -3) → doubling 公式简化
//    - 不同 b, n, G
//    - Fast reduction 简单: c mod p = c_low + c_high * 0x1000003D1
//
//  本档实现 ECDH + ECDSA + BIP-340 Schnorr + BIP-32 用的点运算 / 公钥压缩 / 公钥恢复。
//
//  常数时间 (2026-09): 碰私钥 / nonce 的接口 (DerivePublicKey / ECDH / ECDSA_Sign(Recoverable) / SchnorrXOnlyPubKey /
//  SchnorrSign, 以及 PointAddScalarG 的标量) 不按秘密值分支、不按秘密值做下标 —— 完备公式 + 4 位定窗 +
//  常数时间查表 + 掩码选择的模运算, 做法与验证见 DECP256K1.cpp 文件头。机械检查: dream_test --ctime-k1
//  (Scripts/ctime_run.sh; 不同私钥的执行轨迹与访存地址逐条相同)。验签 / 恢复 / 解压只处理公开数据。
//  (同目录的 DECP256 / DECP384 / DECP521 仍不是常数时间。)
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

#define DECP256K1_KEY_SIZE 32                // private / shared 都 32 byte
#define DECP256K1_PUBKEY_SIZE 64             // uncompressed (X || Y), no SEC1 0x04 prefix
#define DECP256K1_SIG_SIZE 64                // raw r||s (32+32), 不是 DER
#define DECP256K1_SEC1_UNCOMPRESSED_SIZE 65  // 0x04 || X || Y
#define DECP256K1_SEC1_COMPRESSED_SIZE 33    // 0x02/0x03 || X

class DAPI DECP256K1
{
public:
    static DBool KeyGen(DByte sk[DECP256K1_KEY_SIZE], DByte pk[DECP256K1_PUBKEY_SIZE]);

    // sk: 32-byte big-endian private key, must satisfy 1 ≤ d < n
    // pk: 64-byte output (X || Y, big-endian, no prefix)
    static DBool DerivePublicKey(const DByte sk[DECP256K1_KEY_SIZE], DByte pk[DECP256K1_PUBKEY_SIZE]);

    static DBool IsValidPublicKey(const DByte pk[DECP256K1_PUBKEY_SIZE]);

    // ECDH: shared = (sk * peerPk).X
    static DBool ECDH(const DByte sk[DECP256K1_KEY_SIZE], const DByte peerPk[DECP256K1_PUBKEY_SIZE],
                      DByte shared[DECP256K1_KEY_SIZE]);

    // ECDSA Sign (RFC 6979 deterministic via HMAC-SHA-256). s 归一到低半 (s ≤ (n-1)/2, 同 libsecp256k1 / BIP-62 /
    // EIP-2): (r, s) 与 (r, n-s) 都能验过, 只输出低的那个。(2026-09 起; 之前原样输出 s。ECDSA_Verify 两种都认。)
    static DBool ECDSA_Sign(const DByte sk[DECP256K1_KEY_SIZE], const DByte msgHash[DECP256K1_KEY_SIZE],
                            DByte sig[DECP256K1_SIG_SIZE]);

    // 可恢复签名: 同 ECDSA_Sign (低 S), 另给 recoveryId (0..3, 约定同 ECDSA_Recover: bit 0 = R.y 奇偶, bit 1 = R.x ≥ n)。
    // 以太坊 eth_sign 的 v = 27 + recoveryId, EIP-155 交易是 chainId * 2 + 35 + recoveryId。
    static DBool ECDSA_SignRecoverable(const DByte sk[DECP256K1_KEY_SIZE], const DByte msgHash[DECP256K1_KEY_SIZE],
                                       DByte sig[DECP256K1_SIG_SIZE], DByte* recoveryId);

    // Hedged RFC 6979 §3.6 variants (mix 32 fresh CSPRNG bytes to protect against fault attacks)
    static DBool ECDSA_SignHedged(const DByte sk[DECP256K1_KEY_SIZE], const DByte msgHash[DECP256K1_KEY_SIZE],
                                  DByte sig[DECP256K1_SIG_SIZE]);
    static DBool ECDSA_SignRecoverableHedged(const DByte sk[DECP256K1_KEY_SIZE],
                                             const DByte msgHash[DECP256K1_KEY_SIZE], DByte sig[DECP256K1_SIG_SIZE],
                                             DByte* recoveryId);

    // ECDSA Verify (FIPS 186-5 style, accepts both low-S and high-S).
    static DBool ECDSA_Verify(const DByte pk[DECP256K1_PUBKEY_SIZE], const DByte msgHash[DECP256K1_KEY_SIZE],
                              const DByte sig[DECP256K1_SIG_SIZE]);

    // Strict non-malleable ECDSA Verify (BIP-62 / BIP-146 / EIP-2: rejects s > (n - 1) / 2).
    static DBool ECDSA_VerifyLowS(const DByte pk[DECP256K1_PUBKEY_SIZE], const DByte msgHash[DECP256K1_KEY_SIZE],
                                  const DByte sig[DECP256K1_SIG_SIZE]);

    // BIP-340 Schnorr (Bitcoin Taproot, BIP-340 §3).
    //   Public key is 32-byte X-only (Y-coordinate is implicit, must be even).
    //   Signature is 64-byte (R_x || s).
    //   Nonce derivation per BIP-340 (deterministic via tagged SHA-256).

    // Derive 32-byte X-only public key from 32-byte private key.
    // 与 ECDSA pubkey 不同: pkXOnly 仅 32 字节 X-coordinate, Y 隐含 (必偶).
    static DBool SchnorrXOnlyPubKey(const DByte sk[DECP256K1_KEY_SIZE], DByte pkXOnly[DECP256K1_KEY_SIZE]);

    // Schnorr Sign per BIP-340.
    //   sk: 32-byte private key
    //   msg: 32-byte message (typically pre-hashed; BIP-340 doesn't hash for you)
    //   aux: 32-byte auxiliary random (caller fills with CSPRNG, or 32 zeros for
    //        deterministic mode — both produce valid sigs per spec)
    //   sig: 64-byte output (R_x[32] || s[32])
    static DBool SchnorrSign(const DByte sk[DECP256K1_KEY_SIZE], const DByte msg[DECP256K1_KEY_SIZE],
                             const DByte aux[DECP256K1_KEY_SIZE], DByte sig[DECP256K1_SIG_SIZE]);

    // Schnorr Verify per BIP-340 §3.4.
    //   pkXOnly: 32-byte X-only public key
    //   msg: 32-byte message
    //   sig: 64-byte signature
    static DBool SchnorrVerify(const DByte pkXOnly[DECP256K1_KEY_SIZE], const DByte msg[DECP256K1_KEY_SIZE],
                               const DByte sig[DECP256K1_SIG_SIZE]);

    // BIP-340 tagged_hash(tag, x) = SHA256(SHA256(tag) || SHA256(tag) || x) for arbitrary-length x.
    static DVoid TaggedHash(const DChar* tag, const DByte* x, DInt32 xLen, DByte out[DECP256K1_KEY_SIZE]);

    // BIP-32 CKD-pub support — point operations exposed as primitives.
    //
    // Q = k * G + P, all operations mod secp256k1 group order.
    //   k: 32-byte BE scalar (must be 1 ≤ k < n)
    //   P: 64-byte (X || Y) BE input pubkey (must be on curve)
    //   Q: 64-byte (X || Y) BE output pubkey
    //
    // Returns false if:
    //   - k = 0 or k ≥ n
    //   - P not on curve
    //   - Q is point at infinity (即 k*G == -P, 极小概率)
    static DBool PointAddScalarG(const DByte k[DECP256K1_KEY_SIZE], const DByte P[DECP256K1_PUBKEY_SIZE],
                                 DByte Q[DECP256K1_PUBKEY_SIZE]);

    // SEC1 §2.3.3 compressed pubkey serialization (validates point on curve; writes 0^33 on invalid input):
    //   compressed = 0x02 || X  if Y 偶
    //   compressed = 0x03 || X  if Y 奇
    static DVoid CompressPubKey(const DByte P[DECP256K1_PUBKEY_SIZE], DByte out33[33]);
    static DBool TryCompressPubKey(const DByte P[DECP256K1_PUBKEY_SIZE], DByte out33[33]);
    static DBool CompressPublicKey(const DByte P[DECP256K1_PUBKEY_SIZE], DByte out33[33]);

    // SEC1 §2.3.4 compressed / uncompressed pubkey serialization & parsing:
    static DBool DecompressPubKey(const DByte in33[33], DByte P[DECP256K1_PUBKEY_SIZE]);
    static DBool DecompressPublicKey(const DByte in33[33], DByte P[DECP256K1_PUBKEY_SIZE]);
    static DBool EncodeSEC1Uncompressed(const DByte P[DECP256K1_PUBKEY_SIZE],
                                        DByte out65[DECP256K1_SEC1_UNCOMPRESSED_SIZE]);
    static DBool ParseSEC1PublicKey(const DByte* sec1, DInt32 sec1Len, DByte P[DECP256K1_PUBKEY_SIZE]);

    // ECDSA public-key recovery (SEC1 §4.1.6):
    //   Given (msgHash, sig, recoveryId), 还原 sign 时用的 pubkey.
    //
    //   recoveryId:
    //     bit 0 = R.y parity (0=even, 1=odd)
    //     bit 1 = (r 是否需要 += n 来得到真正的 R.x; 极小概率 case;
    //              对 secp256k1 p ≈ n, 实际上 v ∈ {2,3} 几乎从不出现)
    //   合法范围 0..3.
    //
    //   公式: Q = r^-1 * (s * R - e * G), e = msgHash mod n.
    //
    //   应用: Ethereum eth_sign / EIP-155 / BTC SignedMessage 解码.
    //         signature compact form (r||s||v) 可以推 sender pubkey.
    //
    //   返回 false 如:
    //     - recoveryId ∉ {0,1,2,3}
    //     - 解出的 R 不在曲线
    //     - r 或 s == 0 或 ≥ n
    //     - Q 是 infinity (极小概率)
    static DBool ECDSA_Recover(const DByte msgHash[DECP256K1_KEY_SIZE], const DByte sig[DECP256K1_SIG_SIZE],
                               DByte recoveryId, DByte pk[DECP256K1_PUBKEY_SIZE]);

    // Modern DBuffer Overloads
    static DBuffer DerivePublicKey(const DBuffer& sk);
    static DBuffer ECDH(const DBuffer& sk, const DBuffer& peerPk);
    static DBuffer ECDSA_Sign(const DBuffer& sk, const DBuffer& msgHash);
    static DBuffer ECDSA_SignHedged(const DBuffer& sk, const DBuffer& msgHash);
    static DBool ECDSA_Verify(const DBuffer& pk, const DBuffer& msgHash, const DBuffer& sig);
    static DBool ECDSA_VerifyLowS(const DBuffer& pk, const DBuffer& msgHash, const DBuffer& sig);
    static DBuffer SchnorrXOnlyPubKey(const DBuffer& sk);
    static DBuffer SchnorrSign(const DBuffer& sk, const DBuffer& msg, const DBuffer& aux = DBuffer());
    static DBool SchnorrVerify(const DBuffer& pkXOnly, const DBuffer& msg, const DBuffer& sig);
    static DBuffer PointAddScalarG(const DBuffer& k, const DBuffer& P);
    static DBuffer CompressPubKey(const DBuffer& P);
    static DBuffer DecompressPubKey(const DBuffer& in33);
    static DBuffer EncodeSEC1Uncompressed(const DBuffer& P);
    static DBuffer ParseSEC1PublicKey(const DBuffer& sec1);
    static DBuffer ECDSA_Recover(const DBuffer& msgHash, const DBuffer& sig, DByte recoveryId);
};
