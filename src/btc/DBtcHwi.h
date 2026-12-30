//
//  DBtcHwi.h —— 比特币 USB 硬件钱包原生协议引擎 (Coldcard / Trezor / Ledger / BitBox02 / Jade / OneKey)
//  Created by BTCWit Contributors.
//
//  跨平台、零 CRT、零外部依赖 (严格遵循核心分层边界: 协议层纯跨平台, OS HID 传输通过 IDBtcHidTransport 注入):
//    1. 设备指纹与型号识别表 (USB VID / PID):
//       - Coldcard Mk2/Mk3/Mk4/Q  (0xD13E:0xCC10) — CKCC 64B 分包协议 (ping / xpub / show_address / psbt)
//       - Trezor One / T / Safe 3 / Safe 5 (0x1209:0x53C1, 0x534C:0x0001) — 0x3F '##' Protobuf-over-HID
//       - Ledger Nano S / S+ / X / Stax / Flex (0x2C97:*) — 0x0101 0x05 APDU-over-HID (CLA=0xE1 BTC App v2)
//       - BitBox02 (0x03EB:0x2403), Blockstream Jade (0x10C4:0xEA60 / 0x1A86:0x55D4), OneKey / KeepKey
//    2. 完整线级协议编解码与安全核验 (含单测可注入 Mock Transport):
//       - Coldcard CKCC 帧编解码 (BuildCkccPackets / ReassembleCkccPackets)
//       - Trezor Protobuf-HID 帧编解码 (BuildTrezorPackets / ReassembleTrezorPackets / GetPublicKey / GetAddress)
//       - Ledger APDU-HID 帧编解码 (BuildLedgerHidPackets / ReassembleLedgerHidPackets / GetMasterFingerprint / GetXpub)
//
#pragma once

#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"
#include "btc/DBtcAddress.h"
#include "btc/DBtcTx.h"

enum DBtcHwiVendor : DInt32
{
    DBTC_HWI_UNKNOWN = 0,
    DBTC_HWI_COLDCARD = 1,
    DBTC_HWI_TREZOR = 2,
    DBTC_HWI_LEDGER = 3,
    DBTC_HWI_BITBOX02 = 4,
    DBTC_HWI_JADE = 5,
    DBTC_HWI_ONEKEY = 6,
    DBTC_HWI_KEEPKEY = 7
};

#define DBTC_HWI_MAX_DEVICES 16

struct DAPI DBtcHwiDeviceInfo
{
    DBtcHwiVendor vendor;
    DUInt16 vid;
    DUInt16 pid;
    DInt32 interfaceNumber;
    DStringA vendorName;
    DStringA modelName;
    DStringA serialNumber;
    DStringA devicePath;   // OS HID 设备路径 (仅供本机打开句柄, 不得从不可信 JS 任意构造)
    DStringA fingerprint;  // 可选: 握手后读出的 8 位主指纹 hex
    DBool supportsUsbSign;

    DBtcHwiDeviceInfo();
};

// 平台无关的 64 字节 USB HID 传输回调接口 (Windows hid.dll / macOS IOKit / 单测 Mock)
class DAPI IDBtcHidTransport
{
public:
    virtual ~IDBtcHidTransport() {}
    virtual DInt32 Enumerate(DBtcHwiDeviceInfo* outDevices, DInt32 maxDevices) = 0;
    virtual DVoid* Open(DCStr devicePath) = 0;
    virtual DBool WritePacket64(DVoid* handle, const DByte packet64[64]) = 0;
    virtual DBool ReadPacket64(DVoid* handle, DByte outPacket64[64], DUInt32 timeoutMs) = 0;
    virtual DVoid Close(DVoid* handle) = 0;
};

struct DAPI DBtcHwiXpubResult
{
    DBool ok;
    DStringA fingerprintHex;  // 8 位小写 hex 主指纹
    DStringA xpub;            // 标准 xpub / tpub
    DStringA derivationPath;  // 如 "m/84'/0'/0'"
    DStringA modelName;
    DStringA pairingCode;  // BitBox02 Noise_XX OLED 配对校验码 (其他设备为空)
    DStringA message;

    DBtcHwiXpubResult();
};

struct DAPI DBtcHwiAddressResult
{
    DBool ok;
    DStringA address;
    DStringA derivationPath;
    DBool displayedOnDevice;
    DStringA message;

    DBtcHwiAddressResult();
};

class DAPI DBtcHwi
{
public:
    // ── 1. VID / PID 硬件钱包型号识别 ──
    static DBool IdentifyUsbDevice(DUInt16 vid, DUInt16 pid, DBtcHwiVendor& outVendor, DStringA& outVendorName,
                                   DStringA& outModelName, DBool& outSupportsUsbSign);
    static DCStr VendorToString(DBtcHwiVendor vendor);

    // ── 2. Coldcard CKCC 协议 64B 分帧编解码 ──
    static DBool BuildCkccPackets(const DByte* msg, DInt32 msgLen, DBuffer& outPackets64);
    static DBool ParseCkccPacketChunk(const DByte pkt64[64], DByte* outPayload, DInt32& outChunkLen, DBool& outIsLast);

    // ── 3. Trezor v1/v2 Protobuf-over-HID 64B 分帧编解码 ──
    static DBool BuildTrezorPackets(DUInt16 msgType, const DByte* protobufPayload, DInt32 payloadLen,
                                    DBuffer& outPackets64);
    static DBool ParseTrezorFirstPacket(const DByte pkt64[64], DUInt16& outMsgType, DUInt32& outTotalLen,
                                        DByte* outFirstChunk, DInt32& outFirstLen);
    static DBool EncodeTrezorBip32PathField(const DUInt32* path, DInt32 pathLen, DBuffer& outProto);

    // ── 4. Ledger Bitcoin App v2 APDU-over-HID (Channel 0x0101, Tag 0x05) + Merkleized KV Commitments ──
    static DBool BuildLedgerApdu(DByte cla, DByte ins, DByte p1, DByte p2, const DByte* data, DInt32 dataLen,
                                 DBuffer& outApdu);
    static DBool BuildLedgerHidPackets(const DByte* apdu, DInt32 apduLen, DBuffer& outPackets64);
    static DBool ParseLedgerHidFirstPacket(const DByte pkt64[64], DUInt32& outTotalLen, DByte* outChunk,
                                           DInt32& outChunkLen);
    static DBool ComputeLedgerMerkleRoot(const DByte (*leafHashes)[32], DInt32 leafCount, DByte outRoot[32]);

    // ── 5. BitBox02 U2F-HID 64B 分帧 & Noise_XX_25519_ChaChaPoly_SHA256 加密通道 ──
    static DBool BuildBitBoxHidPackets(DUInt32 cid, DByte cmd, const DByte* payload, DInt32 payloadLen,
                                       DBuffer& outPackets64);
    static DBool ParseBitBoxHidFirstPacket(const DByte pkt64[64], DUInt32& outCid, DByte& outCmd, DUInt16& outTotalLen,
                                           DByte* outChunk, DInt32& outChunkLen);
    // BitBox02 官方 OLED 屏幕配对校验码 (Base32 前 20 字符格式化为 "XXXXX XXXXX\nXXXXX XXXXX", 防 MITM)
    static DBool ComputeBitBoxPairingCode(const DByte noiseChannelHash32[32], DStringA& outCode);
    // 建立 BitBox02 Noise_XX 加密握手并导出本次通道的 20 位 Base32 OLED 配对校验码与 32B 通道哈希
    static DBool GetBitBoxPairingCode(IDBtcHidTransport* transport, const DBtcHwiDeviceInfo& dev,
                                      DStringA& outPairingCode, DByte outChannelHash32[32], DStringA* errOut = NULL);

    // Ledger Bitcoin App v2 多签/策略钱包注册 (CLA=0xE1 INS=0x02 REGISTER_WALLET + SW=0xE000 回调 -> 32B walletId + 32B HMAC)
    static DBool RegisterLedgerMultisigWallet(IDBtcHidTransport* transport, const DBtcHwiDeviceInfo& dev,
                                              DCStr walletName, DCStr descriptorTemplate, const DStringA* keyExprs,
                                              DInt32 keyCount, DByte outWalletId32[32], DByte outHmac32[32],
                                              DStringA* errOut = NULL);

    // ── 6. 高层硬件钱包交互 (使用注入的 OS HID 传输或 Mock 传输) ──
    static DInt32 EnumerateHardwareWallets(IDBtcHidTransport* transport, DBtcHwiDeviceInfo* outDevices,
                                           DInt32 maxDevices);

    // 解析标准 BIP-32 路径 (如 "m/84'/0'/0'") 为 uint32 数组
    static DBool ParseDerivationPath(DCStr pathStr, DUInt32* outSteps, DInt32 maxSteps, DInt32& outCount);

    // 从已连接的 USB 硬件钱包读取指定路径的 xpub 与主指纹 (支持 Coldcard / Trezor / Ledger / BitBox02)
    static DBool GetXpub(IDBtcHidTransport* transport, const DBtcHwiDeviceInfo& dev, DCStr derivationPath,
                         DBtcNetwork network, DBtcHwiXpubResult& outRes);

    // 请求硬件钱包在设备物理屏幕上展示并核验指定路径的收款地址 (Coldcard / Trezor / Ledger / BitBox02)
    static DBool VerifyAddressOnDevice(IDBtcHidTransport* transport, const DBtcHwiDeviceInfo& dev, DCStr derivationPath,
                                       DBtcInputSpendKind spendKind, DBtcNetwork network, DBtcHwiAddressResult& outRes);

    // 通过 USB 原生协议签名 PSBT (支持 Coldcard CKCC / Trezor SignTx 状态机 / Ledger Merkle SIGN_PSBT / BitBox02 Noise-XX)
    static DBool SignPsbtOverUsb(IDBtcHidTransport* transport, const DBtcHwiDeviceInfo& dev, const DByte* psbtBytes,
                                 DInt32 psbtLen, DBuffer& outSignedPsbt, DStringA* errOut = NULL);
};
