//
//  DTLS13Rec.h
//
//  TLS 1.3 Record Layer (RFC 8446 §5).
//
//  TLSCiphertext on wire:
//    struct {
//      ContentType opaque_type = application_data(23);   // 1 byte
//      ProtocolVersion legacy_record_version = 0x0303;    // 2 byte
//      uint16 length;                                      // 2 byte
//      opaque encrypted_record[length];
//    } TLSCiphertext;
//
//  encrypted_record = AEAD-Encrypt(write_key, nonce, additional_data, plaintext)
//    plaintext = TLSInnerPlaintext = { content; ContentType type; uint8 padding[]; }
//    nonce = static_iv XOR (00000000 || seq_num_be8)   // 12 byte
//    additional_data = TLSCiphertext header (5 byte: opaque_type | version | length)
//
//  ContentType values:
//    20 = change_cipher_spec
//    21 = alert
//    22 = handshake
//    23 = application_data
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

#define DTLS13_CT_CCS 20
#define DTLS13_CT_ALERT 21
#define DTLS13_CT_HANDSHAKE 22
#define DTLS13_CT_APPDATA 23

#define DTLS13_REC_HDR_SIZE 5
#define DTLS13_REC_TAG_SIZE 16  // GCM / Poly1305 tag

class DAPI DTLS13Rec
{
public:
    // ---- AES-128-GCM record encrypt/decrypt ----
    //
    //   key[16], iv[12]: from key schedule TrafficKeyIV
    //   seq: 64-bit sequence number (caller increments per record)
    //   content_type: ContentType for inner plaintext
    //   plaintext/ptLen: inner content (NOT including type byte; we append)
    //   record_out: caller buffer ≥ ptLen + 1 + 16 + 5 byte
    //   recordLen_out: total bytes written
    static DBool Encrypt_AES128_GCM(const DByte key[16], const DByte iv[12], DUInt64 seq, DByte content_type,
                                    const DByte* plaintext, DInt32 ptLen, DByte* record_out, DInt32* recordLen_out);

    //   record/recLen: full TLSCiphertext (5 + body)
    //   plaintext_out: at least recLen-5-16 bytes
    //   ptLen_out: actual plaintext length
    //   content_type_out: extracted ContentType
    // Decrypt_*: plaintext_out **容量必须 ≥ recLen - 5 - 16** (= TLSInnerPlaintext 长度, 上限 2^14+240):
    // AEAD 直接原地解到 plaintext_out, 前 *ptLen_out 字节是 content, 其后是 content_type + 零填充 (可忽略).
    // Encrypt_*: record_out 容量 ≥ 5 + ptLen + 1 + 16; plaintext 可与 record_out+5 重叠. 两侧都零分配 (2026-09).
    static DBool Decrypt_AES128_GCM(const DByte key[16], const DByte iv[12], DUInt64 seq, const DByte* record,
                                    DInt32 recLen, DByte* plaintext_out, DInt32* ptLen_out, DByte* content_type_out);

    // ---- AES-256-GCM ----
    static DBool Encrypt_AES256_GCM(const DByte key[32], const DByte iv[12], DUInt64 seq, DByte content_type,
                                    const DByte* plaintext, DInt32 ptLen, DByte* record_out, DInt32* recordLen_out);

    static DBool Decrypt_AES256_GCM(const DByte key[32], const DByte iv[12], DUInt64 seq, const DByte* record,
                                    DInt32 recLen, DByte* plaintext_out, DInt32* ptLen_out, DByte* content_type_out);

    // ---- ChaCha20-Poly1305 (RFC 8439, RFC 8446 §5) ----
    //
    //   key[32]: ChaCha20 key from key schedule TrafficKeyIV
    //   iv[12]:  static IV; per-record nonce = iv XOR seq_be8
    // Same plaintext / record layout as the AES-GCM variants. Cipher suite
    // = TLS_CHACHA20_POLY1305_SHA256 (0x1303).
    static DBool Encrypt_ChaCha20_Poly1305(const DByte key[32], const DByte iv[12], DUInt64 seq, DByte content_type,
                                           const DByte* plaintext, DInt32 ptLen, DByte* record_out,
                                           DInt32* recordLen_out);

    static DBool Decrypt_ChaCha20_Poly1305(const DByte key[32], const DByte iv[12], DUInt64 seq, const DByte* record,
                                           DInt32 recLen, DByte* plaintext_out, DInt32* ptLen_out,
                                           DByte* content_type_out);

    // Helper: build per-record nonce by XORing seq into iv
    static DVoid BuildNonce(const DByte iv[12], DUInt64 seq, DByte nonce[12]);

    // ---- PR-36: record framing for streaming I/O ----
    //
    // Inspect a buffer of bytes from the network and determine whether a
    // complete TLSCiphertext record is available.
    //
    //   buf, buf_len:  bytes received so far
    //   record_len_out: if return true, total bytes consumed by the next
    //                   record (5-byte header + ciphertext body)
    //   need_more_out:  if return false, how many more bytes are needed
    //                   for the next record (≥ 1)
    //
    // Returns true iff buf contains at least one complete TLSCiphertext.
    // Returns false otherwise; caller reads more bytes from the socket
    // and retries.
    //
    // This is purely a length/framing check; the caller still has to call
    // Decrypt_AES128_GCM / etc. on the consumed bytes to get plaintext.
    static DBool TryParseRecord(const DByte* buf, DInt32 buf_len, DInt32* record_len_out, DInt32* need_more_out);

private:
    D_DISALLOW_ALL_DEFAULT(DTLS13Rec);
};
