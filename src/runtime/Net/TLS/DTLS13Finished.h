//
//  DTLS13Finished.h
//
//  TLS 1.3 Finished message (RFC 8446 §4.4.4).
//
//  Finished is the LAST handshake message in each direction; it MACs the
//  full transcript hash so far with a key derived from that direction's
//  traffic secret. Mismatch = protocol abort.
//
//      finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
//      verify_data  = HMAC-Hash(finished_key, Transcript-Hash)
//      Finished message = HandshakeHeader(20) || verify_data
//
//  BaseKey for client Finished = client_handshake_traffic_secret
//  BaseKey for server Finished = server_handshake_traffic_secret
//
//  Transcript covers (client side, verifying server Finished):
//      ClientHello, ServerHello, EncryptedExtensions, [Certificate,
//      CertificateVerify], (i.e., everything THROUGH the message right
//      before server Finished — server's transcript ends at CertificateVerify)
//
//  Transcript covers (server side / client computing own Finished):
//      Same as above PLUS server Finished (i.e., transcript right before
//      client Finished is added).
//
//  This MVP supports SHA-256 only (matches DTLS13Client's MVP cipher
//  AES_128_GCM_SHA256). SHA-384 variant straightforward to add when needed.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DTLS13Finished
{
public:
    // Compute the verify_data field of a Finished message.
    //   base_secret[32]: the directional handshake traffic secret
    //                    (client_hs_ts to compute client Finished /
    //                     server_hs_ts to compute server Finished)
    //   tHash[32]:       transcript-hash up to (but not including) this Finished
    //   verify_data[32]: caller buffer; output verify_data
    // Returns true on success.
    static DBool ComputeVerifyData_SHA256(const DByte base_secret[32], const DByte tHash[32], DByte verify_data[32]);

    // Verify a received Finished message body (= verify_data).
    //   base_secret[32]: peer's directional traffic secret
    //   tHash[32]:       transcript-hash that the peer would have used
    //   peer_verify_data / vdLen: bytes received in peer's Finished body
    // Returns true iff peer_verify_data matches the locally computed value.
    // Length-mismatch → false. Constant-time comparison.
    static DBool VerifyPeer_SHA256(const DByte base_secret[32], const DByte tHash[32], const DByte* peer_verify_data,
                                   DInt32 vdLen);

    // ---- SHA-384 变体 (TLS_AES_256_GCM_SHA384, R2.13): secret / tHash / verify_data 都是 48 字节 ----
    static DBool ComputeVerifyData_SHA384(const DByte base_secret[48], const DByte tHash[48], DByte verify_data[48]);
    static DBool VerifyPeer_SHA384(const DByte base_secret[48], const DByte tHash[48], const DByte* peer_verify_data,
                                   DInt32 vdLen);

private:
    D_DISALLOW_ALL_DEFAULT(DTLS13Finished);
};
