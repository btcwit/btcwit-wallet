//
//  DTLS13Fingerprint.h
//
//  TLS ClientHello fingerprinting — JA3 (Salesforce 2017) and JA3
//  hash. Widely used in network monitoring, threat intel, fraud
//  detection to identify the client software stack from the TLS
//  ClientHello shape.
//
//  JA3 format (string):
//    SSLVersion,CipherSuites,Extensions,EllipticCurves,EllipticCurvePointFormats
//
//  Each field is decimal numeric IDs joined by "-" (no separator if a
//  field is empty, but the comma separators stay). Then MD5 the whole
//  string for the JA3 hash.
//
//  Example:
//    771,4865-4866-4867,0-10-13-43-51,29-23-24,0
//    → MD5 = 0e26d4854a47d4a26c08eb78ce0c2bcd (just an example)
//
//  GREASE values (RFC 8701) — values where (val & 0x0F0F) == 0x0A0A —
//  are excluded from the fingerprint per Salesforce's reference impl,
//  since clients randomize them per connection.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DTLS13Fingerprint
{
public:
    // Compute the JA3 string form from a ClientHello body (excluding the
    // 4-byte handshake header).
    //
    //   ch_body, ch_body_len:  ClientHello body bytes
    //   out_buf, out_cap:      caller buffer for ASCII string (no NUL
    //                          terminator written; caller adds if needed)
    //   out_len_out:           bytes actually written
    //
    // Returns true on success.
    static DBool ComputeJA3String(const DByte* ch_body, DInt32 ch_body_len, DByte* out_buf, DInt32 out_cap,
                                  DInt32* out_len_out);

    // Compute the JA3 hash (MD5 of the JA3 string).
    static DBool ComputeJA3Hash(const DByte* ch_body, DInt32 ch_body_len, DByte hash_out[16]);

    // ---- PR-44: JA4 (FoxIO 2023, modern JA3 successor) ----
    //
    // JA4 format: JA4_a + "_" + JA4_b + "_" + JA4_c   (36 ASCII chars total)
    //
    //   JA4_a (10 chars): t13d{NN}{NN}{aa}
    //     t/q     : TCP / QUIC transport
    //     13      : TLS version
    //     d/i     : SNI present (d=destination) / absent (i=inbound)
    //     {NN}    : cipher_count zero-padded 2 digits (GREASE excluded)
    //     {NN}    : extension_count 2 digits (GREASE excluded, includes
    //                SNI even though SNI excluded from JA4_c)
    //     {aa}    : 2-char marker = first+last char of first ALPN ASCII
    //                code, or "00" if no ALPN
    //
    //   JA4_b (12 chars): first 12 hex chars of SHA256 of:
    //     comma-joined hex (4-digit lowercase) of sorted cipher suites
    //
    //   JA4_c (12 chars): first 12 hex chars of SHA256 of:
    //     comma-joined hex of sorted extension types (excluding SNI and
    //     ALPN — those positions appear in JA4_a) + "_" + comma-joined
    //     hex of signature_algorithms IN ORIGINAL ORDER
    //
    // For TCP TLS 1.3 the prefix is "t13".
    static DBool ComputeJA4String(const DByte* ch_body, DInt32 ch_body_len, DByte* out_buf, DInt32 out_cap,
                                  DInt32* out_len_out);

private:
    D_DISALLOW_ALL_DEFAULT(DTLS13Fingerprint);
};
