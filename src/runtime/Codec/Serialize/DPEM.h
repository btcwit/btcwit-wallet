//
//  DPEM.h
//
//  PEM (Privacy-Enhanced Mail) encoding per RFC 7468.
//
//  PEM 是 X.509 / PKCS#1 / PKCS#8 / SSH 等 crypto 序列化格式的标准 ASCII
//  wrapper. 任何 DER (binary) 都可以打包到 PEM:
//
//    -----BEGIN <LABEL>-----
//    base64(<DER>)  (64 chars per line)
//    -----END <LABEL>-----
//
//  Common labels:
//    "CERTIFICATE"           X.509 cert
//    "RSA PRIVATE KEY"       PKCS#1 RSA private key
//    "PRIVATE KEY"           PKCS#8 PrivateKeyInfo
//    "PUBLIC KEY"            SubjectPublicKeyInfo
//    "EC PRIVATE KEY"        SEC 1 EC private key
//    "CERTIFICATE REQUEST"   PKCS#10 CSR
//    "X509 CRL"              X.509 CRL
//
//  Use case:
//    - 读取 .pem 证书 / 私钥文件 (与 OpenSSL / nginx / Apache / Let's Encrypt
//      certbot 输出兼容)
//    - 写入 PEM 格式 to disk for tooling interop
//    - 与 DASN1 / DRSAPKCS1 / DRSAOAEP / DRSAPSS / DECP256 等 crypto 模块
//      pairing
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DPEM
{
public:
    // Encode DER bytes into PEM text.
    //   label: ASCII label without dashes (e.g. "CERTIFICATE")
    //   der/derLen: input binary
    //   out: caller buffer, must be ≥ pem_max_size(label, derLen) bytes
    //   outCap: out buffer capacity (bytes)
    // Returns number of bytes written (excluding any NUL); -1 on error.
    static DInt32 Encode(const DChar* label, const DByte* der, DInt32 derLen, DChar* out, DInt32 outCap);

    // Decode PEM text into raw DER bytes.
    //   pem/pemLen: PEM text (may have trailing whitespace / CRLF)
    //   expectedLabel: NULL to accept any label, or specific (e.g. "CERTIFICATE")
    //                  to require a match
    //   der: caller output buffer
    //   derCap: capacity in bytes
    // Returns DER length written; -1 on parse error / label mismatch /
    // buffer too small.
    static DInt32 Decode(const DChar* pem, DInt32 pemLen, const DChar* expectedLabel, DByte* der, DInt32 derCap);

    // Compute upper bound for Encode output size (includes \n line endings).
    //   = ⌈derLen·4/3⌉ + ⌈⌈derLen·4/3⌉/64⌉ + 2*(11 + len(label)) + extra
    // Use this to size the out buffer.
    static DInt32 EncodedMaxSize(const DChar* label, DInt32 derLen);
};
