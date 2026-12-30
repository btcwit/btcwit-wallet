//
//  DTLS13ClientAuth.cpp
//

#include "DTLS13ClientAuth.h"
#include "DTLS13Wire.h"
#include "DTLS13X509.h"
#include "Crypt/ECC/DEd25519.h"

static const char kClientLabel[] = "TLS 1.3, client CertificateVerify";

DInt32 DTLS13ClientAuth::SplitCertificateChain(const DByte* der, DInt32 len, const DByte** certs, DInt32* lengths,
                                               DInt32 capacity)
{
    if (!der || len <= 0 || len > 65536 || !certs || !lengths || capacity <= 0) return -1;
    DInt32 pos = 0, count = 0;
    while (pos < len)
    {
        if (count >= capacity || count >= 16 || len - pos < 2 || der[pos] != 0x30) return -1;
        DInt32 header = 2, body = der[pos + 1];
        if (body & 128)
        {
            DInt32 bytes = body & 127;
            if (bytes == 0 || bytes > 3 || len - pos < 2 + bytes || der[pos + 2] == 0) return -1;
            body = 0;
            for (DInt32 i = 0; i < bytes; ++i)
                body = (body << 8) | der[pos + 2 + i];
            if (body < 128) return -1;
            header += bytes;
        }
        if (body == 0 || body > len - pos - header) return -1;
        certs[count] = der + pos;
        lengths[count++] = header + body;
        pos += header + body;
    }
    return count;
}

static DBool _CertMatchesPrivKey(const DByte* certDer, DInt32 certLen, const DTLS13PrivKey& key)
{
    if (!key.IsValid()) return false;
    DTLS13X509::DTLS13PubKeyDesc pk;
    if (!DTLS13X509::ExtractPubKeyDesc(certDer, certLen, &pk)) return false;
    if (key.alg == DTLS13_PK_ED25519 && pk.alg == 0) return DStdLib::memcmp(pk.ed25519_pk, key.ed_pub, 32) == 0;
    if (key.alg == DTLS13_PK_EC_P256 && pk.alg == 1) return DStdLib::memcmp(pk.ecdsa_pk, key.ec_pub, 64) == 0;
    if (key.alg == DTLS13_PK_EC_P384 && pk.alg == 3) return DStdLib::memcmp(pk.ecdsa_p384_pk, key.ec_pub, 96) == 0;
    if (key.alg == DTLS13_PK_RSA && pk.alg == 2)
    {
        return pk.rsa_n_len == key.rsa_n_len && pk.rsa_e_len == key.rsa_e_len &&
               DStdLib::memcmp(pk.rsa_n, key.rsa_n, (DSizeT)pk.rsa_n_len) == 0 &&
               DStdLib::memcmp(pk.rsa_e, key.rsa_e, (DSizeT)pk.rsa_e_len) == 0;
    }
    return false;
}

static DBool _SameName(const DByte* a, DInt32 aLen, const DByte* b, DInt32 bLen)
{
    return a != NULL && b != NULL && aLen > 0 && aLen == bLen && DStdLib::memcmp(a, b, (DSizeT)aLen) == 0;
}

DBool DTLS13ClientAuth::NormalizeCertificateChain(const DByte* der, DInt32 len, const DTLS13PrivKey* key,
                                                  DBuffer& outChain)
{
    if (!der || len <= 0) return false;
    const DByte* certs[16];
    DInt32 lengths[16];
    DInt32 n = SplitCertificateChain(der, len, certs, lengths, 16);
    if (n <= 0) return false;
    if (n == 1)
    {
        DBuffer single((DVoid*)der, len);
        if ((DInt32)single.GetSize() != len) return false;
        outChain = single;
        return true;
    }

    const DByte* subj[16];
    DInt32 subjLen[16];
    const DByte* iss[16];
    DInt32 issLen[16];
    DBool selfIssued[16];
    for (DInt32 i = 0; i < n; ++i)
    {
        subj[i] = NULL;
        subjLen[i] = 0;
        iss[i] = NULL;
        issLen[i] = 0;
        if (!DTLS13X509::ExtractSubjectNameDER(certs[i], lengths[i], &subj[i], &subjLen[i]))
        {
            subj[i] = NULL;
            subjLen[i] = 0;
        }
        if (!DTLS13X509::ExtractIssuerNameDER(certs[i], lengths[i], &iss[i], &issLen[i]))
        {
            iss[i] = NULL;
            issLen[i] = 0;
        }
        selfIssued[i] = _SameName(subj[i], subjLen[i], iss[i], issLen[i]);
    }

    DInt32 leafIdx = -1;
    if (key != NULL && key->IsValid())
    {
        for (DInt32 i = 0; i < n; ++i)
        {
            if (_CertMatchesPrivKey(certs[i], lengths[i], *key))
            {
                leafIdx = i;
                break;
            }
        }
    }
    if (leafIdx < 0)
    {
        for (DInt32 pass = 0; pass < 2 && leafIdx < 0; ++pass)
        {
            for (DInt32 i = 0; i < n; ++i)
            {
                if (subj[i] == NULL || (pass == 0 && selfIssued[i])) continue;
                DBool isIssuerOfOther = false;
                for (DInt32 j = 0; j < n; ++j)
                {
                    if (j != i && _SameName(subj[i], subjLen[i], iss[j], issLen[j]))
                    {
                        isIssuerOfOther = true;
                        break;
                    }
                }
                if (!isIssuerOfOther)
                {
                    leafIdx = i;
                    break;
                }
            }
        }
    }
    if (leafIdx < 0) leafIdx = 0;

    DInt32 order[16];
    DBool used[16];
    for (DInt32 i = 0; i < n; ++i)
        used[i] = false;
    order[0] = leafIdx;
    used[leafIdx] = true;
    DInt32 ordered = 1;

    while (ordered < n)
    {
        DInt32 cur = order[ordered - 1];
        if (iss[cur] == NULL) break;
        DInt32 nextIdx = -1;
        for (DInt32 pass = 0; pass < 2 && nextIdx < 0; ++pass)
        {
            for (DInt32 j = 0; j < n; ++j)
            {
                if (used[j] || (pass == 0 && selfIssued[j])) continue;
                if (_SameName(subj[j], subjLen[j], iss[cur], issLen[cur]))
                {
                    nextIdx = j;
                    break;
                }
            }
        }
        if (nextIdx < 0) break;
        order[ordered++] = nextIdx;
        used[nextIdx] = true;
    }
    for (DInt32 j = 0; j < n; ++j)
    {
        if (!used[j]) order[ordered++] = j;
    }

    DBuffer tmp((DUInt32)len);
    if ((DInt32)tmp.GetSize() != len) return false;
    DInt32 writePos = 0;
    for (DInt32 k = 0; k < n; ++k)
    {
        DInt32 idx = order[k];
        DStdLib::memcpy(tmp.GetBuf() + writePos, certs[idx], (DSizeT)lengths[idx]);
        writePos += lengths[idx];
    }
    outChain = tmp;
    return true;
}

DInt32 DTLS13ClientAuth::ComputeClientSignedContent(const DByte* tHash, DInt32 tHashLen, DByte* out, DInt32 outCap)
{
    if (!tHash || !out || tHashLen <= 0 || tHashLen > 64 || outCap <= 0) return -1;
    DInt32 label_len = (DInt32)(sizeof(kClientLabel) - 1);  // 33
    DInt32 total = 64 + label_len + 1 + tHashLen;
    if (outCap < total) return -1;

    DByte* p = out;
    for (DInt32 i = 0; i < 64; i++)
        *p++ = 0x20;
    for (DInt32 i = 0; i < label_len; i++)
        *p++ = (DByte)kClientLabel[i];
    *p++ = 0x00;
    for (DInt32 i = 0; i < tHashLen; i++)
        *p++ = tHash[i];
    return total;
}

DBool DTLS13ClientAuth::BuildResponse_Ed25519(const DByte* cr_ctx, DInt32 cr_ctx_len, const DByte* const* client_certs,
                                              const DInt32* client_cert_lens, DInt32 n_client_certs,
                                              const DByte client_priv[64], const DByte tHash[32], DByte* cert_msg_out,
                                              DInt32 cert_msg_cap, DInt32* cert_msg_len_out, DByte* cv_msg_out,
                                              DInt32 cv_msg_cap, DInt32* cv_msg_len_out)
{
    if (!client_priv || !tHash || !cert_msg_out || !cv_msg_out) return false;
    if (!cert_msg_len_out || !cv_msg_len_out) return false;
    if (n_client_certs <= 0 || !client_certs || !client_cert_lens) return false;
    if (cr_ctx_len < 0 || cr_ctx_len > 255 || (cr_ctx_len > 0 && !cr_ctx)) return false;

    // ---- Build Certificate handshake message ----
    // Body = ctx + cert list (each cert + empty extensions)
    DByte cert_body[2048];
    DInt32 cert_body_len = DTLS13Wire::BuildCertificateBody(cr_ctx, cr_ctx_len, client_certs, client_cert_lens,
                                                            n_client_certs, cert_body, sizeof(cert_body));
    if (cert_body_len <= 0) return false;
    if (cert_msg_cap < 4 + cert_body_len) return false;

    DTLS13Wire::BuildHsHeader(DTLS13_HS_CERTIFICATE, cert_body_len, cert_msg_out);
    for (DInt32 i = 0; i < cert_body_len; i++)
        cert_msg_out[4 + i] = cert_body[i];
    *cert_msg_len_out = 4 + cert_body_len;

    // ---- Build CertificateVerify ----
    DByte signed_content[256];
    DInt32 sc_len = ComputeClientSignedContent(tHash, 32, signed_content, sizeof(signed_content));
    if (sc_len <= 0) return false;

    DByte sig[64];
    DEd25519::Sign(client_priv, signed_content, sc_len, sig);
    DSecureZero(signed_content, sizeof(signed_content));

    DByte cv_body[128];
    DInt32 cv_body_len = DTLS13Wire::BuildCertificateVerifyBody(DTLS13_SIG_ED25519, sig, 64, cv_body, sizeof(cv_body));
    if (cv_body_len <= 0) return false;
    if (cv_msg_cap < 4 + cv_body_len) return false;

    DTLS13Wire::BuildHsHeader(DTLS13_HS_CERTIFICATE_VERIFY, cv_body_len, cv_msg_out);
    for (DInt32 i = 0; i < cv_body_len; i++)
        cv_msg_out[4 + i] = cv_body[i];
    *cv_msg_len_out = 4 + cv_body_len;
    return true;
}

// ---- R1.5 (2026-09): 任意算法 ----

DInt32 DTLS13ClientAuth::BuildCertificateMsg(const DByte* cr_ctx, DInt32 cr_ctx_len, const DByte* const* client_certs,
                                             const DInt32* client_cert_lens, DInt32 n_client_certs, DByte* out,
                                             DInt32 outCap)
{
    if (!out || cr_ctx_len < 0 || cr_ctx_len > 255 || (cr_ctx_len > 0 && !cr_ctx)) return -1;
    if (n_client_certs < 0 || (n_client_certs > 0 && (!client_certs || !client_cert_lens))) return -1;
    if (outCap < 4) return -1;
    DInt32 bodyLen;
    if (n_client_certs > 0)
    {
        bodyLen = DTLS13Wire::BuildCertificateBody(cr_ctx, cr_ctx_len, client_certs, client_cert_lens, n_client_certs,
                                                   out + 4, outCap - 4);
        if (bodyLen <= 0) return -1;
    }
    else
    {
        bodyLen = 1 + cr_ctx_len + 3;
        if (outCap < 4 + bodyLen) return -1;
        out[4] = (DByte)cr_ctx_len;
        for (DInt32 i = 0; i < cr_ctx_len; i++)
            out[5 + i] = cr_ctx[i];
        out[5 + cr_ctx_len] = 0;
        out[6 + cr_ctx_len] = 0;
        out[7 + cr_ctx_len] = 0;  // certificate_list 空
    }
    DTLS13Wire::BuildHsHeader(DTLS13_HS_CERTIFICATE, bodyLen, out);
    return 4 + bodyLen;
}

DBool DTLS13ClientAuth::BuildResponseAny(const DByte* cr_ctx, DInt32 cr_ctx_len, const DByte* const* client_certs,
                                         const DInt32* client_cert_lens, DInt32 n_client_certs,
                                         const DTLS13PrivKey& key, DUInt16 sig_scheme, const DByte* tHash,
                                         DInt32 tHashLen, DByte* cert_msg_out, DInt32 cert_msg_cap,
                                         DInt32* cert_msg_len_out, DByte* cv_msg_out, DInt32 cv_msg_cap,
                                         DInt32* cv_msg_len_out)
{
    if (!tHash || (tHashLen != 32 && tHashLen != 48)) return false;
    if (!cert_msg_out || !cv_msg_out || !cert_msg_len_out || !cv_msg_len_out || cv_msg_cap < 8) return false;
    if (!key.IsValid() || n_client_certs <= 0 || !client_certs || !client_cert_lens) return false;
    if (cr_ctx_len < 0 || cr_ctx_len > 255 || (cr_ctx_len > 0 && !cr_ctx)) return false;

    DInt32 cl = BuildCertificateMsg(cr_ctx, cr_ctx_len, client_certs, client_cert_lens, n_client_certs, cert_msg_out,
                                    cert_msg_cap);
    if (cl <= 0) return false;
    *cert_msg_len_out = cl;

    DByte content[256];
    DInt32 sc = ComputeClientSignedContent(tHash, tHashLen, content, sizeof(content));
    if (sc <= 0) return false;

    DByte sig[DTLS13_PK_RSA_MAX];
    DInt32 sigLen = 0;
    DBool signOk = DTLS13PrivKey::SignTls(key, sig_scheme, content, sc, sig, (DInt32)sizeof(sig), &sigLen);
    DSecureZero(content, sizeof(content));
    if (!signOk) return false;

    DInt32 cvBody = DTLS13Wire::BuildCertificateVerifyBody(sig_scheme, sig, sigLen, cv_msg_out + 4, cv_msg_cap - 4);
    if (cvBody <= 0) return false;
    DTLS13Wire::BuildHsHeader(DTLS13_HS_CERTIFICATE_VERIFY, cvBody, cv_msg_out);
    *cv_msg_len_out = 4 + cvBody;
    return true;
}
