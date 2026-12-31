#pragma once

// A self-signed certificate made for one test server. The including file defines VERIFY.

#include <string>

#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

namespace {

struct Certificate
{
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *cert = X509_new();

    explicit Certificate(const std::string &names)
    {
        X509_set_version(cert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
        X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
        X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
        X509_set_pubkey(cert, key);
        X509_NAME *name = X509_NAME_new();
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("wsnet test"), -1, -1, 0);
        X509_set_subject_name(cert, name);
        X509_set_issuer_name(cert, name);
        X509_NAME_free(name);
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);
        for (const auto &[nid, value] : {std::pair<int, std::string>{NID_subject_alt_name, names},
                                         std::pair<int, std::string>{NID_basic_constraints, "critical,CA:TRUE"},
                                         std::pair<int, std::string>{NID_key_usage, "critical,digitalSignature,keyCertSign"},
                                         std::pair<int, std::string>{NID_subject_key_identifier, "hash"},
                                         std::pair<int, std::string>{NID_authority_key_identifier, "keyid"}}) {
            X509_EXTENSION *ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value.c_str());
            VERIFY(ext != nullptr);
            X509_add_ext(cert, ext, -1);
            X509_EXTENSION_free(ext);
        }
        VERIFY(X509_sign(cert, key, EVP_sha256()) > 0);
    }
    ~Certificate()
    {
        X509_free(cert);
        EVP_PKEY_free(key);
    }
    std::string pem() const
    {
        BIO *bio = BIO_new(BIO_s_mem());
        PEM_write_bio_X509(bio, cert);
        char *data = nullptr;
        const long size = BIO_get_mem_data(bio, &data);
        const std::string s(data, static_cast<size_t>(size));
        BIO_free(bio);
        return s;
    }
};

} // namespace
