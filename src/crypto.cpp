// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "internal.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <zlib.h>

#include <array>
#include <map>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace iya::saml {
namespace {

struct Bio {
  BIO* bio = nullptr;
  explicit Bio(BIO* b) : bio(b) {}
  ~Bio() { BIO_free(bio); }
  Bio(const Bio&) = delete;
};

std::string bio_string(BIO* bio) {
  char* data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  if (len < 0 || data == nullptr) return "";
  return std::string(data, static_cast<size_t>(len));
}

const EVP_MD* md_by_name(const std::string& name) {
  if (name == "sha1" || name == "SHA1") return EVP_sha1();
  if (name == "sha384" || name == "SHA384") return EVP_sha384();
  if (name == "sha512" || name == "SHA512") return EVP_sha512();
  return EVP_sha256();
}

std::string bn_param(EVP_PKEY* key, const char* name) {
  BIGNUM* bn = nullptr;
  if (EVP_PKEY_get_bn_param(key, name, &bn) != 1 || bn == nullptr) return "";
  std::string out(static_cast<size_t>(BN_num_bytes(bn)), '\0');
  BN_bn2bin(bn, reinterpret_cast<unsigned char*>(out.data()));
  BN_free(bn);
  return out;
}

}  // namespace

OwnedKey load_private_key(const std::string& pem) {
  Bio bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio.bio) throw Failure("config", "the private key or certificate cannot be read: no PEM block");
  EVP_PKEY* key = PEM_read_bio_PrivateKey(bio.bio, nullptr, nullptr, nullptr);
  if (!key) throw Failure("config", "the private key or certificate cannot be read: unrecognized private key");
  return OwnedKey(key);
}

OwnedCert load_certificate(const std::string& pem) {
  Bio bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio.bio) throw Failure("config", "the private key or certificate cannot be read: no PEM block");
  X509* cert = PEM_read_bio_X509(bio.bio, nullptr, nullptr, nullptr);
  if (!cert) throw Failure("config", "the private key or certificate cannot be read: no PEM block");
  return OwnedCert(cert);
}

std::string certificate_to_pem(X509* cert) {
  Bio bio(BIO_new(BIO_s_mem()));
  if (!PEM_write_bio_X509(bio.bio, cert)) throw Failure("config", "the certificate cannot be written");
  return bio_string(bio.bio);
}

std::string private_key_to_pem(EVP_PKEY* key) {
  Bio bio(BIO_new(BIO_s_mem()));
  if (!PEM_write_bio_PrivateKey(bio.bio, key, nullptr, nullptr, 0, nullptr, nullptr)) throw Failure("config", "the private key cannot be written");
  return bio_string(bio.bio);
}

std::string certificate_der_b64(X509* cert) {
  int len = i2d_X509(cert, nullptr);
  if (len <= 0) throw Failure("config", "the certificate cannot be written");
  std::string der(static_cast<size_t>(len), '\0');
  unsigned char* p = reinterpret_cast<unsigned char*>(der.data());
  i2d_X509(cert, &p);
  return b64_encode(der);
}

bool same_public_key(EVP_PKEY* key, X509* cert) {
  EVP_PKEY* pub = cert ? X509_get0_pubkey(cert) : nullptr;
  return key && pub && EVP_PKEY_eq(key, pub) == 1;
}

std::string fingerprint_sha256(X509* cert) {
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  if (X509_digest(cert, EVP_sha256(), md, &len) != 1) throw Failure("config", "the certificate cannot be written");
  static const char* hex = "0123456789ABCDEF";
  std::string out;
  for (unsigned int i = 0; i < len; i++) {
    if (i) out.push_back(':');
    out.push_back(hex[md[i] >> 4]);
    out.push_back(hex[md[i] & 0xF]);
  }
  return out;
}

std::string valid_to_text(X509* cert) {
  const ASN1_TIME* when = X509_get0_notAfter(cert);
  struct tm tm {};
  if (!ASN1_TIME_to_tm(when, &tm)) throw Failure("config", "the certificate cannot be written");
  static const char* months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  char buf[64];
  std::snprintf(buf, sizeof buf, "%s %02d %02d:%02d:%02d %04d GMT", months[tm.tm_mon], tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, tm.tm_year + 1900);
  std::string text(buf);
  std::string replaced;
  for (size_t i = 0; i < text.size(); i++) {
    if (i + 1 < text.size() && text[i] == ' ' && text[i + 1] == '0') {
      replaced += "  ";
      i++;
    } else {
      replaced.push_back(text[i]);
    }
  }
  return replaced;
}

const std::vector<std::string>& key_types() {
  static const std::vector<std::string> types = {"rsa", "ec-p256", "ec-p384", "ec-p521", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
                                                 "slh-dsa-sha2-128s", "slh-dsa-shake-128s", "ml-kem-512", "ml-kem-768", "ml-kem-1024"};
  return types;
}

namespace {

OwnedKey generate_key(const std::string& type, int bits) {
  EVP_PKEY_CTX* ctx = nullptr;
  if (type == "rsa") {
    if (bits < 2048) throw Failure("config", "an RSA key of " + std::to_string(bits) + " bits is too small; 2048 or more is required");
    ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
  } else if (type == "ec-p256" || type == "ec-p384" || type == "ec-p521") {
    ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
  } else {
    static const std::map<std::string, const char*> names = {
        {"ml-dsa-44", "ML-DSA-44"},   {"ml-dsa-65", "ML-DSA-65"},   {"ml-dsa-87", "ML-DSA-87"},     {"slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s"},
        {"slh-dsa-shake-128s", "SLH-DSA-SHAKE-128s"}, {"ml-kem-512", "ML-KEM-512"}, {"ml-kem-768", "ML-KEM-768"}, {"ml-kem-1024", "ML-KEM-1024"}};
    auto found = names.find(type);
    if (found == names.end()) {
      std::string all;
      for (const auto& t : key_types()) all += (all.empty() ? "" : ", ") + t;
      throw Failure("config", "the key type " + type + " is not one of " + all);
    }
    ctx = EVP_PKEY_CTX_new_from_name(nullptr, found->second, nullptr);
  }
  OwnedKey key;
  bool ok = ctx && EVP_PKEY_keygen_init(ctx) == 1;
  if (ok && type == "rsa") ok = EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) == 1;
  if (ok && type.rfind("ec-", 0) == 0) {
    const char* group = type == "ec-p256" ? "P-256" : type == "ec-p384" ? "P-384" : "P-521";
    ok = EVP_PKEY_CTX_set_group_name(ctx, group) == 1;
  }
  if (ok) ok = EVP_PKEY_keygen(ctx, &key.key) == 1;
  EVP_PKEY_CTX_free(ctx);
  if (!ok) throw Failure("config", "the " + type + " key could not be generated");
  return key;
}

// The digest X509_sign takes for a key: SHA-256 for RSA and EC; none for ML-DSA and SLH-DSA.
const EVP_MD* cert_md(EVP_PKEY* key) { return EVP_PKEY_is_a(key, "RSA") || EVP_PKEY_is_a(key, "EC") ? EVP_sha256() : nullptr; }

}  // namespace

KeyPair make_key_pair(const std::string& common_name, int days, int bits, const std::string& organization, const std::string& san_uri) {
  return make_typed_key_pair("rsa", common_name, days, bits, organization, san_uri, nullptr, nullptr);
}

KeyPair make_typed_key_pair(const std::string& type, const std::string& common_name, int days, int bits, const std::string& organization,
                            const std::string& san_uri, EVP_PKEY* issuer_key, X509* issuer_cert) {
  if (days <= 0) days = 1095;
  if (bits == 0) bits = 3072;
  bool kem = type.rfind("ml-kem-", 0) == 0;
  if (kem && (!issuer_key || !issuer_cert))
    throw Failure("config", "an ML-KEM key cannot sign its own certificate; give the SP's signing key and certificate as the issuer");
  if (issuer_key && issuer_cert && !same_public_key(issuer_key, issuer_cert)) throw Failure("config", "the issuer certificate is not for the issuer key");
  OwnedKey key = generate_key(type, bits);
  OwnedCert cert(X509_new());
  if (!cert.cert) throw Failure("config", "the certificate could not be generated");
  X509_set_version(cert.cert, 2);
  unsigned char serial[16];
  RAND_bytes(serial, sizeof serial);
  serial[0] &= 0x7F;
  BIGNUM* bn = BN_bin2bn(serial, sizeof serial, nullptr);
  BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(cert.cert));
  BN_free(bn);
  X509_gmtime_adj(X509_getm_notBefore(cert.cert), -60);
  X509_gmtime_adj(X509_getm_notAfter(cert.cert), static_cast<long>(days) * 24L * 60L * 60L - 60L);
  X509_NAME* name = X509_get_subject_name(cert.cert);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8, reinterpret_cast<const unsigned char*>(common_name.c_str()), -1, -1, 0);
  if (!organization.empty()) {
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_UTF8, reinterpret_cast<const unsigned char*>(organization.c_str()), -1, -1, 0);
  }
  X509_set_issuer_name(cert.cert, issuer_cert ? X509_get_subject_name(issuer_cert) : name);
  X509_set_pubkey(cert.cert, key.key);
  X509_EXTENSION* usage = nullptr;
  X509V3_CTX v3;
  X509V3_set_ctx_nodb(&v3);
  X509V3_set_ctx(&v3, issuer_cert ? issuer_cert : cert.cert, cert.cert, nullptr, nullptr, 0);
  const char* usage_text = kem ? "critical,keyEncipherment"
                           : type == "rsa"          ? "digitalSignature,keyEncipherment"
                           : type.rfind("ec-", 0) == 0 ? "digitalSignature,keyAgreement"
                                                      : "digitalSignature";
  usage = X509V3_EXT_conf_nid(nullptr, &v3, NID_key_usage, usage_text);
  if (usage) {
    X509_add_ext(cert.cert, usage, -1);
    X509_EXTENSION_free(usage);
  }
  X509_EXTENSION* ext = kem ? nullptr : X509V3_EXT_conf_nid(nullptr, &v3, NID_ext_key_usage, "serverAuth,clientAuth");
  if (ext) {
    X509_add_ext(cert.cert, ext, -1);
    X509_EXTENSION_free(ext);
  }
  if (!san_uri.empty()) {
    std::string value = "URI:" + san_uri;
    X509_EXTENSION* san = X509V3_EXT_conf_nid(nullptr, &v3, NID_subject_alt_name, value.c_str());
    if (!san) throw Failure("config", "the certificate's subjectAltName could not be made from " + san_uri);
    X509_add_ext(cert.cert, san, -1);
    X509_EXTENSION_free(san);
  }
  X509_EXTENSION* bc = X509V3_EXT_conf_nid(nullptr, &v3, NID_basic_constraints, "critical,CA:FALSE");
  if (bc) {
    X509_add_ext(cert.cert, bc, -1);
    X509_EXTENSION_free(bc);
  }
  EVP_PKEY* signing = issuer_key ? issuer_key : key.key;
  if (X509_sign(cert.cert, signing, cert_md(signing)) == 0) throw Failure("config", "the certificate could not be generated");
  KeyPair pair;
  pair.private_key_pem = private_key_to_pem(key.key);
  pair.certificate_pem = certificate_to_pem(cert.cert);
  pair.fingerprint_sha256 = fingerprint_sha256(cert.cert);
  pair.valid_to = valid_to_text(cert.cert);
  return pair;
}

std::string b64_encode(const unsigned char* data, size_t len) {
  if (len == 0) return "";
  std::string out(((len + 2) / 3) * 4, '\0');
  int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()), data, static_cast<int>(len));
  if (n < 0) throw Failure("binding", "base64 failed");
  out.resize(static_cast<size_t>(n));
  return out;
}

std::string b64_encode(const std::string& data) { return b64_encode(reinterpret_cast<const unsigned char*>(data.data()), data.size()); }

std::string b64_decode(const std::string& in) {
  if (in.empty()) return "";
  std::string out((in.size() / 4) * 3 + 3, '\0');
  int n = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(out.data()), reinterpret_cast<const unsigned char*>(in.data()), static_cast<int>(in.size()));
  if (n < 0) throw Failure("binding", "base64 failed");
  int pad = 0;
  if (!in.empty() && in.back() == '=') pad++;
  if (in.size() > 1 && in[in.size() - 2] == '=') pad++;
  n -= pad;
  if (n < 0) n = 0;
  out.resize(static_cast<size_t>(n));
  return out;
}

std::string b64url_encode(const unsigned char* data, size_t len) {
  std::string out = b64_encode(data, len);
  for (char& c : out) {
    if (c == '+') c = '-';
    else if (c == '/') c = '_';
  }
  while (!out.empty() && out.back() == '=') out.pop_back();
  return out;
}

std::string b64url_encode(const std::string& data) { return b64url_encode(reinterpret_cast<const unsigned char*>(data.data()), data.size()); }

std::string b64url_decode(const std::string& in, const std::string& what) {
  for (char c : in) {
    bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
    if (!ok) throw Failure("signature", "the SET's " + what + " is not base64url");
  }
  // Decoded strictly: one character over a block, or non-zero unused trailing
  // bits in the last one, is not base64url (RFC 7515 section 2), so a segment
  // has one spelling.
  auto value_of = [](char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    return c == '-' ? 62 : 63;
  };
  size_t rest = in.size() % 4;
  if (rest == 1 || (rest == 2 && (value_of(in.back()) & 0x0F) != 0) || (rest == 3 && (value_of(in.back()) & 0x03) != 0))
    throw Failure("signature", "the SET's " + what + " is not base64url");
  std::string padded = in;
  for (char& c : padded) {
    if (c == '-') c = '+';
    else if (c == '_') c = '/';
  }
  while (padded.size() % 4) padded.push_back('=');
  try {
    return b64_decode(padded);
  } catch (...) {
    throw Failure("signature", "the SET's " + what + " is not base64url");
  }
}

std::string sha256_raw(const std::string& data) {
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  EVP_Digest(data.data(), data.size(), md, &len, EVP_sha256(), nullptr);
  return std::string(reinterpret_cast<char*>(md), len);
}

std::string sha1_raw(const std::string& data) {
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  EVP_Digest(data.data(), data.size(), md, &len, EVP_sha1(), nullptr);
  return std::string(reinterpret_cast<char*>(md), len);
}

std::string rsa_sign_pkcs1(EVP_PKEY* key, const std::string& data, const EVP_MD* md) {
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (!ctx) throw Failure("signature", "the message could not be signed");
  size_t len = 0;
  if (EVP_DigestSignInit(ctx, nullptr, md, nullptr, key) != 1 || EVP_DigestSignUpdate(ctx, data.data(), data.size()) != 1 ||
      EVP_DigestSignFinal(ctx, nullptr, &len) != 1) {
    EVP_MD_CTX_free(ctx);
    throw Failure("signature", "the message could not be signed");
  }
  std::string out(len, '\0');
  if (EVP_DigestSignFinal(ctx, reinterpret_cast<unsigned char*>(out.data()), &len) != 1) {
    EVP_MD_CTX_free(ctx);
    throw Failure("signature", "the message could not be signed");
  }
  EVP_MD_CTX_free(ctx);
  out.resize(len);
  return out;
}

std::string deflate_raw(const std::string& data) {
  z_stream stream {};
  if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
    throw Failure("binding", "the message could not be deflated");
  }
  stream.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(data.data()));
  stream.avail_in = static_cast<uInt>(data.size());
  std::string out;
  std::array<unsigned char, 4096> buf {};
  int rc = Z_OK;
  while (rc != Z_STREAM_END) {
    stream.next_out = buf.data();
    stream.avail_out = static_cast<uInt>(buf.size());
    rc = deflate(&stream, Z_FINISH);
    if (rc != Z_OK && rc != Z_STREAM_END) {
      deflateEnd(&stream);
      throw Failure("binding", "the message could not be deflated");
    }
    out.append(reinterpret_cast<char*>(buf.data()), buf.size() - stream.avail_out);
  }
  deflateEnd(&stream);
  return out;
}

std::string inflate_raw(const std::string& data) {
  z_stream stream {};
  if (inflateInit2(&stream, -15) != Z_OK) throw Failure("binding", "the message inflates past the limit");
  stream.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(data.data()));
  stream.avail_in = static_cast<uInt>(data.size());
  std::string out;
  std::array<unsigned char, 4096> buf {};
  int rc = Z_OK;
  const size_t limit = 1024 * 1024;
  while (rc != Z_STREAM_END) {
    stream.next_out = buf.data();
    stream.avail_out = static_cast<uInt>(buf.size());
    rc = inflate(&stream, Z_NO_FLUSH);
    if (rc != Z_OK && rc != Z_STREAM_END) {
      inflateEnd(&stream);
      if (out.size() > limit) throw Failure("binding", "the message inflates past the limit");
      throw Failure("deflate", "inflate failed");
    }
    out.append(reinterpret_cast<char*>(buf.data()), buf.size() - stream.avail_out);
    if (out.size() > limit) {
      inflateEnd(&stream);
      throw Failure("binding", "the message inflates past the limit");
    }
  }
  inflateEnd(&stream);
  return out;
}

}  // namespace iya::saml
