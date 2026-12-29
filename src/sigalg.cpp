// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "sigalg.hpp"

#include "crypto_table.hpp"
#include "jose_std.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/opensslv.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/rsa.h>

#include <cstring>
#include <memory>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL 3.5 or later is required (ML-DSA, SLH-DSA and the message signature API)"
#endif

namespace iya::saml::sigalg {
namespace {

struct PkeyFree {
  void operator()(EVP_PKEY* key) const { EVP_PKEY_free(key); }
};
struct MdCtxFree {
  void operator()(EVP_MD_CTX* ctx) const { EVP_MD_CTX_free(ctx); }
};
struct PkeyCtxFree {
  void operator()(EVP_PKEY_CTX* ctx) const { EVP_PKEY_CTX_free(ctx); }
};
struct SigAlgFree {
  void operator()(EVP_SIGNATURE* alg) const { EVP_SIGNATURE_free(alg); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using Bytes = std::vector<unsigned char>;

constexpr unsigned long kOpenSsl35 = 0x30500000UL;

// base64url without padding (RFC 7515 section 2). Refuses padding, characters
// outside the alphabet and non-zero unused trailing bits.
bool b64url(const std::string& in, Bytes& out) {
  out.clear();
  if (in.size() % 4 == 1) return false;
  unsigned int acc = 0;
  int bits = 0;
  for (char c : in) {
    int v;
    if (c >= 'A' && c <= 'Z') v = c - 'A';
    else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
    else if (c >= '0' && c <= '9') v = c - '0' + 52;
    else if (c == '-') v = 62;
    else if (c == '_') v = 63;
    else return false;
    acc = (acc << 6) | static_cast<unsigned int>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<unsigned char>((acc >> bits) & 0xFF));
    }
  }
  if (bits > 0 && (acc & ((1u << bits) - 1)) != 0) return false;
  return true;
}

void require_pq(const std::string& alg) {
  if (OpenSSL_version_num() < kOpenSsl35) {
    throw Unavailable(alg + " needs OpenSSL 3.5 or later; this process runs " + openssl_runtime());
  }
}

bool digest_verify(EVP_PKEY* key, const EVP_MD* md, int rsa_padding, const unsigned char* data, size_t len,
                   const unsigned char* sig, size_t sig_len) {
  std::unique_ptr<EVP_MD_CTX, MdCtxFree> ctx(EVP_MD_CTX_new());
  if (!ctx) return false;
  EVP_PKEY_CTX* pctx = nullptr;
  if (EVP_DigestVerifyInit(ctx.get(), &pctx, md, nullptr, key) != 1) return false;
  if (rsa_padding == RSA_PKCS1_PSS_PADDING) {
    if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) != 1 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) != 1 ||
        EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) != 1) {
      return false;
    }
  } else if (rsa_padding == RSA_PKCS1_PADDING) {
    if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) != 1) return false;
  }
  return EVP_DigestVerify(ctx.get(), sig, sig_len, data, len) == 1;
}

// The RSA public key of a JWK: an odd exponent other than 1 and a modulus of
// 2048 bits or more, or none.
Pkey rsa_key(const Jwk& jwk) {
  Bytes n;
  Bytes e;
  if (!b64url(jwk.n, n) || !b64url(jwk.e, e) || n.empty() || e.empty()) return nullptr;
  BIGNUM* bn = BN_bin2bn(n.data(), static_cast<int>(n.size()), nullptr);
  BIGNUM* be = BN_bin2bn(e.data(), static_cast<int>(e.size()), nullptr);
  EVP_PKEY* key = nullptr;
  if (bn && be && BN_is_odd(be) && !BN_is_one(be) && BN_num_bits(bn) >= 2048) {
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM* params = nullptr;
    if (bld && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, bn) == 1 &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, be) == 1) {
      params = OSSL_PARAM_BLD_to_param(bld);
    }
    std::unique_ptr<EVP_PKEY_CTX, PkeyCtxFree> ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
    if (params && ctx && EVP_PKEY_fromdata_init(ctx.get()) == 1) {
      if (EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_PUBLIC_KEY, params) != 1) key = nullptr;
    }
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
  }
  BN_free(bn);
  BN_free(be);
  return Pkey(key);
}

// ECDSA

struct Curve {
  const char* jose;   // JWK crv
  const char* group;  // OpenSSL group name
  int field;          // octets per coordinate
};

const Curve kCurves[] = {
    {"P-256", "prime256v1", 32},
    {"P-384", "secp384r1", 48},
    {"P-521", "secp521r1", 66},
    {"secp256k1", "secp256k1", 32},
};

const Curve* curve_named(const std::string& crv) {
  for (const auto& curve : kCurves)
    if (crv == curve.jose) return &curve;
  return nullptr;
}

// An EC public key from the uncompressed point 0x04 || x || y.
Pkey ec_point_key(const Curve& curve, const Bytes& point) {
  if (point.size() != static_cast<size_t>(1 + 2 * curve.field) || point[0] != 0x04) return nullptr;
  OSSL_PARAM params[3];
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>(curve.group), 0);
  params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, const_cast<unsigned char*>(point.data()),
                                                point.size());
  params[2] = OSSL_PARAM_construct_end();
  std::unique_ptr<EVP_PKEY_CTX, PkeyCtxFree> ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
  EVP_PKEY* key = nullptr;
  if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
      EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_PUBLIC_KEY, params) != 1) {
    return nullptr;
  }
  return Pkey(key);
}

// secp256k1 is in every OpenSSL 3, but a distribution can build without it.
void require_curve(const Curve& curve, const std::string& alg) {
  int nid = OBJ_sn2nid(curve.group);
  EC_GROUP* group = nid == NID_undef ? nullptr : EC_GROUP_new_by_curve_name(nid);
  if (!group) throw Unavailable(alg + " needs the " + curve.jose + " curve, which this OpenSSL (" + openssl_runtime() + ") does not have");
  EC_GROUP_free(group);
}

// r || s, each `field` octets, as a DER Ecdsa-Sig-Value.
Bytes raw_to_der(const unsigned char* sig, size_t len, int field) {
  if (len != static_cast<size_t>(2 * field)) return {};
  BIGNUM* r = BN_bin2bn(sig, field, nullptr);
  BIGNUM* s = BN_bin2bn(sig + field, field, nullptr);
  ECDSA_SIG* value = ECDSA_SIG_new();
  if (!r || !s || !value || ECDSA_SIG_set0(value, r, s) != 1) {
    BN_free(r);
    BN_free(s);
    ECDSA_SIG_free(value);
    return {};
  }
  int der_len = i2d_ECDSA_SIG(value, nullptr);
  Bytes der(der_len > 0 ? static_cast<size_t>(der_len) : 0);
  unsigned char* p = der.data();
  if (der_len <= 0 || i2d_ECDSA_SIG(value, &p) != der_len) der.clear();
  ECDSA_SIG_free(value);
  return der;
}

// True when sig is exactly one well-formed DER Ecdsa-Sig-Value (re-encodes to itself).
bool is_strict_der(const unsigned char* sig, size_t len) {
  const unsigned char* p = sig;
  ECDSA_SIG* value = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(len));
  if (!value) return false;
  bool whole = static_cast<size_t>(p - sig) == len;
  unsigned char* der = nullptr;
  int der_len = i2d_ECDSA_SIG(value, &der);
  bool same = whole && der_len == static_cast<int>(len) && std::memcmp(der, sig, len) == 0;
  OPENSSL_free(der);
  ECDSA_SIG_free(value);
  return same;
}

bool ecdsa_verify(EVP_PKEY* key, const EVP_MD* md, int field, bool allow_der, const unsigned char* data, size_t len,
                  const unsigned char* sig, size_t sig_len) {
  if (allow_der && is_strict_der(sig, sig_len)) return digest_verify(key, md, 0, data, len, sig, sig_len);
  Bytes der = raw_to_der(sig, sig_len, field);
  if (der.empty()) return false;
  return digest_verify(key, md, 0, data, len, der.data(), der.size());
}

// EdDSA (PureEdDSA; Ed448 with an empty context)

Pkey ed_key(const std::string& crv, const Bytes& raw) {
  if (crv == "Ed25519" && raw.size() == 32) {
    return Pkey(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, raw.data(), raw.size()));
  }
  if (crv == "Ed448" && raw.size() == 57) {
    return Pkey(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED448, nullptr, raw.data(), raw.size()));
  }
  return nullptr;
}

bool eddsa_verify(EVP_PKEY* key, const unsigned char* data, size_t len, const unsigned char* sig, size_t sig_len) {
  size_t want = EVP_PKEY_is_a(key, "ED448") == 1 ? 114 : 64;
  if (sig_len != want) return false;
  std::unique_ptr<EVP_MD_CTX, MdCtxFree> ctx(EVP_MD_CTX_new());
  if (!ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key) != 1) return false;
  return EVP_DigestVerify(ctx.get(), sig, sig_len, data, len) == 1;
}

// ML-DSA and SLH-DSA: pure, with the given FIPS 204/205 context string.

struct PqAlg {
  const char* name;  // JOSE alg and OpenSSL algorithm name
  size_t pub_len;
  size_t sig_len;
};

const PqAlg kPq[] = {
    {"ML-DSA-44", 1312, 2420},
    {"ML-DSA-65", 1952, 3309},
    {"ML-DSA-87", 2592, 4627},
    {"SLH-DSA-SHA2-128s", 32, 7856},
    {"SLH-DSA-SHAKE-128s", 32, 7856},
};

const PqAlg* pq_named(const std::string& name) {
  for (const auto& alg : kPq)
    if (name == alg.name) return &alg;
  return nullptr;
}

bool message_verify(EVP_PKEY* key, const char* name, const unsigned char* data, size_t len, const unsigned char* sig,
                    size_t sig_len, const std::string& context) {
  require_pq(name);
  std::unique_ptr<EVP_SIGNATURE, SigAlgFree> alg(EVP_SIGNATURE_fetch(nullptr, name, nullptr));
  if (!alg) throw Unavailable(std::string(name) + " is not available in this OpenSSL (" + openssl_runtime() + ")");
  if (EVP_PKEY_is_a(key, name) != 1) return false;
  std::unique_ptr<EVP_PKEY_CTX, PkeyCtxFree> ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
  if (!ctx) return false;
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                const_cast<char*>(context.data()), context.size());
  params[1] = OSSL_PARAM_construct_end();
  if (EVP_PKEY_verify_message_init(ctx.get(), alg.get(), context.empty() ? nullptr : params) != 1) return false;
  return EVP_PKEY_verify(ctx.get(), sig, sig_len, data, len) == 1;
}

bool pq_verify(const PqAlg& alg, const Bytes& pub, const unsigned char* data, size_t len, const unsigned char* sig,
               size_t sig_len, const std::string& context) {
  require_pq(alg.name);
  if (pub.size() != alg.pub_len || sig_len != alg.sig_len) return false;
  Pkey key(EVP_PKEY_new_raw_public_key_ex(nullptr, alg.name, nullptr, pub.data(), pub.size()));
  if (!key) {
    std::unique_ptr<EVP_SIGNATURE, SigAlgFree> fetched(EVP_SIGNATURE_fetch(nullptr, alg.name, nullptr));
    if (!fetched) throw Unavailable(std::string(alg.name) + " is not available in this OpenSSL (" + openssl_runtime() + ")");
    return false;
  }
  return message_verify(key.get(), alg.name, data, len, sig, sig_len, context);
}

// Composite ML-DSA (draft-ietf-jose-pq-composite-sigs -03 and -07, RFC 10073).

enum class Trad { P256, P384, Ed25519, Ed448 };
enum class PreHash { Sha256, Sha512, Shake256 };

struct CompositeAlg {
  const char* name;
  const char* ml_dsa;
  Trad trad;
  PreHash ph;
  const char* label;
};

const CompositeAlg kComposites[] = {
    {"ML-DSA-44-ES256", "ML-DSA-44", Trad::P256, PreHash::Sha256, "COMPSIG-MLDSA44-ECDSA-P256-SHA256"},
    {"ML-DSA-65-ES256", "ML-DSA-65", Trad::P256, PreHash::Sha512, "COMPSIG-MLDSA65-ECDSA-P256-SHA512"},
    {"ML-DSA-65-ES384", "ML-DSA-65", Trad::P384, PreHash::Sha512, "COMPSIG-MLDSA65-ECDSA-P384-SHA512"},
    {"ML-DSA-87-ES384", "ML-DSA-87", Trad::P384, PreHash::Sha512, "COMPSIG-MLDSA87-ECDSA-P384-SHA512"},
    {"ML-DSA-44-Ed25519", "ML-DSA-44", Trad::Ed25519, PreHash::Sha512, "COMPSIG-MLDSA44-Ed25519-SHA512"},
    {"ML-DSA-65-Ed25519", "ML-DSA-65", Trad::Ed25519, PreHash::Sha512, "COMPSIG-MLDSA65-Ed25519-SHA512"},
    {"ML-DSA-87-Ed448", "ML-DSA-87", Trad::Ed448, PreHash::Shake256, "COMPSIG-MLDSA87-Ed448-SHAKE256"},
};

const CompositeAlg* composite_named(const std::string& name) {
  for (const auto& alg : kComposites)
    if (name == alg.name) return &alg;
  return nullptr;
}

Bytes prehash(PreHash ph, const std::string& message) {
  const EVP_MD* md = ph == PreHash::Sha256 ? EVP_sha256() : ph == PreHash::Sha512 ? EVP_sha512() : EVP_shake256();
  std::unique_ptr<EVP_MD_CTX, MdCtxFree> ctx(EVP_MD_CTX_new());
  Bytes out(ph == PreHash::Sha256 ? 32 : 64);
  if (!ctx || EVP_DigestInit_ex(ctx.get(), md, nullptr) != 1 ||
      EVP_DigestUpdate(ctx.get(), message.data(), message.size()) != 1) {
    return {};
  }
  if (ph == PreHash::Shake256) {
    if (EVP_DigestFinalXOF(ctx.get(), out.data(), out.size()) != 1) return {};
  } else {
    unsigned int len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), out.data(), &len) != 1 || len != out.size()) return {};
  }
  return out;
}

bool composite_verify(const CompositeAlg& alg, const Bytes& pub, const std::string& message, const unsigned char* sig,
                      size_t sig_len) {
  require_pq(alg.name);
  const PqAlg* ml = pq_named(alg.ml_dsa);
  if (!ml || pub.size() <= ml->pub_len || sig_len <= ml->sig_len) return false;
  Bytes ml_pub(pub.begin(), pub.begin() + static_cast<long>(ml->pub_len));
  Bytes trad_pub(pub.begin() + static_cast<long>(ml->pub_len), pub.end());
  const unsigned char* trad_sig = sig + ml->sig_len;
  size_t trad_sig_len = sig_len - ml->sig_len;

  // Bounds before any cryptography.
  const Curve* curve = nullptr;
  if (alg.trad == Trad::P256 || alg.trad == Trad::P384) {
    curve = curve_named(alg.trad == Trad::P256 ? "P-256" : "P-384");
    size_t point = static_cast<size_t>(2 * curve->field);
    if (trad_pub.size() == point) {
      trad_pub.insert(trad_pub.begin(), 0x04);  // -03: x || y
    } else if (!(trad_pub.size() == point + 1 && trad_pub[0] == 0x04)) {
      return false;  // -07: 0x04 || x || y
    }
    if (trad_sig_len < 8 || trad_sig_len > point + 8) return false;
  } else {
    size_t key_len = alg.trad == Trad::Ed25519 ? 32 : 57;
    size_t want_sig = alg.trad == Trad::Ed25519 ? 64 : 114;
    if (trad_pub.size() != key_len || trad_sig_len != want_sig) return false;
  }

  // M' = Prefix || Label || len(ctx) = 0 || PH(M)
  static const char kPrefix[] = "CompositeAlgorithmSignatures2025";
  Bytes digest = prehash(alg.ph, message);
  if (digest.empty()) return false;
  Bytes representative(kPrefix, kPrefix + 32);
  representative.insert(representative.end(), alg.label, alg.label + std::strlen(alg.label));
  representative.push_back(0x00);
  representative.insert(representative.end(), digest.begin(), digest.end());

  // Both halves must verify. The ML-DSA half takes the Label as its context.
  bool ml_ok = pq_verify(*ml, ml_pub, representative.data(), representative.size(), sig, ml->sig_len, alg.label);
  bool trad_ok = false;
  if (curve) {
    Pkey key = ec_point_key(*curve, trad_pub);
    const EVP_MD* md = alg.trad == Trad::P256 ? EVP_sha256() : EVP_sha384();
    trad_ok = key && ecdsa_verify(key.get(), md, curve->field, true, representative.data(), representative.size(),
                                  trad_sig, trad_sig_len);
  } else {
    Pkey key = ed_key(alg.trad == Trad::Ed25519 ? "Ed25519" : "Ed448", trad_pub);
    trad_ok = key && eddsa_verify(key.get(), representative.data(), representative.size(), trad_sig, trad_sig_len);
  }
  return ml_ok && trad_ok;
}

const EVP_MD* rsa_md(const std::string& alg) {
  if (alg == "RS256" || alg == "PS256") return EVP_sha256();
  if (alg == "RS384" || alg == "PS384") return EVP_sha384();
  if (alg == "RS512" || alg == "PS512") return EVP_sha512();
  return nullptr;
}

const char* ec_crv_for(const std::string& alg) {
  if (alg == "ES256") return "P-256";
  if (alg == "ES384") return "P-384";
  if (alg == "ES512") return "P-521";
  if (alg == "ES256K") return "secp256k1";
  return nullptr;
}

std::string join(const std::vector<std::string>& list) {
  std::string out;
  for (size_t i = 0; i < list.size(); i++) {
    if (i) out += ", ";
    out += list[i];
  }
  return out;
}

const char* const kXmlRsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const char* const kXmlRsaSha384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const char* const kXmlRsaSha512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const char* const kXmlEcdsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const char* const kXmlEcdsaSha384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const char* const kXmlMlDsa44 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";
const char* const kXmlMlDsa65 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65";
const char* const kXmlMlDsa87 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87";
const char* const kXmlSlhDsaSha2128s = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s";

// The OpenSSL name of a post-quantum SignatureMethod, or nullptr.
const char* xml_pq_name(const std::string& method_uri) {
  if (method_uri == kXmlMlDsa44) return "ML-DSA-44";
  if (method_uri == kXmlMlDsa65) return "ML-DSA-65";
  if (method_uri == kXmlMlDsa87) return "ML-DSA-87";
  if (method_uri == kXmlSlhDsaSha2128s) return "SLH-DSA-SHA2-128s";
  return nullptr;
}

// This library's key rules for a JWK handed to the standard library, the ones
// its own key import held before: RSA of 2048 bits or more with an odd public
// exponent other than 1, EC coordinates of the curve's length, OKP keys of
// the curve's length, every member canonical base64url. The curve check of
// the point is the standard library's import.
bool jwk_meets_rules(const Jwk& key) {
  Bytes a;
  Bytes b;
  if (key.kty == "RSA") {
    if (!b64url(key.n, a) || !b64url(key.e, b) || a.empty() || b.empty()) return false;
    size_t lead = 0;
    while (lead < a.size() && a[lead] == 0) lead++;
    if (lead == a.size()) return false;
    size_t bits = (a.size() - lead - 1) * 8;
    for (unsigned char top = a[lead]; top; top >>= 1) bits++;
    bool e_one = true;
    for (size_t i = 0; i + 1 < b.size(); i++)
      if (b[i] != 0) e_one = false;
    if (b.back() != 1) e_one = false;
    return bits >= 2048 && (b.back() & 1) == 1 && !e_one;
  }
  if (key.kty == "EC") {
    const Curve* curve = curve_named(key.crv);
    if (!curve || !b64url(key.x, a) || !b64url(key.y, b)) return false;
    return a.size() == static_cast<size_t>(curve->field) && b.size() == static_cast<size_t>(curve->field);
  }
  if (key.kty == "OKP") {
    if (!b64url(key.x, a)) return false;
    return (key.crv == "Ed25519" && a.size() == 32) || (key.crv == "Ed448" && a.size() == 57);
  }
  return false;
}

}  // namespace

std::string openssl_runtime() { return OpenSSL_version(OPENSSL_VERSION); }

const std::vector<std::string>& jws_algorithms() {
  static const std::vector<std::string> algs = {
      "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519",
      "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s", "ML-DSA-44-ES256",
      "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384", "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519",
      "ML-DSA-87-Ed448"};
  return algs;
}

std::string jws_algorithm_list() { return join(jws_algorithms()); }

bool jws_supported(const std::string& alg) { return !jws_kty(alg).empty(); }

std::string jws_kty(const std::string& alg) {
  if (rsa_md(alg)) return "RSA";
  if (ec_crv_for(alg)) return "EC";
  if (alg == "EdDSA" || alg == "Ed25519") return "OKP";
  if (pq_named(alg) || composite_named(alg)) return "AKP";
  return "";
}

bool jwk_applies(const std::string& alg, const std::string& kid, const Jwk& key) {
  std::string kty = jws_kty(alg);
  if (kty.empty() || key.kty != kty) return false;
  if (!kid.empty() && key.kid != kid) return false;
  if (!key.use.empty() && key.use != "sig") return false;
  if (kty == "AKP") return key.alg == alg;  // an AKP key is bound to one algorithm (RFC 9964)
  if (!key.alg.empty() && key.alg != alg) return false;
  if (kty == "EC") return key.crv == ec_crv_for(alg);
  if (kty == "OKP") return alg == "Ed25519" ? key.crv == "Ed25519" : (key.crv == "Ed25519" || key.crv == "Ed448");
  return true;
}

bool verify_jws(const std::string& alg, const Jwk& key, const std::string& signing_input, const unsigned char* sig,
                size_t sig_len) {
  if (!jwk_applies(alg, "", key) || sig == nullptr) return false;
  // A compact token of more than 1 MiB is refused on every row, the cap
  // libjwt applies on the standard ones.
  constexpr size_t kMaxToken = static_cast<size_t>(1) << 20;
  if (signing_input.size() > kMaxToken || sig_len > kMaxToken ||
      signing_input.size() + 1 + (sig_len * 4 + 2) / 3 > kMaxToken)
    return false;
  jose_std::init();
  // The provider is the algorithm table's (src/crypto_table.cpp). The checks
  // above, and the caller's (the key from the JWKS by kid, the refusals), are
  // the same for both.
  if (crypto::is_standard(crypto::Family::JwsVerify, alg)) {
    if (alg == "ES256K") require_curve(*curve_named("secp256k1"), alg);
    if (!jwk_meets_rules(key)) return false;
    return jose_std::verify(alg, key, signing_input, sig, sig_len);
  }
  const auto* data = reinterpret_cast<const unsigned char*>(signing_input.data());
  size_t len = signing_input.size();
  if (alg[0] == 'P') {
    // RSASSA-PSS, with the salt length equal to the hash length (RFC 7518
    // section 3.5) and MGF1 over the same hash.
    const EVP_MD* md = rsa_md(alg);
    if (md == nullptr || !jwk_meets_rules(key)) return false;
    Pkey pub = rsa_key(key);
    if (!pub) return false;
    return digest_verify(pub.get(), md, RSA_PKCS1_PSS_PADDING, data, len, sig, sig_len);
  }
  if (alg == "Ed25519") {
    // RFC 9864's fully-specified name, which libjwt does not read.
    Bytes x;
    if (!b64url(key.x, x)) return false;
    Pkey pub = ed_key(key.crv, x);
    if (!pub) return false;
    return eddsa_verify(pub.get(), data, len, sig, sig_len);
  }
  Bytes pub;
  if (const PqAlg* pq = pq_named(alg)) {
    require_pq(alg);
    if (!b64url(key.pub, pub)) return false;
    return pq_verify(*pq, pub, data, len, sig, sig_len, "");
  }
  if (const CompositeAlg* composite = composite_named(alg)) {
    require_pq(alg);
    if (!b64url(key.pub, pub)) return false;
    return composite_verify(*composite, pub, signing_input, sig, sig_len);
  }
  return false;
}

const std::vector<std::string>& xml_signature_methods() {
  static const std::vector<std::string> methods = {kXmlRsaSha256, kXmlRsaSha384,  kXmlRsaSha512,
                                                   kXmlEcdsaSha256, kXmlEcdsaSha384, kXmlMlDsa44,
                                                   kXmlMlDsa65,   kXmlMlDsa87,    kXmlSlhDsaSha2128s};
  return methods;
}

std::string xml_signature_method_list() {
  std::vector<std::string> short_names;
  for (const auto& uri : xml_signature_methods()) short_names.push_back(uri.substr(uri.find('#') + 1));
  return join(short_names);
}

bool xml_method_supported(const std::string& uri) {
  for (const auto& method : xml_signature_methods())
    if (method == uri) return true;
  return false;
}

bool xml_key_fits(EVP_PKEY* key, const std::string& method_uri) {
  if (!key) return false;
  if (method_uri == kXmlRsaSha256 || method_uri == kXmlRsaSha384 || method_uri == kXmlRsaSha512)
    return EVP_PKEY_is_a(key, "RSA") == 1 && EVP_PKEY_get_bits(key) >= 2048;
  if (method_uri == kXmlEcdsaSha256 || method_uri == kXmlEcdsaSha384)
    return EVP_PKEY_is_a(key, "EC") == 1 && EVP_PKEY_get_bits(key) >= 256;
  const char* name = xml_pq_name(method_uri);
  return name && EVP_PKEY_is_a(key, name) == 1;
}

bool ecdsa_der_as_raw(EVP_PKEY* key, const unsigned char* sig, size_t sig_len, std::vector<unsigned char>& raw) {
  raw.clear();
  if (!key || EVP_PKEY_is_a(key, "EC") != 1 || !is_strict_der(sig, sig_len)) return false;
  int field = (EVP_PKEY_get_bits(key) + 7) / 8;
  const unsigned char* p = sig;
  ECDSA_SIG* value = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(sig_len));
  if (!value) return false;
  const BIGNUM* r = nullptr;
  const BIGNUM* s = nullptr;
  ECDSA_SIG_get0(value, &r, &s);
  raw.assign(static_cast<size_t>(2 * field), 0);
  bool ok = BN_num_bytes(r) <= field && BN_num_bytes(s) <= field && BN_bn2binpad(r, raw.data(), field) == field &&
            BN_bn2binpad(s, raw.data() + field, field) == field;
  ECDSA_SIG_free(value);
  if (!ok) raw.clear();
  return ok;
}

bool verify_xml(EVP_PKEY* key, const std::string& method_uri, const std::string& signed_info,
                const unsigned char* sig, size_t sig_len) {
  if (!key || !sig || !xml_key_fits(key, method_uri)) return false;
  const auto* data = reinterpret_cast<const unsigned char*>(signed_info.data());
  size_t len = signed_info.size();
  const EVP_MD* md = nullptr;
  if (method_uri == kXmlRsaSha256) md = EVP_sha256();
  if (method_uri == kXmlRsaSha384) md = EVP_sha384();
  if (method_uri == kXmlRsaSha512) md = EVP_sha512();
  if (md) return digest_verify(key, md, RSA_PKCS1_PADDING, data, len, sig, sig_len);
  if (method_uri == kXmlEcdsaSha256) md = EVP_sha256();
  if (method_uri == kXmlEcdsaSha384) md = EVP_sha384();
  if (md) {
    int field = (EVP_PKEY_get_bits(key) + 7) / 8;
    return ecdsa_verify(key, md, field, true, data, len, sig, sig_len);
  }
  if (const char* name = xml_pq_name(method_uri)) {
    const PqAlg* pq = pq_named(name);
    if (sig_len != pq->sig_len) return false;
    return message_verify(key, name, data, len, sig, sig_len, "");
  }
  return false;
}

}  // namespace iya::saml::sigalg
