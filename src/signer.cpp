// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "signer.hpp"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <cstdio>
#include <cstring>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL 3.5 or later is required (ML-DSA, SLH-DSA and the message signature API)"
#endif

// d2i_ECPrivateKey / i2d_ECPrivateKey read and write the RFC 5915 half of a
// composite key; OpenSSL 3 still ships them, marked deprecated.
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

namespace iya::saml::sigalg {
namespace {

using Bytes = std::vector<unsigned char>;

struct PkeyFree {
  void operator()(EVP_PKEY* key) const { EVP_PKEY_free(key); }
};
struct CtxFree {
  void operator()(EVP_PKEY_CTX* ctx) const { EVP_PKEY_CTX_free(ctx); }
};
struct MdCtxFree {
  void operator()(EVP_MD_CTX* ctx) const { EVP_MD_CTX_free(ctx); }
};
struct SigFree {
  void operator()(EVP_SIGNATURE* alg) const { EVP_SIGNATURE_free(alg); }
};
struct BnFree {
  void operator()(BIGNUM* bn) const { BN_clear_free(bn); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using Ctx = std::unique_ptr<EVP_PKEY_CTX, CtxFree>;
using Bn = std::unique_ptr<BIGNUM, BnFree>;

bool b64url_decode(const std::string& in, Bytes& out) {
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
  return !(bits > 0 && (acc & ((1u << bits) - 1)) != 0);
}

Bytes need_b64(const std::string& text, const char* member) {
  Bytes out;
  if (text.empty() || !b64url_decode(text, out)) throw KeyError(std::string("the JWK member ") + member + " is missing or not base64url");
  return out;
}

std::string openssl_reason() {
  unsigned long code = ERR_get_error();
  ERR_clear_error();
  if (!code) return "OpenSSL refused it";
  char buf[256];
  ERR_error_string_n(code, buf, sizeof buf);
  return buf;
}

// ML-DSA and SLH-DSA: JOSE alg = OpenSSL algorithm name.
struct PqAlg {
  const char* name;
  size_t pub_len;
  size_t sig_len;
  size_t priv_len;  // the JWK priv: ML-DSA seed, SLH-DSA private key
  bool ml_dsa;
};
const PqAlg kPq[] = {
    {"ML-DSA-44", 1312, 2420, 32, true},
    {"ML-DSA-65", 1952, 3309, 32, true},
    {"ML-DSA-87", 2592, 4627, 32, true},
    {"SLH-DSA-SHA2-128s", 32, 7856, 64, false},
    {"SLH-DSA-SHAKE-128s", 32, 7856, 64, false},
};
const PqAlg* pq_named(const std::string& name) {
  for (const auto& alg : kPq)
    if (name == alg.name) return &alg;
  return nullptr;
}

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

struct Curve {
  const char* jose;
  const char* group;  // OpenSSL's name for the curve's OID
  int field;
  const char* alg;
};
const Curve kCurves[] = {
    {"P-256", "prime256v1", 32, "ES256"},
    {"P-384", "secp384r1", 48, "ES384"},
    {"P-521", "secp521r1", 66, "ES512"},
    {"secp256k1", "secp256k1", 32, "ES256K"},
};
const Curve* curve_by_jose(const std::string& crv) {
  for (const auto& c : kCurves)
    if (crv == c.jose) return &c;
  return nullptr;
}
const Curve* curve_by_group(const std::string& group) {
  for (const auto& c : kCurves)
    if (group == c.group) return &c;
  if (group == "P-256") return &kCurves[0];
  if (group == "P-384") return &kCurves[1];
  if (group == "P-521") return &kCurves[2];
  return nullptr;
}

const char* const kXmlRsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const char* const kXmlRsaSha384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const char* const kXmlRsaSha512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const char* const kXmlEcdsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const char* const kXmlEcdsaSha384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const char* const kXmlEcdsaSha512 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
const char* const kXmlMlDsa44 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";
const char* const kXmlMlDsa65 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65";
const char* const kXmlMlDsa87 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87";
const char* const kXmlSlhDsaSha2128s = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s";
const char* const kXmlSlhDsaShake128s = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s";

std::string group_name(EVP_PKEY* key) {
  char name[80];
  size_t len = 0;
  if (EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, name, sizeof name, &len) != 1) return "";
  return std::string(name, len);
}

Bytes raw_public(EVP_PKEY* key) {
  size_t len = 0;
  if (EVP_PKEY_get_raw_public_key(key, nullptr, &len) != 1) return {};
  Bytes out(len);
  if (EVP_PKEY_get_raw_public_key(key, out.data(), &len) != 1) return {};
  out.resize(len);
  return out;
}

Bytes ec_point(EVP_PKEY* key) {
  size_t len = 0;
  if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &len) != 1) return {};
  Bytes out(len);
  if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, out.data(), out.size(), &len) != 1) return {};
  out.resize(len);
  return out;
}

Bytes bn_param(EVP_PKEY* key, const char* name) {
  BIGNUM* bn = nullptr;
  if (EVP_PKEY_get_bn_param(key, name, &bn) != 1) return {};
  Bytes out(static_cast<size_t>(BN_num_bytes(bn)));
  BN_bn2bin(bn, out.data());
  BN_free(bn);
  return out;
}

// An EC private key on a named curve from its scalar, with its public point.
Pkey ec_from_scalar(const Curve& curve, const Bytes& scalar) {
  int nid = OBJ_sn2nid(curve.group);
  EC_GROUP* group = nid == NID_undef ? nullptr : EC_GROUP_new_by_curve_name(nid);
  if (!group) throw KeyError(std::string("this OpenSSL has no ") + curve.jose + " curve");
  Bn d(BN_bin2bn(scalar.data(), static_cast<int>(scalar.size()), nullptr));
  EC_POINT* point = EC_POINT_new(group);
  Bytes pub(static_cast<size_t>(1 + 2 * curve.field));
  bool ok = d && point && !BN_is_zero(d.get()) && BN_cmp(d.get(), EC_GROUP_get0_order(group)) < 0 &&
            EC_POINT_mul(group, point, d.get(), nullptr, nullptr, nullptr) == 1 &&
            EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, pub.data(), pub.size(), nullptr) ==
                pub.size();
  EC_POINT_free(point);
  EC_GROUP_free(group);
  if (!ok) throw KeyError(std::string("the ") + curve.jose + " private key is not a valid scalar");
  OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
  OSSL_PARAM* params = nullptr;
  if (bld && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, curve.group, 0) == 1 &&
      OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, d.get()) == 1 &&
      OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub.data(), pub.size()) == 1) {
    params = OSSL_PARAM_BLD_to_param(bld);
  }
  Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
  EVP_PKEY* key = nullptr;
  if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
      EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, params) != 1) {
    key = nullptr;
  }
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);
  if (!key) throw KeyError(std::string("the ") + curve.jose + " private key could not be built: " + openssl_reason());
  return Pkey(key);
}

// The traditional half of a composite private key: -07 ECDSA is an RFC 5915
// ECPrivateKey, -03 ECDSA the bare scalar.
Pkey ec_from_composite_part(const Curve& curve, const Bytes& part) {
  if (part.size() == static_cast<size_t>(curve.field)) return ec_from_scalar(curve, part);
  const unsigned char* p = part.data();
  EC_KEY* ec = d2i_ECPrivateKey(nullptr, &p, static_cast<long>(part.size()));
  if (!ec || p != part.data() + part.size()) {
    EC_KEY_free(ec);
    throw KeyError(std::string("the composite key's ") + curve.jose + " half is neither an ECPrivateKey nor a scalar");
  }
  const BIGNUM* d = EC_KEY_get0_private_key(ec);
  const EC_GROUP* group = EC_KEY_get0_group(ec);
  int nid = group ? EC_GROUP_get_curve_name(group) : NID_undef;
  bool same = nid != NID_undef && nid == OBJ_sn2nid(curve.group);
  Bytes scalar(static_cast<size_t>(curve.field));
  bool ok = same && d && BN_bn2binpad(d, scalar.data(), curve.field) == curve.field;
  EC_KEY_free(ec);
  if (!ok) throw KeyError(std::string("the composite key's ECPrivateKey is not on ") + curve.jose);
  return ec_from_scalar(curve, scalar);
}

Pkey ml_dsa_from_seed(const char* name, const Bytes& seed) {
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, const_cast<unsigned char*>(seed.data()),
                                                seed.size());
  params[1] = OSSL_PARAM_construct_end();
  Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, name, nullptr));
  EVP_PKEY* key = nullptr;
  if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
      EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, params) != 1) {
    throw KeyError(std::string("the ") + name + " seed could not be expanded: " + openssl_reason());
  }
  return Pkey(key);
}

Pkey ed_from_raw(Trad trad, const Bytes& raw) {
  int id = trad == Trad::Ed25519 ? EVP_PKEY_ED25519 : EVP_PKEY_ED448;
  size_t want = trad == Trad::Ed25519 ? 32 : 57;
  if (raw.size() != want) throw KeyError(std::string("the ") + (trad == Trad::Ed25519 ? "Ed25519" : "Ed448") +
                                         " private key is not " + std::to_string(want) + " octets");
  EVP_PKEY* key = EVP_PKEY_new_raw_private_key(id, nullptr, raw.data(), raw.size());
  if (!key) throw KeyError("the EdDSA private key could not be read: " + openssl_reason());
  return Pkey(key);
}

Pkey generate(const char* name, const char* group = nullptr, unsigned int rsa_bits = 0) {
  Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, name, nullptr));
  EVP_PKEY* key = nullptr;
  bool ok = ctx && EVP_PKEY_keygen_init(ctx.get()) == 1;
  if (ok && group) {
    OSSL_PARAM params[2] = {OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>(group), 0),
                            OSSL_PARAM_construct_end()};
    ok = EVP_PKEY_CTX_set_params(ctx.get(), params) == 1;
  }
  if (ok && rsa_bits) ok = EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), static_cast<int>(rsa_bits)) == 1;
  if (!ok || EVP_PKEY_keygen(ctx.get(), &key) != 1) throw KeyError(std::string("a ") + name + " key could not be generated: " + openssl_reason());
  return Pkey(key);
}

// Pure ML-DSA / SLH-DSA (empty context, or the composite Label).
Bytes message_sign(EVP_PKEY* key, const char* name, const unsigned char* data, size_t len, const std::string& context) {
  std::unique_ptr<EVP_SIGNATURE, SigFree> alg(EVP_SIGNATURE_fetch(nullptr, name, nullptr));
  if (!alg) throw KeyError(std::string(name) + " is not available in this OpenSSL");
  Ctx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, const_cast<char*>(context.data()),
                                                context.size());
  params[1] = OSSL_PARAM_construct_end();
  size_t sig_len = 0;
  if (!ctx || EVP_PKEY_sign_message_init(ctx.get(), alg.get(), context.empty() ? nullptr : params) != 1 ||
      EVP_PKEY_sign(ctx.get(), nullptr, &sig_len, data, len) != 1) {
    throw KeyError(std::string(name) + " signing failed: " + openssl_reason());
  }
  Bytes sig(sig_len);
  if (EVP_PKEY_sign(ctx.get(), sig.data(), &sig_len, data, len) != 1)
    throw KeyError(std::string(name) + " signing failed: " + openssl_reason());
  sig.resize(sig_len);
  return sig;
}

// RSA (PKCS#1 v1.5 or PSS with salt = hash length), ECDSA (DER), EdDSA (md null).
Bytes digest_sign(EVP_PKEY* key, const EVP_MD* md, int rsa_padding, const unsigned char* data, size_t len) {
  std::unique_ptr<EVP_MD_CTX, MdCtxFree> ctx(EVP_MD_CTX_new());
  EVP_PKEY_CTX* pctx = nullptr;
  if (!ctx || EVP_DigestSignInit(ctx.get(), &pctx, md, nullptr, key) != 1)
    throw KeyError("signing failed: " + openssl_reason());
  if (rsa_padding == RSA_PKCS1_PSS_PADDING) {
    if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) != 1 || EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) != 1 ||
        EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) != 1)
      throw KeyError("RSA-PSS could not be set up: " + openssl_reason());
  } else if (rsa_padding == RSA_PKCS1_PADDING) {
    if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) != 1) throw KeyError("RSA padding: " + openssl_reason());
  }
  size_t sig_len = 0;
  if (EVP_DigestSign(ctx.get(), nullptr, &sig_len, data, len) != 1) throw KeyError("signing failed: " + openssl_reason());
  Bytes sig(sig_len);
  if (EVP_DigestSign(ctx.get(), sig.data(), &sig_len, data, len) != 1)
    throw KeyError("signing failed: " + openssl_reason());
  sig.resize(sig_len);
  return sig;
}

Bytes der_to_raw(const Bytes& der, int field) {
  const unsigned char* p = der.data();
  ECDSA_SIG* value = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der.size()));
  if (!value) throw KeyError("ECDSA signature could not be read");
  const BIGNUM* r = nullptr;
  const BIGNUM* s = nullptr;
  ECDSA_SIG_get0(value, &r, &s);
  Bytes raw(static_cast<size_t>(2 * field));
  bool ok = BN_bn2binpad(r, raw.data(), field) == field && BN_bn2binpad(s, raw.data() + field, field) == field;
  ECDSA_SIG_free(value);
  if (!ok) throw KeyError("ECDSA signature does not fit the curve");
  return raw;
}

Bytes prehash(PreHash ph, const unsigned char* data, size_t len) {
  const EVP_MD* md = ph == PreHash::Sha256 ? EVP_sha256() : ph == PreHash::Sha512 ? EVP_sha512() : EVP_shake256();
  std::unique_ptr<EVP_MD_CTX, MdCtxFree> ctx(EVP_MD_CTX_new());
  Bytes out(ph == PreHash::Sha256 ? 32 : 64);
  if (!ctx || EVP_DigestInit_ex(ctx.get(), md, nullptr) != 1 || EVP_DigestUpdate(ctx.get(), data, len) != 1)
    throw KeyError("composite pre-hash failed");
  if (ph == PreHash::Shake256) {
    if (EVP_DigestFinalXOF(ctx.get(), out.data(), out.size()) != 1) throw KeyError("composite pre-hash failed");
  } else {
    unsigned int n = 0;
    if (EVP_DigestFinal_ex(ctx.get(), out.data(), &n) != 1) throw KeyError("composite pre-hash failed");
  }
  return out;
}

const EVP_MD* rsa_md(const std::string& alg) {
  if (alg == "RS256" || alg == "PS256") return EVP_sha256();
  if (alg == "RS384" || alg == "PS384") return EVP_sha384();
  if (alg == "RS512" || alg == "PS512") return EVP_sha512();
  return nullptr;
}

std::string json_text(const std::string& value) {
  std::string out = "\"";
  for (char c : value) {
    if (c == '"' || c == '\\') {
      out.push_back('\\');
      out.push_back(c);
    } else if (static_cast<unsigned char>(c) < 0x20) {
      char buf[8];
      std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned char>(c));
      out += buf;
    } else {
      out.push_back(c);
    }
  }
  return out + "\"";
}

}  // namespace

struct Signer::State {
  std::string kty;
  std::string crv;
  std::string akp_alg;  // AKP: the one algorithm
  Pkey key;             // RSA, EC, OKP, ML-DSA, SLH-DSA; the ML-DSA half of a composite
  Pkey trad;            // the traditional half of a composite
  const Curve* curve = nullptr;
};

Signer::Signer(std::unique_ptr<State> state) : state_(std::move(state)) {}
Signer::Signer(Signer&&) noexcept = default;
Signer& Signer::operator=(Signer&&) noexcept = default;
Signer::~Signer() = default;

Signer Signer::FromPem(const std::string& pem) {
  if (pem.find("-----BEGIN") == std::string::npos) throw KeyError("not a PEM key");
  BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
  if (!bio) throw KeyError("not a PEM key");
  EVP_PKEY* key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (!key) throw KeyError("the PEM private key could not be read: " + openssl_reason());
  return Signer(classify(key));
}

// What an OpenSSL key is, and whether it may sign.
std::unique_ptr<Signer::State> Signer::classify(EVP_PKEY* owned) {
  Pkey key(owned);
  auto state = std::make_unique<Signer::State>();
  EVP_PKEY* k = key.get();
  if (EVP_PKEY_is_a(k, "X25519") == 1 || EVP_PKEY_is_a(k, "X448") == 1)
    throw KeyError(std::string(EVP_PKEY_is_a(k, "X25519") == 1 ? "X25519" : "X448") +
                   " is a key-agreement key, not a signing key");
  if (EVP_PKEY_is_a(k, "RSA") == 1 || EVP_PKEY_is_a(k, "RSA-PSS") == 1) {
    if (EVP_PKEY_is_a(k, "RSA-PSS") == 1) throw KeyError("an RSA-PSS-restricted key is not supported; use an rsaEncryption key");
    int bits = EVP_PKEY_get_bits(k);
    if (bits < kMinRsaBits)
      throw KeyError("the RSA key is " + std::to_string(bits) + " bits; at least " + std::to_string(kMinRsaBits) +
                     " are required");
    state->kty = "RSA";
  } else if (EVP_PKEY_is_a(k, "EC") == 1) {
    std::string group = group_name(k);
    const Curve* curve = curve_by_group(group);
    if (!curve)
      throw KeyError("the EC key's curve " + (group.empty() ? std::string("(explicit parameters)") : group) +
                     " is not P-256, P-384, P-521 or secp256k1");
    state->kty = "EC";
    state->crv = curve->jose;
    state->curve = curve;
  } else if (EVP_PKEY_is_a(k, "ED25519") == 1) {
    state->kty = "OKP";
    state->crv = "Ed25519";
  } else if (EVP_PKEY_is_a(k, "ED448") == 1) {
    state->kty = "OKP";
    state->crv = "Ed448";
  } else {
    for (const auto& pq : kPq) {
      if (EVP_PKEY_is_a(k, pq.name) == 1) {
        state->kty = "AKP";
        state->akp_alg = pq.name;
      }
    }
    if (state->kty.empty()) throw KeyError(std::string("the key type ") + EVP_PKEY_get0_type_name(k) + " cannot sign a JWS");
  }
  state->key = std::move(key);
  return state;
}

Signer Signer::FromJwk(const PrivateJwk& jwk) {
  auto state = std::make_unique<State>();
  if (jwk.kty == "AKP") {
    if (jwk.alg.empty()) throw KeyError("an AKP JWK must name its alg");
    Bytes priv = need_b64(jwk.priv, "priv");
    if (const PqAlg* pq = pq_named(jwk.alg)) {
      if (priv.size() != pq->priv_len)
        throw KeyError("the " + jwk.alg + " priv is " + std::to_string(priv.size()) + " octets, not " +
                       std::to_string(pq->priv_len));
      Pkey key = pq->ml_dsa ? ml_dsa_from_seed(pq->name, priv)
                            : Pkey(EVP_PKEY_new_raw_private_key_ex(nullptr, pq->name, nullptr, priv.data(), priv.size()));
      if (!key) throw KeyError("the " + jwk.alg + " private key could not be read: " + openssl_reason());
      state->key = std::move(key);
    } else if (const CompositeAlg* comp = composite_named(jwk.alg)) {
      if (priv.size() <= 32) throw KeyError("the " + jwk.alg + " priv is too short");
      state->key = ml_dsa_from_seed(comp->ml_dsa, Bytes(priv.begin(), priv.begin() + 32));
      Bytes rest(priv.begin() + 32, priv.end());
      if (comp->trad == Trad::P256 || comp->trad == Trad::P384) {
        const Curve* curve = curve_by_jose(comp->trad == Trad::P256 ? "P-256" : "P-384");
        state->trad = ec_from_composite_part(*curve, rest);
        state->curve = curve;
      } else {
        state->trad = ed_from_raw(comp->trad, rest);
      }
    } else {
      throw KeyError("the AKP alg " + jwk.alg + " is not a signing algorithm this library has");
    }
    state->kty = "AKP";
    state->akp_alg = jwk.alg;
    Signer signer(std::move(state));
    if (!jwk.pub.empty()) {
      // The published pub must be this key's: either composite form is accepted.
      std::string mine = signer.public_jwk_json();
      Bytes given;
      if (!b64url_decode(jwk.pub, given)) throw KeyError("the JWK member pub is not base64url");
      std::string text = "\"pub\":\"" + jwk.pub + "\"";
      bool same = mine.find(text) != std::string::npos;
      if (!same && signer.state_->curve) {
        // -03 form: x || y without the 0x04 octet.
        const PqAlg* ml = pq_named(composite_named(jwk.alg)->ml_dsa);
        Bytes point = ec_point(signer.state_->trad.get());
        Bytes ml_pub = raw_public(signer.state_->key.get());
        Bytes form03 = ml_pub;
        form03.insert(form03.end(), point.begin() + 1, point.end());
        same = ml && given == form03;
      }
      if (!same) throw KeyError("the JWK pub is not the public key of its priv");
    }
    return signer;
  }
  if (jwk.kty == "OKP") {
    if (jwk.crv != "Ed25519" && jwk.crv != "Ed448") {
      if (jwk.crv == "X25519" || jwk.crv == "X448") throw KeyError(jwk.crv + " is a key-agreement key, not a signing key");
      throw KeyError("the OKP curve " + jwk.crv + " cannot sign");
    }
    Signer signer(classify(ed_from_raw(jwk.crv == "Ed25519" ? Trad::Ed25519 : Trad::Ed448, need_b64(jwk.d, "d")).release()));
    if (!jwk.x.empty() && signer.public_jwk_json().find("\"x\":\"" + jwk.x + "\"") == std::string::npos)
      throw KeyError("the JWK x is not the public key of its d");
    return signer;
  }
  if (jwk.kty == "EC") {
    const Curve* curve = curve_by_jose(jwk.crv);
    if (!curve) throw KeyError("the EC curve " + jwk.crv + " is not P-256, P-384, P-521 or secp256k1");
    Bytes d = need_b64(jwk.d, "d");
    if (d.size() != static_cast<size_t>(curve->field)) throw KeyError("the EC JWK d has the wrong length");
    Signer signer(classify(ec_from_scalar(*curve, d).release()));
    if (!jwk.x.empty() && signer.public_jwk_json().find("\"x\":\"" + jwk.x + "\"") == std::string::npos)
      throw KeyError("the JWK x, y are not the public key of its d");
    return signer;
  }
  if (jwk.kty == "RSA") {
    const char* names[] = {OSSL_PKEY_PARAM_RSA_N,        OSSL_PKEY_PARAM_RSA_E,         OSSL_PKEY_PARAM_RSA_D,
                           OSSL_PKEY_PARAM_RSA_FACTOR1,  OSSL_PKEY_PARAM_RSA_FACTOR2,   OSSL_PKEY_PARAM_RSA_EXPONENT1,
                           OSSL_PKEY_PARAM_RSA_EXPONENT2, OSSL_PKEY_PARAM_RSA_COEFFICIENT1};
    const std::string* values[] = {&jwk.n, &jwk.e, &jwk.d, &jwk.p, &jwk.q, &jwk.dp, &jwk.dq, &jwk.qi};
    const char* members[] = {"n", "e", "d", "p", "q", "dp", "dq", "qi"};
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    std::vector<Bn> bns;
    for (int i = 0; i < 8; i++) {
      if (i >= 3 && values[i]->empty()) continue;  // CRT members are optional (RFC 7518 6.3.2)
      Bytes raw = need_b64(*values[i], members[i]);
      bns.emplace_back(BN_bin2bn(raw.data(), static_cast<int>(raw.size()), nullptr));
      if (!bns.back() || OSSL_PARAM_BLD_push_BN(bld, names[i], bns.back().get()) != 1) {
        OSSL_PARAM_BLD_free(bld);
        throw KeyError("the RSA JWK could not be read");
      }
    }
    OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
    OSSL_PARAM_BLD_free(bld);
    Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
    EVP_PKEY* key = nullptr;
    bool ok = params && ctx && EVP_PKEY_fromdata_init(ctx.get()) == 1 &&
              EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, params) == 1;
    OSSL_PARAM_free(params);
    if (!ok) throw KeyError("the RSA JWK could not be read: " + openssl_reason());
    return Signer(classify(key));
  }
  throw KeyError("the JWK kty " + (jwk.kty.empty() ? std::string("(none)") : jwk.kty) + " cannot sign");
}

Signer Signer::Generate(const std::string& alg) {
  if (rsa_md(alg)) return Signer(classify(generate("RSA", nullptr, 3072).release()));
  for (const auto& c : kCurves)
    if (alg == c.alg) return Signer(classify(generate("EC", c.group).release()));
  if (alg == "EdDSA" || alg == "Ed25519") return Signer(classify(generate("ED25519").release()));
  if (alg == "Ed448") return Signer(classify(generate("ED448").release()));
  if (pq_named(alg)) return Signer(classify(generate(alg.c_str()).release()));
  if (const CompositeAlg* comp = composite_named(alg)) {
    auto state = std::make_unique<State>();
    Bytes seed(32);
    if (RAND_bytes(seed.data(), 32) != 1) throw KeyError("no randomness");
    state->key = ml_dsa_from_seed(comp->ml_dsa, seed);
    if (comp->trad == Trad::P256 || comp->trad == Trad::P384) {
      state->curve = curve_by_jose(comp->trad == Trad::P256 ? "P-256" : "P-384");
      state->trad = generate("EC", state->curve->group);
    } else {
      state->trad = generate(comp->trad == Trad::Ed25519 ? "ED25519" : "ED448");
    }
    state->kty = "AKP";
    state->akp_alg = alg;
    return Signer(std::move(state));
  }
  throw KeyError("no key can be generated for " + alg);
}

const std::string& Signer::kty() const { return state_->kty; }
const std::string& Signer::crv() const { return state_->crv; }
EVP_PKEY* Signer::pkey() const { return state_->trad ? nullptr : state_->key.get(); }

std::vector<std::string> Signer::algorithms() const {
  if (state_->kty == "RSA") return {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"};
  if (state_->kty == "EC") return {state_->curve->alg};
  if (state_->kty == "OKP") return {"EdDSA"};
  return {state_->akp_alg};
}

std::string Signer::default_algorithm() const { return algorithms().front(); }

bool Signer::can_sign(const std::string& alg) const {
  for (const auto& mine : algorithms())
    if (mine == alg) return true;
  return false;
}

std::vector<unsigned char> Signer::sign(const std::string& alg, const void* data, size_t len) const {
  if (!can_sign(alg)) {
    std::string have = state_->kty + (state_->crv.empty() ? "" : " " + state_->crv) +
                       (state_->akp_alg.empty() ? "" : " " + state_->akp_alg);
    throw KeyError("a " + have + " key cannot sign " + alg);
  }
  const auto* in = static_cast<const unsigned char*>(data);
  if (const EVP_MD* md = rsa_md(alg))
    return digest_sign(state_->key.get(), md, alg[0] == 'P' ? RSA_PKCS1_PSS_PADDING : RSA_PKCS1_PADDING, in, len);
  if (state_->kty == "EC") {
    const EVP_MD* md = alg == "ES384" ? EVP_sha384() : alg == "ES512" ? EVP_sha512() : EVP_sha256();
    return der_to_raw(digest_sign(state_->key.get(), md, 0, in, len), state_->curve->field);
  }
  if (state_->kty == "OKP") return digest_sign(state_->key.get(), nullptr, 0, in, len);
  if (pq_named(alg)) return message_sign(state_->key.get(), alg.c_str(), in, len, "");
  const CompositeAlg* comp = composite_named(alg);
  // M' = Prefix || Label || 0x00 || PH(M); the ML-DSA half takes the Label as its context.
  static const char kPrefix[] = "CompositeAlgorithmSignatures2025";
  Bytes digest = prehash(comp->ph, in, len);
  Bytes rep(kPrefix, kPrefix + 32);
  rep.insert(rep.end(), comp->label, comp->label + std::strlen(comp->label));
  rep.push_back(0x00);
  rep.insert(rep.end(), digest.begin(), digest.end());
  Bytes sig = message_sign(state_->key.get(), comp->ml_dsa, rep.data(), rep.size(), comp->label);
  Bytes trad;
  if (state_->curve) {
    // -07: the ECDSA half is a DER Ecdsa-Sig-Value.
    trad = digest_sign(state_->trad.get(), comp->trad == Trad::P256 ? EVP_sha256() : EVP_sha384(), 0, rep.data(),
                       rep.size());
  } else {
    trad = digest_sign(state_->trad.get(), nullptr, 0, rep.data(), rep.size());
  }
  sig.insert(sig.end(), trad.begin(), trad.end());
  return sig;
}

std::string Signer::public_jwk_json(const std::string& alg, const std::string& kid, const std::string& use) const {
  std::string out;
  EVP_PKEY* k = state_->key.get();
  if (state_->kty == "RSA") {
    Bytes n = bn_param(k, OSSL_PKEY_PARAM_RSA_N);
    Bytes e = bn_param(k, OSSL_PKEY_PARAM_RSA_E);
    out = "{\"e\":\"" + b64url_encode(e.data(), e.size()) + "\",\"kty\":\"RSA\",\"n\":\"" +
          b64url_encode(n.data(), n.size()) + "\"";
  } else if (state_->kty == "EC") {
    Bytes point = ec_point(k);
    size_t f = static_cast<size_t>(state_->curve->field);
    if (point.size() != 1 + 2 * f) throw KeyError("the EC public point could not be read");
    out = "{\"crv\":\"" + state_->crv + "\",\"kty\":\"EC\",\"x\":\"" + b64url_encode(point.data() + 1, f) +
          "\",\"y\":\"" + b64url_encode(point.data() + 1 + f, f) + "\"";
  } else if (state_->kty == "OKP") {
    Bytes x = raw_public(k);
    out = "{\"crv\":\"" + state_->crv + "\",\"kty\":\"OKP\",\"x\":\"" + b64url_encode(x.data(), x.size()) + "\"";
  } else {
    Bytes pub = raw_public(k);
    if (state_->trad) {
      Bytes trad = state_->curve ? ec_point(state_->trad.get()) : raw_public(state_->trad.get());
      pub.insert(pub.end(), trad.begin(), trad.end());
    }
    out = "{\"alg\":\"" + state_->akp_alg + "\",\"kty\":\"AKP\",\"pub\":\"" + b64url_encode(pub.data(), pub.size()) + "\"";
  }
  if (!alg.empty() && state_->kty != "AKP") out += ",\"alg\":" + json_text(alg);
  if (!kid.empty()) out += ",\"kid\":" + json_text(kid);
  if (!use.empty()) out += ",\"use\":" + json_text(use);
  return out + "}";
}

std::string Signer::private_jwk_json(const std::string& kid) const {
  std::string pub = public_jwk_json("", kid);
  pub.pop_back();  // the closing brace
  auto add = [&](const char* name, const Bytes& value) {
    pub += std::string(",\"") + name + "\":\"" + b64url_encode(value.data(), value.size()) + "\"";
  };
  EVP_PKEY* k = state_->key.get();
  auto bn_fixed = [&](EVP_PKEY* key, const char* param, size_t width) {
    BIGNUM* bn = nullptr;
    if (EVP_PKEY_get_bn_param(key, param, &bn) != 1) throw KeyError("the private key cannot be exported");
    Bytes out(width ? width : static_cast<size_t>(BN_num_bytes(bn)));
    BN_bn2binpad(bn, out.data(), static_cast<int>(out.size()));
    BN_clear_free(bn);
    return out;
  };
  auto raw_private = [&](EVP_PKEY* key) {
    size_t len = 0;
    if (EVP_PKEY_get_raw_private_key(key, nullptr, &len) != 1) throw KeyError("the private key cannot be exported");
    Bytes out(len);
    EVP_PKEY_get_raw_private_key(key, out.data(), &len);
    return out;
  };
  auto seed_of = [&](EVP_PKEY* key) {
    Bytes seed(32);
    size_t len = 0;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ML_DSA_SEED, seed.data(), seed.size(), &len) != 1 ||
        len != 32)
      throw KeyError("the ML-DSA key has no seed to export (it was loaded from an expanded private key)");
    return seed;
  };
  if (state_->kty == "RSA") {
    add("d", bn_fixed(k, OSSL_PKEY_PARAM_RSA_D, 0));
    add("p", bn_fixed(k, OSSL_PKEY_PARAM_RSA_FACTOR1, 0));
    add("q", bn_fixed(k, OSSL_PKEY_PARAM_RSA_FACTOR2, 0));
    add("dp", bn_fixed(k, OSSL_PKEY_PARAM_RSA_EXPONENT1, 0));
    add("dq", bn_fixed(k, OSSL_PKEY_PARAM_RSA_EXPONENT2, 0));
    add("qi", bn_fixed(k, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, 0));
  } else if (state_->kty == "EC") {
    add("d", bn_fixed(k, OSSL_PKEY_PARAM_PRIV_KEY, static_cast<size_t>(state_->curve->field)));
  } else if (state_->kty == "OKP") {
    add("d", raw_private(k));
  } else if (const PqAlg* pq = pq_named(state_->akp_alg)) {
    add("priv", pq->ml_dsa ? seed_of(k) : raw_private(k));
  } else {
    Bytes priv = seed_of(k);
    if (state_->curve) {
      // RFC 5915 ECPrivateKey with the curve OID and no publicKey.
      Bytes scalar = bn_fixed(state_->trad.get(), OSSL_PKEY_PARAM_PRIV_KEY, static_cast<size_t>(state_->curve->field));
      EC_KEY* ec = EC_KEY_new_by_curve_name(OBJ_sn2nid(state_->curve->group));
      BIGNUM* d = BN_bin2bn(scalar.data(), static_cast<int>(scalar.size()), nullptr);
      unsigned char* der = nullptr;
      int der_len = -1;
      if (ec && d && EC_KEY_set_private_key(ec, d) == 1) {
        EC_KEY_set_enc_flags(ec, EC_PKEY_NO_PUBKEY);
        der_len = i2d_ECPrivateKey(ec, &der);
      }
      BN_clear_free(d);
      EC_KEY_free(ec);
      if (der_len <= 0) throw KeyError("the composite key's ECDSA half cannot be exported");
      priv.insert(priv.end(), der, der + der_len);
      OPENSSL_clear_free(der, static_cast<size_t>(der_len));
    } else {
      Bytes raw = raw_private(state_->trad.get());
      priv.insert(priv.end(), raw.begin(), raw.end());
    }
    add("priv", priv);
  }
  return pub + "}";
}

std::string Signer::thumbprint() const {
  std::string input = public_jwk_json();
  unsigned char sum[EVP_MAX_MD_SIZE];
  unsigned int n = 0;
  if (EVP_Digest(input.data(), input.size(), sum, &n, EVP_sha256(), nullptr) != 1) throw KeyError("SHA-256 failed");
  return b64url_encode(sum, n);
}

std::vector<std::string> Signer::xml_methods() const {
  if (state_->kty == "RSA") return {kXmlRsaSha256, kXmlRsaSha384, kXmlRsaSha512};
  if (state_->kty == "EC" && state_->crv != "secp256k1") {
    if (state_->crv == "P-384") return {kXmlEcdsaSha384, kXmlEcdsaSha256, kXmlEcdsaSha512};
    if (state_->crv == "P-521") return {kXmlEcdsaSha512, kXmlEcdsaSha256, kXmlEcdsaSha384};
    return {kXmlEcdsaSha256, kXmlEcdsaSha384, kXmlEcdsaSha512};
  }
  if (state_->kty == "AKP" && !state_->trad) {
    if (state_->akp_alg == "ML-DSA-44") return {kXmlMlDsa44};
    if (state_->akp_alg == "ML-DSA-65") return {kXmlMlDsa65};
    if (state_->akp_alg == "ML-DSA-87") return {kXmlMlDsa87};
    if (state_->akp_alg == "SLH-DSA-SHA2-128s") return {kXmlSlhDsaSha2128s};
    if (state_->akp_alg == "SLH-DSA-SHAKE-128s") return {kXmlSlhDsaShake128s};
  }
  return {};
}

std::string Signer::default_xml_method() const {
  auto methods = xml_methods();
  if (methods.empty()) throw KeyError("a " + state_->kty + " " + state_->crv + state_->akp_alg + " key has no XML Signature method");
  return methods.front();
}

void Signer::check_xml_method(const std::string& method_uri) const {
  bool listed = false;
  for (const auto& m : xml_methods())
    if (m == method_uri) listed = true;
  if (!listed) {
    std::string have = state_->kty + (state_->crv.empty() ? "" : " " + state_->crv) +
                       (state_->akp_alg.empty() ? "" : " " + state_->akp_alg);
    throw KeyError("a " + have + " key cannot sign " + method_uri);
  }
}

std::vector<unsigned char> Signer::sign_xml(const std::string& method_uri, const void* data, size_t len) const {
  check_xml_method(method_uri);
  const auto* in = static_cast<const unsigned char*>(data);
  if (state_->kty == "RSA") {
    const EVP_MD* md = method_uri == kXmlRsaSha384 ? EVP_sha384() : method_uri == kXmlRsaSha512 ? EVP_sha512() : EVP_sha256();
    return digest_sign(state_->key.get(), md, RSA_PKCS1_PADDING, in, len);
  }
  if (state_->kty == "EC") {
    const EVP_MD* md =
        method_uri == kXmlEcdsaSha384 ? EVP_sha384() : method_uri == kXmlEcdsaSha512 ? EVP_sha512() : EVP_sha256();
    return der_to_raw(digest_sign(state_->key.get(), md, 0, in, len), state_->curve->field);
  }
  return message_sign(state_->key.get(), state_->akp_alg.c_str(), in, len, "");
}

const std::vector<std::string>& signing_algorithms() {
  static const std::vector<std::string> algs = {
      "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K", "EdDSA",
      "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s", "ML-DSA-44-ES256",
      "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384", "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519",
      "ML-DSA-87-Ed448"};
  return algs;
}

const std::vector<std::string>& xml_signing_methods() {
  static const std::vector<std::string> methods = {
      kXmlRsaSha256, kXmlRsaSha384, kXmlRsaSha512, kXmlEcdsaSha256,    kXmlEcdsaSha384,    kXmlEcdsaSha512,
      kXmlMlDsa44,   kXmlMlDsa65,   kXmlMlDsa87,   kXmlSlhDsaSha2128s, kXmlSlhDsaShake128s};
  return methods;
}

std::string xml_digest_for(const std::string& method_uri) {
  if (method_uri == kXmlRsaSha384 || method_uri == kXmlEcdsaSha384) return "http://www.w3.org/2001/04/xmldsig-more#sha384";
  if (method_uri == kXmlRsaSha512 || method_uri == kXmlEcdsaSha512 || method_uri == kXmlMlDsa87)
    return "http://www.w3.org/2001/04/xmlenc#sha512";
  if (method_uri == kXmlMlDsa65) return "http://www.w3.org/2001/04/xmldsig-more#sha384";
  return "http://www.w3.org/2001/04/xmlenc#sha256";
}

std::string b64url_encode(const void* data, size_t len) {
  static const char* abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const auto* in = static_cast<const unsigned char*>(data);
  std::string out;
  unsigned int acc = 0;
  int bits = 0;
  for (size_t i = 0; i < len; i++) {
    acc = (acc << 8) | in[i];
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out.push_back(abc[(acc >> bits) & 0x3F]);
    }
  }
  if (bits > 0) out.push_back(abc[(acc << (6 - bits)) & 0x3F]);
  return out;
}

}  // namespace iya::saml::sigalg
