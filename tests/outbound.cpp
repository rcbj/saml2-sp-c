// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// What the service provider signs for iya-sts and what it decrypts from it:
// - every assertion in tests/vectors/outbound/xmlenc (encrypted by iya-sts to
//   ML-KEM-512/768/1024, EC P-256 and RSA certificates) decrypts, and fails with
//   the one error under another key of the same type or with an altered byte;
// - AuthnRequests (HTTP-Redirect and HTTP-POST) and ArtifactResolve are signed with
//   every XML SignatureMethod the SP key can use, and verify with the library's own
//   verifier;
// - the configuration, metadata and key-generation rules and the defects
//   (iya_saml_sign_xml labelling an EC key rsa-sha256, no RSA minimum, CBC).
// With OUTBOUND_ARTIFACTS set to a directory, the signed requests are written there
// in the input format of sig-interop-vectors/outbound/tools/sts-verify.mjs.

#include "internal.hpp"
#include "iya/saml.hpp"
#include "iya_saml.h"
#include "xmlenc.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <dirent.h>

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#ifndef OUTBOUND_VECTORS_DIR
#error "OUTBOUND_VECTORS_DIR names tests/vectors/outbound"
#endif

namespace saml = iya::saml;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
  if (!ok) {
    failures++;
    std::cerr << "FAIL: " << what << "\n";
  }
}

std::string read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::string json_quote(const std::string& value) {
  std::string out = "\"";
  for (char c : value) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (static_cast<unsigned char>(c) < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof buf, "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(c);
        }
    }
  }
  return out + "\"";
}

struct Vector {
  std::string file;
  std::map<std::string, std::string> fields;
};

const std::vector<Vector>& xmlenc_vectors() {
  static const std::vector<Vector> all = [] {
    std::vector<Vector> out;
    std::string dir = std::string(OUTBOUND_VECTORS_DIR) + "/xmlenc";
    DIR* d = opendir(dir.c_str());
    if (!d) return out;
    while (dirent* e = readdir(d)) {
      std::string name = e->d_name;
      if (name.size() < 6 || name.substr(name.size() - 5) != ".json") continue;
      saml::Json body = saml::parse_json(read_file(dir + "/" + name));
      Vector v{name, {}};
      for (const auto& field : body.fields)
        if (field.second.type == saml::Json::Type::String) v.fields[field.first] = field.second.text;
      out.push_back(v);
    }
    closedir(d);
    return out;
  }();
  return all;
}

saml::OwnedKey fresh_key_like(EVP_PKEY* key) {
  EVP_PKEY_CTX* ctx = nullptr;
  if (EVP_PKEY_is_a(key, "RSA")) {
    ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072);
  } else if (EVP_PKEY_is_a(key, "EC")) {
    ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_group_name(ctx, "P-256");
  } else {
    ctx = EVP_PKEY_CTX_new_from_name(nullptr, EVP_PKEY_get0_type_name(key), nullptr);
    EVP_PKEY_keygen_init(ctx);
  }
  saml::OwnedKey out;
  EVP_PKEY_keygen(ctx, &out.key);
  EVP_PKEY_CTX_free(ctx);
  return out;
}

std::string open_with(const std::string& xml, EVP_PKEY* key, bool allow_cbc) {
  saml::XmlDoc doc = saml::parse_xml(xml, "the vector");
  return saml::decrypt_element(doc.root(), key, allow_cbc);
}

std::set<std::string> passing_content;
std::set<std::string> passing_transport;

void note_algorithms(const std::string& xml) {
  saml::XmlDoc doc = saml::parse_xml(xml, "the vector");
  for (xmlNodePtr m : saml::descendant_elements(doc.root(), saml::kNsXenc, "EncryptionMethod")) {
    std::string uri = saml::attr_of(m, "Algorithm");
    if (saml::xmlenc::content_cipher(uri)) passing_content.insert(uri);
    else passing_transport.insert(uri);
  }
  for (xmlNodePtr m : saml::descendant_elements(doc.root(), saml::kNsXenc, "AgreementMethod")) passing_transport.insert(saml::attr_of(m, "Algorithm"));
}

void TestEveryXmlencVectorDecrypts() {
  int ran = 0;
  for (const auto& v : xmlenc_vectors()) {
    if (v.fields.at("expect") != "decrypts") continue;
    ran++;
    try {
      saml::OwnedKey key = saml::load_private_key(v.fields.at("recipient_private_key_pem"));
      std::string got = open_with(v.fields.at("encrypted_xml"), key.key, false);
      check(got == v.fields.at("plaintext_xml"), v.file + " decrypted to another assertion");
      if (got == v.fields.at("plaintext_xml")) note_algorithms(v.fields.at("encrypted_xml"));
    } catch (const std::exception& e) {
      check(false, v.file + ": " + e.what());
    }
  }
  check(ran >= 7, "fewer than 7 xmlenc vectors: " + std::to_string(ran));
}

// Another key of the same type, or one altered octet of either CipherValue: the one error.
void TestEveryXmlencVectorFailsWithTheOneError() {
  for (const auto& v : xmlenc_vectors()) {
    saml::OwnedKey key = saml::load_private_key(v.fields.at("recipient_private_key_pem"));
    saml::OwnedKey other = fresh_key_like(key.key);
    std::string xml = v.fields.at("encrypted_xml");
    auto expect_uniform = [&](const std::string& text, EVP_PKEY* k, const std::string& what) {
      try {
        open_with(text, k, false);
        check(false, v.file + ": " + what + " decrypted");
      } catch (const saml::Failure& f) {
        check(f.kind == "decryption" && std::string(f.what()).find(saml::xmlenc::kDecryptFailed) != std::string::npos,
              v.file + ": " + what + " failed with " + f.kind + ": " + f.what());
      }
    };
    expect_uniform(xml, other.key, "another key");
    // The content's CipherValue is the last one; the EncryptedKey's the one before.
    size_t last = xml.rfind("</xenc:CipherValue>");
    size_t prev = xml.rfind("</xenc:CipherValue>", last - 1);
    for (size_t end : {last, prev}) {
      std::string altered = xml;
      size_t at = end - 6;
      altered[at] = altered[at] == 'A' ? 'B' : 'A';
      expect_uniform(altered, key.key, "an altered CipherValue");
    }
  }
}

// A second implementation of the sender: AES-GCM / AES-CBC content under RSA-OAEP-256.
std::string seal(const std::string& plain, const std::string& cipher_uri, X509* cert, unsigned char pad_fill) {
  const saml::xmlenc::Cipher* c = saml::xmlenc::content_cipher(cipher_uri);
  std::string key(c->key_len, '\0');
  RAND_bytes(reinterpret_cast<unsigned char*>(&key[0]), static_cast<int>(key.size()));
  std::string blob;
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (c->gcm) {
    std::string iv(12, '\0');
    RAND_bytes(reinterpret_cast<unsigned char*>(&iv[0]), 12);
    std::string out(plain.size() + 16, '\0');
    int len = 0;
    int fin = 0;
    EVP_EncryptInit_ex(ctx, c->key_len == 16 ? EVP_aes_128_gcm() : EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, reinterpret_cast<const unsigned char*>(key.data()), reinterpret_cast<const unsigned char*>(iv.data()));
    EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(&out[0]), &len, reinterpret_cast<const unsigned char*>(plain.data()),
                      static_cast<int>(plain.size()));
    EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(&out[0]) + len, &fin);
    out.resize(static_cast<size_t>(len + fin));
    std::string tag(16, '\0');
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, &tag[0]);
    blob = iv + out + tag;
  } else {
    // XML Encryption padding: the last octet is the count; the others are arbitrary.
    std::string padded = plain;
    size_t pad = 16 - plain.size() % 16;
    padded.append(pad - 1, static_cast<char>(pad_fill));
    padded.push_back(static_cast<char>(pad));
    std::string iv(16, '\0');
    RAND_bytes(reinterpret_cast<unsigned char*>(&iv[0]), 16);
    std::string out(padded.size() + 16, '\0');
    int len = 0;
    int fin = 0;
    EVP_EncryptInit_ex(ctx, c->key_len == 16 ? EVP_aes_128_cbc() : EVP_aes_256_cbc(), nullptr, reinterpret_cast<const unsigned char*>(key.data()),
                       reinterpret_cast<const unsigned char*>(iv.data()));
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(&out[0]), &len, reinterpret_cast<const unsigned char*>(padded.data()),
                      static_cast<int>(padded.size()));
    EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(&out[0]) + len, &fin);
    out.resize(static_cast<size_t>(len + fin));
    blob = iv + out;
  }
  EVP_CIPHER_CTX_free(ctx);
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_pkey(nullptr, X509_get0_pubkey(cert), nullptr);
  EVP_PKEY_encrypt_init(pctx);
  EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_OAEP_PADDING);
  EVP_PKEY_CTX_set_rsa_oaep_md(pctx, EVP_sha256());
  EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256());
  size_t wl = 0;
  EVP_PKEY_encrypt(pctx, nullptr, &wl, reinterpret_cast<const unsigned char*>(key.data()), key.size());
  std::string wrapped(wl, '\0');
  EVP_PKEY_encrypt(pctx, reinterpret_cast<unsigned char*>(&wrapped[0]), &wl, reinterpret_cast<const unsigned char*>(key.data()), key.size());
  wrapped.resize(wl);
  EVP_PKEY_CTX_free(pctx);
  return std::string("<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">") +
         "<xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\">"
         "<xenc:EncryptionMethod Algorithm=\"" + cipher_uri + "\"/>" +
         "<ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey>"
         "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\">"
         "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"
         "<xenc11:MGF xmlns:xenc11=\"http://www.w3.org/2009/xmlenc11#\" Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1sha256\"/>"
         "</xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>" + saml::b64_encode(wrapped) +
         "</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>"
         "<xenc:CipherData><xenc:CipherValue>" + saml::b64_encode(blob) + "</xenc:CipherValue></xenc:CipherData>"
         "</xenc:EncryptedData></saml:EncryptedAssertion>";
}

const std::string kPlain =
    "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_cbc\" Version=\"2.0\"><saml:Issuer>x</saml:Issuer></saml:Assertion>";

// AES-CBC needs allowCbcEncryption, and its padding is XML Encryption's (arbitrary
// padding octets, the last the count), not PKCS#7.
void TestCbcNeedsTheOptInAndUsesXmlEncPadding() {
  const auto& v = xmlenc_vectors();
  for (const auto& vec : v) {
    if (vec.file != "enc-rsa__aes256-gcm__rsa-oaep.json") continue;
    saml::OwnedKey key = saml::load_private_key(vec.fields.at("recipient_private_key_pem"));
    saml::OwnedCert cert = saml::load_certificate(vec.fields.at("recipient_certificate_pem"));
    for (const char* uri : {saml::xmlenc::kAes128Cbc, saml::xmlenc::kAes256Cbc}) {
      std::string sealed = seal(kPlain, uri, cert.cert, 0xA5);
      try {
        open_with(sealed, key.key, false);
        check(false, std::string(uri) + " decrypted without allowCbcEncryption");
      } catch (const saml::Failure& f) {
        check(std::string(f.what()).find("allowCbcEncryption") != std::string::npos, f.what());
      }
      try {
        check(open_with(sealed, key.key, true) == kPlain, std::string(uri) + " with arbitrary padding octets");
        passing_content.insert(uri);
      } catch (const std::exception& e) {
        check(false, std::string(uri) + ": " + e.what());
      }
    }
    for (const char* uri : {saml::xmlenc::kAes128Gcm, saml::xmlenc::kAes256Gcm}) {
      try {
        check(open_with(seal(kPlain, uri, cert.cert, 0), key.key, false) == kPlain, uri);
      } catch (const std::exception& e) {
        check(false, std::string(uri) + ": " + e.what());
      }
    }
    // Under another key the content key is random, and the padding check alone passes one
    // time in sixteen; 64 rounds reach that case, which must fail with the same error.
    saml::OwnedKey other = fresh_key_like(key.key);
    for (int round = 0; round < 64; round++) {
      std::string bad = seal(kPlain, saml::xmlenc::kAes256Cbc, cert.cert, 0);
      try {
        open_with(bad, other.key, true);
        check(false, "CBC under another key decrypted");
      } catch (const saml::Failure& f) {
        check(std::string(f.what()).find(saml::xmlenc::kDecryptFailed) != std::string::npos, std::string("CBC wrong key: ") + f.what());
      }
    }
  }
}

// Guard: every content cipher and key-management method this library accepts has a passing case.
void TestEveryDecryptedAlgorithmHasAPassingCase() {
  if (passing_content.empty()) TestEveryXmlencVectorDecrypts();
  TestCbcNeedsTheOptInAndUsesXmlEncPadding();
  for (const auto& uri : saml::xmlenc::content_ciphers(true)) check(passing_content.count(uri) == 1, "no passing case for " + uri);
  std::vector<std::string> transports = {saml::xmlenc::kRsaOaep11, saml::xmlenc::kRsaOaepMgf1p, saml::xmlenc::kEcdhEs, saml::xmlenc::kKwAes256,
                                         saml::xmlenc::kMlKem512, saml::xmlenc::kMlKem768, saml::xmlenc::kMlKem1024};
  for (const auto& uri : transports) check(passing_transport.count(uri) == 1, "no passing vector for " + uri);
}

// --- signing -----------------------------------------------------------------

struct Pair {
  std::string type;
  std::string key;
  std::string cert;
};

Pair make_pair(const std::string& type, const std::string& issuer_key = "", const std::string& issuer_cert = "") {
  saml::KeyPair kp = saml::create_typed_key_pair(type, "outbound test " + type, "https://sp.test/saml/metadata", 30, issuer_key, issuer_cert);
  return {type, kp.private_key_pem, kp.certificate_pem};
}

const std::vector<std::string> kSigningTypes = {"rsa",       "ec-p256",   "ec-p384",          "ec-p521",
                                                "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",        "slh-dsa-sha2-128s",
                                                "slh-dsa-shake-128s"};

const Pair& idp_pair() {
  static const Pair p = make_pair("rsa");
  return p;
}

std::string idp_metadata() {
  return "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" "
         "entityID=\"https://idp.test/saml2\"><md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
         "WantAuthnRequestsSigned=\"true\"><md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>" +
         saml::pem_body(idp_pair().cert) +
         "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
         "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"https://idp.test/saml2/sso\"/>"
         "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://idp.test/saml2/sso\"/>"
         "</md:IDPSSODescriptor></md:EntityDescriptor>";
}

std::string sp_config(const Pair& sp, const std::string& extra = "") {
  return "{\"entityId\":\"https://sp.test/saml/metadata\",\"acsUrl\":\"https://sp.test/saml/acs\",\"privateKey\":" + json_quote(sp.key) +
         ",\"certificate\":" + json_quote(sp.cert) + ",\"idpMetadata\":" + json_quote(idp_metadata()) + (extra.empty() ? "" : "," + extra) + "}";
}

std::string create_error(const std::string& config) {
  try {
    saml::ServiceProvider::create(config, "");
    return "";
  } catch (const std::exception& e) {
    return e.what();
  }
}

std::string short_name(const std::string& uri) { return uri.substr(uri.find('#') + 1); }

std::string artifacts_dir() {
  const char* dir = std::getenv("OUTBOUND_ARTIFACTS");
  return dir && *dir ? dir : "";
}

void write_artifact(const std::string& name, const std::string& json) {
  std::string dir = artifacts_dir();
  if (dir.empty()) return;
  std::ofstream out(dir + "/" + name + ".json");
  out << json;
}

std::string method_of(const std::string& signed_xml) {
  saml::XmlDoc doc = saml::parse_xml(signed_xml, "signed");
  auto methods = saml::descendant_elements(doc.root(), saml::kNsDsig, "SignatureMethod");
  return methods.empty() ? "" : saml::attr_of(methods[0], "Algorithm");
}

// For the two methods this library signs but does not list as verified (no inbound
// vector: ecdsa-sha512, slh-dsa-shake-128s), a check written here with OpenSSL: the
// Reference digest over the element without its Signature, and the SignatureValue over
// the exclusive-C14N SignedInfo (or the Redirect query octets).
bool raw_verify(const std::string& uri, X509* cert, const std::string& data, const std::string& sig) {
  EVP_PKEY* key = X509_get0_pubkey(cert);
  if (uri.find("slh-dsa-shake-128s") != std::string::npos) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr);
    EVP_SIGNATURE* alg = EVP_SIGNATURE_fetch(nullptr, "SLH-DSA-SHAKE-128s", nullptr);
    bool ok = ctx && alg && EVP_PKEY_verify_message_init(ctx, alg, nullptr) == 1 &&
              EVP_PKEY_verify(ctx, reinterpret_cast<const unsigned char*>(sig.data()), sig.size(),
                              reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1;
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_CTX_free(ctx);
    return ok;
  }
  // ecdsa-sha512: r || s to DER.
  size_t half = sig.size() / 2;
  ECDSA_SIG* es = ECDSA_SIG_new();
  ECDSA_SIG_set0(es, BN_bin2bn(reinterpret_cast<const unsigned char*>(sig.data()), static_cast<int>(half), nullptr),
                 BN_bin2bn(reinterpret_cast<const unsigned char*>(sig.data()) + half, static_cast<int>(half), nullptr));
  unsigned char* der = nullptr;
  int der_len = i2d_ECDSA_SIG(es, &der);
  ECDSA_SIG_free(es);
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  bool ok = EVP_DigestVerifyInit(md, nullptr, EVP_sha512(), nullptr, key) == 1 &&
            EVP_DigestVerify(md, der, static_cast<size_t>(der_len), reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1;
  EVP_MD_CTX_free(md);
  OPENSSL_free(der);
  return ok;
}

void raw_verify_enveloped(const std::string& xml, X509* cert, const std::string& uri) {
  saml::XmlDoc doc = saml::parse_xml(xml, "signed");
  xmlNodePtr root = doc.root();
  auto infos = saml::descendant_elements(root, saml::kNsDsig, "SignedInfo");
  auto values = saml::descendant_elements(root, saml::kNsDsig, "SignatureValue");
  auto digests = saml::descendant_elements(root, saml::kNsDsig, "DigestValue");
  if (infos.size() != 1 || values.size() != 1 || digests.size() != 1) throw std::runtime_error("not one Signature");
  std::string info = saml::canonical_xml(infos[0], saml::kExcC14N);
  if (!raw_verify(uri, cert, info, saml::b64_decode(saml::text_of(values[0])))) throw std::runtime_error("the SignatureValue does not verify");
  std::string digest = saml::text_of(digests[0]);
  xmlNodePtr sig = saml::descendant_elements(root, saml::kNsDsig, "Signature")[0];
  xmlUnlinkNode(sig);
  xmlFreeNode(sig);
  std::string canon = saml::canonical_xml(root, saml::kExcC14N);
  unsigned char sum[EVP_MAX_MD_SIZE];
  unsigned int n = 0;
  const EVP_MD* md = uri.find("ecdsa-sha512") != std::string::npos ? EVP_sha512() : EVP_sha256();
  EVP_Digest(canon.data(), canon.size(), sum, &n, md, nullptr);
  if (saml::b64_encode(sum, n) != digest) throw std::runtime_error("the Reference digest does not match");
}

std::string pct_decode(const std::string& in) {
  std::string out;
  for (size_t i = 0; i < in.size(); i++) {
    if (in[i] == '%' && i + 2 < in.size()) {
      out.push_back(static_cast<char>(std::strtol(in.substr(i + 1, 2).c_str(), nullptr, 16)));
      i += 2;
    } else {
      out.push_back(in[i]);
    }
  }
  return out;
}

std::set<std::string> signed_ok;

// Every key type, every SignatureMethod it can use: the AuthnRequest over HTTP-Redirect and
// HTTP-POST, and an ArtifactResolve, each verified by the library's own verifier.
void TestEveryMethodSignsAndVerifies() {
  for (const auto& type : kSigningTypes) {
    Pair sp = make_pair(type);
    saml::OwnedCert cert = saml::load_certificate(sp.cert);
    std::vector<X509*> certs{cert.cert};
    auto signer = saml::sigalg::Signer::FromPem(sp.key);
    for (const auto& uri : signer.xml_methods()) {
      std::string name = short_name(uri);
      std::string label = type + "--" + name;
      try {
        auto provider = saml::ServiceProvider::create(sp_config(sp, "\"signatureAlgorithm\":" + json_quote(name)), "");
        saml::LoginOptions redirect;
        redirect.request_binding = "redirect";
        redirect.relay_state = "state-1";
        saml::LoginRequest r = provider.login(redirect);
        std::string query = r.url.substr(r.url.find('?') + 1);
        check(query.find("&SigAlg=") != std::string::npos && query.find(short_name(uri)) != std::string::npos, label + ": SigAlg");
        bool listed = saml::sigalg::xml_method_supported(uri);
        if (listed) {
          saml::RedirectMessage got = saml::read_redirect(query, "SAMLRequest", certs);
          check(got.signed_ok, label + ": the Redirect signature does not verify");
        } else {
          size_t at = query.find("&Signature=");
          check(raw_verify(uri, cert.cert, query.substr(0, at), saml::b64_decode(pct_decode(query.substr(at + 11)))),
                label + ": the Redirect signature does not verify");
        }
        saml::LoginOptions post;
        post.request_binding = "post";
        saml::LoginRequest p = provider.login(post);
        std::string xml = saml::b64_decode(p.fields.at("SAMLRequest"));
        check(method_of(xml) == uri, label + ": POST SignatureMethod " + method_of(xml));
        saml::XmlDoc doc = saml::parse_xml(xml, "AuthnRequest");
        if (listed) saml::verify_signed(doc.root(), certs, "the AuthnRequest");
        else raw_verify_enveloped(xml, cert.cert, uri);
        // ArtifactResolve is signed by the same path (sign_enveloped), with the configured method.
        std::string ar_id = "_ar" + std::to_string(signed_ok.size());
        std::string ar = "<samlp:ArtifactResolve xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
                         "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"" + ar_id +
                         "\" Version=\"2.0\" IssueInstant=\"2026-12-12T00:00:00Z\" Destination=\"https://idp.test/saml2/ars\">"
                         "<saml:Issuer>https://sp.test/saml/metadata</saml:Issuer><samlp:Artifact>AAQAA</samlp:Artifact></samlp:ArtifactResolve>";
        std::string signed_ar = saml::sign_xml(ar, ar_id, sp.key, sp.cert, name);
        saml::XmlDoc ar_doc = saml::parse_xml(signed_ar, "ArtifactResolve");
        if (listed) saml::verify_signed(ar_doc.root(), certs, "the ArtifactResolve");
        else raw_verify_enveloped(signed_ar, cert.cert, uri);
        check(method_of(signed_ar) == uri, label + ": ArtifactResolve SignatureMethod");
        signed_ok.insert(uri);
        std::string common = ",\"method\":" + json_quote(name) + ",\"sig_alg\":" + json_quote(uri) +
                             ",\"sp_certificate_pem\":" + json_quote(sp.cert) + ",\"expect\":\"accepted\"}";
        write_artifact("saml-redirect--" + label,
                       "{\"kind\":\"saml_redirect\",\"description\":" + json_quote("saml2-sp-c AuthnRequest over HTTP-Redirect, " + label) +
                           ",\"query\":" + json_quote(query) + ",\"message_field\":\"SAMLRequest\",\"root\":\"AuthnRequest\"" + common);
        write_artifact("saml-post--" + label,
                       "{\"kind\":\"saml_post\",\"description\":" + json_quote("saml2-sp-c AuthnRequest over HTTP-POST, " + label) +
                           ",\"xml\":" + json_quote(xml) + ",\"root\":\"AuthnRequest\"" + common);
        write_artifact("saml-artifact-resolve--" + label,
                       "{\"kind\":\"saml_post\",\"description\":" + json_quote("saml2-sp-c ArtifactResolve, " + label) +
                           ",\"xml\":" + json_quote(signed_ar) + ",\"root\":\"ArtifactResolve\"" + common);
      } catch (const std::exception& e) {
        check(false, label + ": " + e.what());
      }
    }
  }
  for (const auto& uri : saml::sigalg::xml_signing_methods()) check(signed_ok.count(uri) == 1, "no passing sign+verify for " + uri);
}

// The defect: iya_saml_sign_xml wrote rsa-sha256 over an EC signature. Now the key decides.
void TestSignXmlLabelsTheKeysOwnMethod() {
  std::map<std::string, std::string> want = {{"ec-p256", "ecdsa-sha256"}, {"ec-p384", "ecdsa-sha384"}, {"ec-p521", "ecdsa-sha512"},
                                             {"rsa", "rsa-sha256"},       {"ml-dsa-65", "ml-dsa-65"},   {"slh-dsa-sha2-128s", "slh-dsa-sha2-128s"}};
  for (const auto& kv : want) {
    Pair sp = make_pair(kv.first);
    std::string xml = "<r xmlns=\"urn:x\" ID=\"_r1\"><a>1</a></r>";
    char* out = nullptr;
    iya_saml_error err;
    std::memset(&err, 0, sizeof err);
    int rc = iya_saml_sign_xml(xml.c_str(), "_r1", sp.key.c_str(), sp.cert.c_str(), &out, &err);
    check(rc == 0, kv.first + ": " + err.message);
    if (rc != 0) continue;
    std::string signed_xml = out;
    iya_saml_string_free(out);
    check(short_name(method_of(signed_xml)) == kv.second, kv.first + " labelled " + method_of(signed_xml));
    // ecdsa-sha512 is signed but not in the verified list (no inbound vector); it is checked in TestEveryMethodSignsAndVerifies.
    if (kv.first != "ec-p521") check(iya_saml_signature_verifies(signed_xml.c_str(), sp.cert.c_str(), &err) == 0, kv.first + " does not verify");
  }
  Pair ec = make_pair("ec-p256");
  char* out = nullptr;
  iya_saml_error err;
  std::memset(&err, 0, sizeof err);
  check(iya_saml_sign_xml_with("<r ID=\"_r\"/>", "_r", ec.key.c_str(), ec.cert.c_str(), "rsa-sha256", &out, &err) != 0,
        "an EC key signed rsa-sha256");
}

void TestConfigurationKeyRules() {
  // RSA under 2048 bits is refused (the defect: no minimum).
  // A TEST key read from a fixture, so the test makes no weak key.
  saml::OwnedKey small_key = saml::load_private_key(read_file(std::string(OUTBOUND_VECTORS_DIR) + "/rsa-1024-test-key.pem"));
  EVP_PKEY* small = small_key.key;
  X509* cert = X509_new();
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_getm_notBefore(cert), 0);
  X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
  X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("small"), -1, -1, 0);
  X509_set_issuer_name(cert, X509_get_subject_name(cert));
  X509_set_pubkey(cert, small);
  X509_sign(cert, small, EVP_sha256());
  Pair weak{"rsa-1024", saml::private_key_to_pem(small), saml::certificate_to_pem(cert)};
  X509_free(cert);
  std::string why = create_error(sp_config(weak));
  check(why.find("2048") != std::string::npos, "RSA-1024 privateKey: " + why);
  try {
    // The size comes from the fixture, so no 1024 literal reaches key generation.
    saml::create_key_pair("x", 30, EVP_PKEY_get_bits(small_key.key));
    check(false, "create_key_pair made a 1024-bit key");
  } catch (const std::exception& e) {
    check(std::string(e.what()).find("2048") != std::string::npos, e.what());
  }
  // signatureAlgorithm must fit the key.
  Pair ec = make_pair("ec-p256");
  why = create_error(sp_config(ec, "\"signatureAlgorithm\":\"rsa-sha256\""));
  check(why.find("does not fit privateKey") != std::string::npos, "rsa-sha256 with an EC key: " + why);
  // An ML-DSA SP cannot decrypt: wantAssertionsEncrypted needs encryptionKey.
  Pair mldsa = make_pair("ml-dsa-65");
  why = create_error(sp_config(mldsa, "\"wantAssertionsEncrypted\":true"));
  check(why.find("encryptionKey") != std::string::npos, "wantAssertionsEncrypted with ML-DSA only: " + why);
  Pair kem = make_pair("ml-kem-768", mldsa.key, mldsa.cert);
  check(create_error(sp_config(mldsa, "\"wantAssertionsEncrypted\":true,\"encryptionKey\":" + json_quote(kem.key) +
                                          ",\"encryptionCertificate\":" + json_quote(kem.cert)))
            .empty(),
        "ML-DSA signing with an ML-KEM encryption key");
  Pair other = make_pair("ml-kem-768", mldsa.key, mldsa.cert);
  why = create_error(sp_config(mldsa, "\"encryptionKey\":" + json_quote(kem.key) + ",\"encryptionCertificate\":" + json_quote(other.cert)));
  check(why.find("not for encryptionKey") != std::string::npos, "mismatched encryption certificate: " + why);
  why = create_error(sp_config(mldsa, "\"encryptionKey\":" + json_quote(mldsa.key) + ",\"encryptionCertificate\":" + json_quote(mldsa.cert)));
  check(why.find("cannot decrypt") != std::string::npos, "an ML-DSA encryptionKey: " + why);
  // Ed25519 has no XML Signature method here.
  EVP_PKEY* ed = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
  X509* edc = X509_new();
  X509_set_version(edc, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(edc), 1);
  X509_gmtime_adj(X509_getm_notBefore(edc), 0);
  X509_gmtime_adj(X509_getm_notAfter(edc), 86400);
  X509_set_issuer_name(edc, X509_get_subject_name(edc));
  X509_set_pubkey(edc, ed);
  X509_sign(edc, ed, nullptr);
  Pair edp{"ed25519", saml::private_key_to_pem(ed), saml::certificate_to_pem(edc)};
  X509_free(edc);
  EVP_PKEY_free(ed);
  why = create_error(sp_config(edp));
  check(why.find("no XML Signature method") != std::string::npos, "an Ed25519 privateKey: " + why);
  why = create_error(sp_config(ec, "\"allowCbcEncryption\":\"yes\""));
  check(why.find("allowCbcEncryption must be true or false") != std::string::npos, why);
}

// SP metadata: the encryption certificate by key type, and exactly the algorithms accepted.
void TestMetadataAdvertisesWhatIsAccepted() {
  auto metadata_of = [](const std::string& config) { return saml::ServiceProvider::create(config, "").metadata(); };
  Pair rsa = make_pair("rsa");
  std::string md = metadata_of(sp_config(rsa));
  check(md.find("use=\"encryption\"") != std::string::npos, "an RSA SP publishes an encryption key");
  for (const char* uri : {saml::xmlenc::kAes256Gcm, saml::xmlenc::kAes128Gcm, saml::xmlenc::kRsaOaep11, saml::xmlenc::kRsaOaepMgf1p})
    check(md.find(uri) != std::string::npos, std::string("RSA metadata lacks ") + uri);
  check(md.find("cbc") == std::string::npos && md.find("ml-kem") == std::string::npos, "RSA metadata advertises CBC or ML-KEM");
  md = metadata_of(sp_config(rsa, "\"allowCbcEncryption\":true"));
  check(md.find(saml::xmlenc::kAes256Cbc) != std::string::npos, "allowCbcEncryption advertises aes256-cbc");
  Pair mldsa = make_pair("ml-dsa-87");
  md = metadata_of(sp_config(mldsa));
  check(md.find("use=\"encryption\"") == std::string::npos, "an ML-DSA SP without encryptionKey publishes an encryption key");
  Pair kem = make_pair("ml-kem-1024", mldsa.key, mldsa.cert);
  md = metadata_of(sp_config(mldsa, "\"encryptionKey\":" + json_quote(kem.key) + ",\"encryptionCertificate\":" + json_quote(kem.cert)));
  check(md.find(saml::xmlenc::kMlKem1024) != std::string::npos && md.find("rsa-oaep") == std::string::npos, "ML-KEM metadata: " + md);
  check(md.find(saml::pem_body(kem.cert)) != std::string::npos, "ML-KEM metadata publishes the ML-KEM certificate");
  Pair ec = make_pair("ec-p384");
  md = metadata_of(sp_config(ec));
  check(md.find("use=\"encryption\"") == std::string::npos, "an EC encryption key is not published (rcbj/iya-sts#2710)");
}

// Key generation: every type; ML-KEM only with an issuer; keyUsage keyEncipherment.
void TestKeyGenerationMakesEveryType() {
  Pair issuer = make_pair("ml-dsa-65");
  for (const auto& type : saml::key_types()) {
    try {
      bool kem = type.rfind("ml-kem-", 0) == 0;
      Pair p = kem ? make_pair(type, issuer.key, issuer.cert) : make_pair(type);
      saml::OwnedCert cert = saml::load_certificate(p.cert);
      saml::OwnedKey key = saml::load_private_key(p.key);
      check(saml::same_public_key(key.key, cert.cert), type + ": the certificate is not for the key");
      if (kem) {
        check(X509_get_key_usage(cert.cert) == KU_KEY_ENCIPHERMENT, type + ": keyUsage");
        saml::OwnedKey issuer_key = saml::load_private_key(issuer.key);
        check(X509_verify(cert.cert, issuer_key.key) == 1, type + ": not issued by the SP signing key");
        try {
          make_pair(type);
          check(false, type + " made without an issuer");
        } catch (const std::exception&) {
        }
      }
    } catch (const std::exception& e) {
      check(false, type + ": " + e.what());
    }
  }
}

// An ML-KEM SP decrypts the vectors through its configuration (encryptionKey), not only directly.
void TestAnMlKemEncryptionKeyIsTheDecryptionKey() {
  for (const auto& v : xmlenc_vectors()) {
    if (v.fields.at("recipient").rfind("ml-kem-", 0) != 0) continue;
    Pair sp = make_pair("ml-dsa-44");
    saml::Json cfg = saml::parse_json(sp_config(sp, "\"encryptionKey\":" + json_quote(v.fields.at("recipient_private_key_pem")) +
                                                         ",\"encryptionCertificate\":" + json_quote(v.fields.at("recipient_certificate_pem"))));
    saml::ResolvedConfig resolved = saml::resolve_config(cfg, "");
    try {
      check(open_with(v.fields.at("encrypted_xml"), resolved.decryption_key.key, resolved.allow_cbc) == v.fields.at("plaintext_xml"), v.file);
    } catch (const std::exception& e) {
      check(false, v.file + ": " + e.what());
    }
  }
}

const std::map<std::string, std::function<void()>> kTests = {
    {"TestEveryXmlencVectorDecrypts", TestEveryXmlencVectorDecrypts},
    {"TestEveryXmlencVectorFailsWithTheOneError", TestEveryXmlencVectorFailsWithTheOneError},
    {"TestCbcNeedsTheOptInAndUsesXmlEncPadding", TestCbcNeedsTheOptInAndUsesXmlEncPadding},
    {"TestEveryDecryptedAlgorithmHasAPassingCase", TestEveryDecryptedAlgorithmHasAPassingCase},
    {"TestEveryMethodSignsAndVerifies", TestEveryMethodSignsAndVerifies},
    {"TestSignXmlLabelsTheKeysOwnMethod", TestSignXmlLabelsTheKeysOwnMethod},
    {"TestConfigurationKeyRules", TestConfigurationKeyRules},
    {"TestMetadataAdvertisesWhatIsAccepted", TestMetadataAdvertisesWhatIsAccepted},
    {"TestKeyGenerationMakesEveryType", TestKeyGenerationMakesEveryType},
    {"TestAnMlKemEncryptionKeyIsTheDecryptionKey", TestAnMlKemEncryptionKeyIsTheDecryptionKey},
};

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2 || !kTests.count(argv[1])) {
    std::cerr << "usage: saml_outbound <test>\n";
    for (const auto& kv : kTests) std::cerr << "  " << kv.first << "\n";
    return 2;
  }
  kTests.at(argv[1])();
  if (failures) return 1;
  std::cout << "ok " << argv[1] << "\n";
  return 0;
}
