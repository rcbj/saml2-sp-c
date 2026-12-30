// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The algorithm table (src/crypto_table.cpp): one row for every algorithm the
// library handles and none for anything else; every Iya row says what moving
// it to the standard library waits for (this test prints that checklist); and
// the two providers working at once, from threads started together at a
// barrier, on the interoperability vectors.

#include "crypto_table.hpp"
#include "internal.hpp"
#include "jws_forge.hpp"
#include "sig_vectors_lib.hpp"
#include "vector_json.hpp"
#include "xmlenc.hpp"
#include "xmlsec_std.hpp"

#include <condition_variable>
#include <functional>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace saml = iya::saml;
namespace crypto = iya::saml::crypto;

namespace {

int failures = 0;
std::mutex failures_mutex;

void check(bool ok, const std::string& what) {
  if (!ok) {
    std::lock_guard<std::mutex> lock(failures_mutex);
    failures++;
    std::cerr << "FAIL: " << what << "\n";
  }
}

std::set<std::string> rows_of(crypto::Family family) {
  std::set<std::string> out;
  for (const auto& row : crypto::table())
    if (row.family == family) out.insert(row.id);
  return out;
}

void expect_rows(crypto::Family family, const std::vector<std::string>& handled) {
  std::set<std::string> want(handled.begin(), handled.end());
  std::set<std::string> have = rows_of(family);
  for (const auto& id : want) check(have.count(id) == 1, std::string(crypto::family_name(family)) + ": no row for " + id);
  for (const auto& id : have) check(want.count(id) == 1, std::string(crypto::family_name(family)) + ": a row for " + id + ", which is not handled");
}

void TestEveryAlgorithmHasOneRow() {
  std::map<std::pair<int, std::string>, int> seen;
  for (const auto& row : crypto::table()) seen[{static_cast<int>(row.family), row.id}]++;
  for (const auto& entry : seen) check(entry.second == 1, "two rows for " + entry.first.second);
  expect_rows(crypto::Family::JwsVerify, saml::sigalg::jws_algorithms());
  expect_rows(crypto::Family::XmlVerify, saml::sigalg::xml_signature_methods());
  expect_rows(crypto::Family::XmlSign, saml::sigalg::xml_signing_methods());
  expect_rows(crypto::Family::XmlContent, saml::xmlenc::content_ciphers(true));
  expect_rows(crypto::Family::XmlKeyTransport, {saml::xmlenc::kRsaOaep11, saml::xmlenc::kRsaOaepMgf1p, saml::xmlenc::kKwAes256,
                                                saml::xmlenc::kMlKem512, saml::xmlenc::kMlKem768, saml::xmlenc::kMlKem1024});
  // What is refused has no row, so no provider is ever asked about it.
  for (const char* refused : {"none", "HS256", "HS384", "HS512", "RSA1_5", "Ed448", "ESP256"})
    check(crypto::provider_for(crypto::Family::JwsVerify, refused) == crypto::Provider::Iya && rows_of(crypto::Family::JwsVerify).count(refused) == 0,
          std::string(refused) + " has a row");
  check(rows_of(crypto::Family::XmlKeyTransport).count("http://www.w3.org/2001/04/xmlenc#rsa-1_5") == 0, "rsa-1_5 has a row");
}

// The checklist for a later switch: every Iya row, and what it waits for.
void TestEveryIyaRowNamesWhatItWaitsFor() {
  int iya = 0;
  for (const auto& row : crypto::table()) {
    std::string library = row.library;
    if (row.provider == crypto::Provider::Iya) {
      iya++;
      check(library == "OpenSSL", std::string(row.id) + " is Iya but names " + library);
      check(std::string(row.until).size() > 20, std::string(row.id) + " is Iya and does not say what it waits for");
      std::cout << "iya  " << crypto::family_name(row.family) << "  " << row.id << "\n     waits for " << row.until << "\n";
    } else {
      check(library.rfind("libjwt ", 0) == 0 || library.rfind("xmlsec1 ", 0) == 0, std::string(row.id) + " is Standard but names " + library);
      check(std::string(row.until).empty(), std::string(row.id) + " is Standard and still says it waits");
    }
  }
  std::cout << iya << " of " << crypto::table().size() << " rows are Iya\n";
}

class Barrier {
 public:
  explicit Barrier(int n) : left_(n) {}
  void wait() {
    std::unique_lock<std::mutex> lock(mutex_);
    if (--left_ == 0) {
      cv_.notify_all();
      return;
    }
    cv_.wait(lock, [this] { return left_ == 0; });
  }

 private:
  std::mutex mutex_;
  std::condition_variable cv_;
  int left_;
};

struct XmlencCase {
  std::string file;
  std::string xml;
  std::string plain;
  std::string key_pem;
};

std::vector<XmlencCase> xmlenc_cases() {
  std::vector<XmlencCase> out;
  for (const char* name : {"enc-rsa__aes256-gcm__rsa-oaep.json", "enc-ec-p256__aes256-gcm.json", "ml-kem-768__aes256-gcm.json"}) {
    saml::Json body = saml::parse_json(vectors::read_file(std::string(OUTBOUND_VECTORS_DIR) + "/xmlenc/" + name));
    out.push_back({name, body.str_or("encrypted_xml"), body.str_or("plaintext_xml"), body.str_or("recipient_private_key_pem")});
  }
  return out;
}

// Standard and Iya rows at once: JWS (libjwt and the OpenSSL code), XML
// Signature (xmlsec1), and XML Encryption (xmlsec1 for RSA-OAEP and ECDH-ES,
// the OpenSSL code for ML-KEM), every thread on every kind, all started together.
void TestStandardAndIyaRowsRunInParallel() {
  std::vector<vectors::Vector> all = vectors::load_all(SIG_VECTORS_DIR);
  std::vector<const vectors::Vector*> jws;
  std::vector<const vectors::Vector*> xml;
  std::set<std::string> want_jws = {"RS256", "PS384", "ES256", "EdDSA", "ML-DSA-44", "SLH-DSA-SHA2-128s", "ML-DSA-65-ES256"};
  std::set<std::string> want_xml = {"rsa-sha256", "ecdsa-sha384", "ml-dsa-65", "slh-dsa-sha2-128s"};
  for (const auto& v : all) {
    if (v.expect != "valid" || !v.variant.empty()) continue;
    if (v.kind == "jws" && want_jws.count(v.alg)) jws.push_back(&v);
    if (v.kind == "xml" && want_xml.count(v.alg)) xml.push_back(&v);
  }
  check(!jws.empty() && !xml.empty(), "the parallel test found no vectors");
  std::vector<XmlencCase> enc = xmlenc_cases();
  const int threads = 8;
  const int rounds = 4;
  Barrier start(threads);
  std::vector<std::thread> pool;
  for (int t = 0; t < threads; t++) {
    pool.emplace_back([&, t] {
      start.wait();
      for (int round = 0; round < rounds; round++) {
        for (size_t i = 0; i < jws.size(); i++) {
          const auto* v = jws[(i + t) % jws.size()];
          Outcome got = verify_set(v->body.str("token"), v->body.get("jwks")->raw);
          check(got.ok, "parallel " + v->file + ": " + got.message);
        }
        for (size_t i = 0; i < xml.size(); i++) {
          const auto* v = xml[(i + t) % xml.size()];
          std::string doc = v->body.str("assertion_xml");
          if (doc.empty()) doc = v->body.str("response_xml");
          Outcome got = verify_xml(doc, v->body.str("certificate_pem"));
          check(got.ok, "parallel " + v->file + ": " + got.message);
        }
        for (size_t i = 0; i < enc.size(); i++) {
          const auto& c = enc[(i + t) % enc.size()];
          try {
            saml::OwnedKey key = saml::load_private_key(c.key_pem);
            saml::XmlDoc doc = saml::parse_xml(c.xml, "the vector");
            check(saml::decrypt_element(doc.root(), key.key, false) == c.plain, "parallel " + c.file + " decrypted to something else");
          } catch (const std::exception& e) {
            check(false, "parallel " + c.file + ": " + e.what());
          }
        }
      }
    });
  }
  for (auto& thread : pool) thread.join();
}

// base64url segments are decoded strictly (RFC 7515 section 2): a last
// character whose unused low bits are not zero spells the same octets as the
// canonical one, and is refused. Every valid JWS vector, Standard and Iya rows
// both, in its header, payload and signature, and in the JWK members x and n.
const std::string kB64url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// The same text with its last character's unused bits set, or "" when the
// length leaves no unused bits.
std::string non_canonical(const std::string& text) {
  size_t rest = text.size() % 4;
  if (text.empty() || (rest != 2 && rest != 3)) return "";
  size_t v = kB64url.find(text.back());
  if (v == std::string::npos) return "";
  std::string out = text;
  out.back() = kB64url[v | 1];
  return out;
}

void TestNonCanonicalBase64urlIsRefused() {
  std::vector<vectors::Vector> all = vectors::load_all(SIG_VECTORS_DIR);
  int standard = 0;
  int iya = 0;
  for (const auto& v : all) {
    // HMAC is refused on a Security Event Token whatever its encoding.
    if (v.kind != "jws" || v.expect != "valid" || !v.variant.empty() || v.alg.rfind("HS", 0) == 0) continue;
    std::string token = v.body.str("token");
    std::string jwks = v.body.get("jwks")->raw;
    check(verify_set(token, jwks).ok, v.file + ": the canonical token does not verify");
    std::vector<std::string> parts;
    size_t start = 0;
    for (size_t dot; (dot = token.find('.', start)) != std::string::npos; start = dot + 1) parts.push_back(token.substr(start, dot - start));
    parts.push_back(token.substr(start));
    if (parts.size() != 3) continue;
    bool tried = false;
    for (size_t i = 0; i < 3; i++) {
      std::string bent = non_canonical(parts[i]);
      if (bent.empty()) continue;
      std::vector<std::string> copy = parts;
      copy[i] = bent;
      Outcome got = verify_set(copy[0] + "." + copy[1] + "." + copy[2], jwks);
      check(!got.ok, v.file + ": segment " + std::to_string(i) + " with a non-canonical last character verified");
      tried = true;
    }
    for (const char* member : {"\"x\":\"", "\"n\":\""}) {
      size_t at = jwks.find(member);
      if (at == std::string::npos) continue;
      at += std::string(member).size();
      size_t end = jwks.find('"', at);
      std::string bent = end == std::string::npos ? "" : non_canonical(jwks.substr(at, end - at));
      if (bent.empty()) continue;
      Outcome got = verify_set(token, jwks.substr(0, at) + bent + jwks.substr(end));
      check(!got.ok, v.file + ": a JWK member with a non-canonical last character verified");
      tried = true;
    }
    if (tried) (crypto::is_standard(crypto::Family::JwsVerify, v.alg) ? standard : iya)++;
  }
  check(standard > 0, "no Standard JWS row was tried with a non-canonical segment");
  check(iya > 0, "no Iya JWS row was tried with a non-canonical segment");
}

// RSASSA-PSS is verified with the salt length equal to the hash length (RFC
// 7518 section 3.5), MGF1 over the same hash: a signature with no salt, or
// with the longest salt the key allows, is refused, and one with the hash's
// length verifies.
void TestPssSaltIsHashLength() {
  for (const char* alg : {"PS256", "PS384", "PS512"}) {
    jws_forge::Key key;
    jws_forge::make_key(alg, key);
    std::string header = std::string("{\"alg\":\"") + alg + "\",\"kid\":\"forge\"}";
    std::string payload = "{\"iss\":\"https://forge.example\",\"jti\":\"pss\"}";
    Outcome right = verify_set(jws_forge::sign(alg, key, header, payload, RSA_PSS_SALTLEN_DIGEST), key.jwks);
    check(right.ok, std::string(alg) + " with the salt length equal to the hash length does not verify: " + right.message);
    check(!verify_set(jws_forge::sign(alg, key, header, payload, 0), key.jwks).ok,
          std::string(alg) + " with no salt verified");
    check(!verify_set(jws_forge::sign(alg, key, header, payload, RSA_PSS_SALTLEN_MAX), key.jwks).ok,
          std::string(alg) + " with the longest salt verified");
  }
}

// A member named twice in the header or the payload is refused on a Standard
// row and on an Iya row, whether or not the second spelling uses an escape;
// the same token without the duplicate verifies.
void TestDuplicateMemberNameIsRefused() {
  check(crypto::is_standard(crypto::Family::JwsVerify, "ES256"), "ES256 is not a Standard row");
  check(!crypto::is_standard(crypto::Family::JwsVerify, "ML-DSA-44"), "ML-DSA-44 is not an Iya row");
  for (const char* alg : {"ES256", "ML-DSA-44"}) {
    jws_forge::Key key;
    jws_forge::make_key(alg, key);
    std::string header = std::string("{\"alg\":\"") + alg + "\",\"kid\":\"forge\"}";
    std::string payload = "{\"iss\":\"https://forge.example\",\"jti\":\"one\"}";
    Outcome control = verify_set(jws_forge::sign(alg, key, header, payload), key.jwks);
    check(control.ok, std::string(alg) + ": the token without a duplicate does not verify: " + control.message);
    for (const std::string& bad : {std::string("{\"iss\":\"https://forge.example\",\"jti\":\"one\",\"jti\":\"two\"}"),
                                   std::string("{\"iss\":\"https://forge.example\",\"jti\":\"one\",\"j\\u0074i\":\"two\"}"),
                                   std::string("{\"iss\":\"https://forge.example\",\"x\":{\"jti\":1,\"jti\":2}}")}) {
      check(!verify_set(jws_forge::sign(alg, key, header, bad), key.jwks).ok,
            std::string(alg) + ": a payload naming a member twice verified: " + bad);
    }
    std::string twice = std::string("{\"alg\":\"") + alg + "\",\"kid\":\"forge\",\"kid\":\"forge\"}";
    check(!verify_set(jws_forge::sign(alg, key, twice, payload), key.jwks).ok,
          std::string(alg) + ": a header naming kid twice verified");
    if (std::string(alg) == "ML-DSA-44") {
      std::string deep;
      for (int i = 0; i < 70; i++) deep += "{\"a\":";
      deep += "{\"jti\":1,\"jti\":2}";
      for (int i = 0; i < 70; i++) deep += "}";
      for (const std::string& bad : {std::string("\v{\"jti\":\"one\",\"jti\":\"two\"}"),
                                     std::string("{\"jti\":\"one\",\f\"jti\":\"two\"}"),
                                     std::string("{\"\\ud800\\u0061\":1,\"\\ud800\\u0062\":2}"),
                                     std::string("{\"a\":\"\\udc00\"}"), deep}) {
        check(!verify_set(jws_forge::sign(alg, key, header, bad), key.jwks).ok,
              std::string(alg) + ": a payload this library refuses verified: " + bad.substr(0, 60));
      }
      std::string spaced = "{\"iss\":\"https://forge.example\",\t\"jti\":\"one\"}\r\n";
      Outcome ws = verify_set(jws_forge::sign(alg, key, header, spaced), key.jwks);
      check(ws.ok, std::string(alg) + ": a payload with RFC 8259 whitespace does not verify: " + ws.message);
    }
  }
}

// JSON nesting is limited to 64 levels: a header of 100,000 open brackets is
// refused, without the parser recursing that deep, and so is a payload.
void TestDeepNestingIsRefused() {
  jws_forge::Key key;
  jws_forge::make_key("ML-DSA-44", key);
  std::string header = "{\"alg\":\"ML-DSA-44\",\"kid\":\"forge\"}";
  std::string payload = "{\"iss\":\"https://forge.example\",\"jti\":\"deep\"}";
  std::string brackets(100000, '[');
  check(!verify_set(jws_forge::sign("ML-DSA-44", key, brackets, payload), key.jwks).ok,
        "a header of 100,000 open brackets verified");
  check(!verify_set(jws_forge::sign("ML-DSA-44", key, header, "{\"a\":" + brackets + "}"), key.jwks).ok,
        "a payload of 100,000 open brackets verified");
  // levels objects, one inside the next, the outermost the payload itself.
  auto nested = [](int levels) {
    std::string text;
    for (int i = 0; i < levels - 1; i++) text += "{\"a\":";
    text += "{\"iss\":\"https://forge.example\"}";
    for (int i = 0; i < levels - 1; i++) text += "}";
    return text;
  };
  Outcome at64 = verify_set(jws_forge::sign("ML-DSA-44", key, header, nested(64)), key.jwks);
  check(at64.ok, "a payload nested 64 levels does not verify: " + at64.message);
  check(!verify_set(jws_forge::sign("ML-DSA-44", key, header, nested(65)), key.jwks).ok,
        "a payload nested 65 levels verified");
}

// The standard XML provider, handed a key it cannot use, refuses: verify
// says false and sign throws, with no context freed twice.
void TestXmlProviderRefusesAKeyItCannotUse() {
  std::vector<vectors::Vector> all = vectors::load_all(SIG_VECTORS_DIR);
  const vectors::Vector* rsa = nullptr;
  for (const auto& v : all)
    if (v.kind == "xml" && v.alg == "rsa-sha256" && v.expect == "valid" && v.variant.empty()) rsa = &v;
  check(rsa != nullptr, "no rsa-sha256 XML vector");
  if (!rsa) return;
  std::string text = rsa->body.str("assertion_xml");
  if (text.empty()) text = rsa->body.str("response_xml");
  saml::XmlDoc doc = saml::parse_xml(text, "the vector");
  xmlNodePtr root = xmlDocGetRootElement(doc.doc);
  xmlNodePtr sig = nullptr;
  for (xmlNodePtr c = root ? root->children : nullptr; c; c = c->next)
    if (c->type == XML_ELEMENT_NODE && std::string(reinterpret_cast<const char*>(c->name)) == "Signature") sig = c;
  check(sig != nullptr, "the vector has no Signature");
  if (!sig) return;
  xmlChar* id = xmlGetProp(root, BAD_CAST "ID");
  saml::xmlsec_std::SignatureProfile profile;
  profile.id = id ? reinterpret_cast<const char*>(id) : "";
  xmlFree(id);
  profile.canonicalization = "http://www.w3.org/2001/10/xml-exc-c14n#";
  profile.signature_method = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
  profile.digest_method = "http://www.w3.org/2001/04/xmlenc#sha256";
  profile.transforms = {"http://www.w3.org/2000/09/xmldsig#enveloped-signature", "http://www.w3.org/2001/10/xml-exc-c14n#"};
  EVP_PKEY* empty = EVP_PKEY_new();
  for (int round = 0; round < 3; round++) {
    check(!saml::xmlsec_std::verify(root, sig, empty, profile), "verify accepted a key with no value");
    bool threw = false;
    try {
      saml::xmlsec_std::sign(root, sig, empty, profile);
    } catch (const std::runtime_error&) {
      threw = true;
    }
    check(threw, "sign did not refuse a key with no value");
  }
  EVP_PKEY_free(empty);
}

// Post-quantum XML signatures require the empty context: a SignatureMethod
// with any element child is refused, before any provider sees it.
void TestSignatureMethodWithAChildIsRefused() {
  std::vector<vectors::Vector> all = vectors::load_all(SIG_VECTORS_DIR);
  int tried = 0;
  for (const auto& v : all) {
    if (v.kind != "xml" || v.expect != "valid" || !v.variant.empty()) continue;
    std::string xml = v.body.str("assertion_xml");
    if (xml.empty()) xml = v.body.str("response_xml");
    std::string uri = v.body.str("method_uri");
    std::string bare = "<ds:SignatureMethod Algorithm=\"" + uri + "\"/>";
    size_t at = xml.find(bare);
    if (at == std::string::npos) continue;
    check(verify_xml(xml, v.body.str("certificate_pem")).ok, v.file + ": the vector does not verify");
    std::string with = "<ds:SignatureMethod Algorithm=\"" + uri + "\"><ds:SignatureContext>AQID</ds:SignatureContext></ds:SignatureMethod>";
    Outcome got = verify_xml(xml.substr(0, at) + with + xml.substr(at + bare.size()), v.body.str("certificate_pem"));
    check(!got.ok, v.file + ": a SignatureMethod with a child verified");
    tried++;
  }
  check(tried > 0, "no XML vector was tried with a SignatureMethod child");
}

const std::map<std::string, std::function<void()>> kTests = {
    {"TestEveryAlgorithmHasOneRow", TestEveryAlgorithmHasOneRow},
    {"TestEveryIyaRowNamesWhatItWaitsFor", TestEveryIyaRowNamesWhatItWaitsFor},
    {"TestStandardAndIyaRowsRunInParallel", TestStandardAndIyaRowsRunInParallel},
    {"TestNonCanonicalBase64urlIsRefused", TestNonCanonicalBase64urlIsRefused},
    {"TestPssSaltIsHashLength", TestPssSaltIsHashLength},
    {"TestDuplicateMemberNameIsRefused", TestDuplicateMemberNameIsRefused},
    {"TestDeepNestingIsRefused", TestDeepNestingIsRefused},
    {"TestXmlProviderRefusesAKeyItCannotUse", TestXmlProviderRefusesAKeyItCannotUse},
    {"TestSignatureMethodWithAChildIsRefused", TestSignatureMethodWithAChildIsRefused},
};

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2 || kTests.count(argv[1]) == 0) {
    std::cerr << "usage: crypto_table_tests <test>\n";
    return 2;
  }
  kTests.at(argv[1])();
  if (failures) {
    std::cerr << argv[1] << ": " << failures << " failure(s)\n";
    return 1;
  }
  std::cout << argv[1] << ": ok\n";
  return 0;
}
