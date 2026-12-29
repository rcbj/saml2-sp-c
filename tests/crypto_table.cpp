// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The algorithm table (src/crypto_table.cpp): one row for every algorithm the
// library handles and none for anything else; every Iya row says what moving
// it to the standard library waits for (this test prints that checklist); and
// the two providers working at once, from threads started together at a
// barrier, on the interoperability vectors.

#include "crypto_table.hpp"
#include "internal.hpp"
#include "sig_vectors_lib.hpp"
#include "vector_json.hpp"
#include "xmlenc.hpp"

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

const std::map<std::string, std::function<void()>> kTests = {
    {"TestEveryAlgorithmHasOneRow", TestEveryAlgorithmHasOneRow},
    {"TestEveryIyaRowNamesWhatItWaitsFor", TestEveryIyaRowNamesWhatItWaitsFor},
    {"TestStandardAndIyaRowsRunInParallel", TestStandardAndIyaRowsRunInParallel},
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
