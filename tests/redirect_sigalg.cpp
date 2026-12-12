// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The HTTP-Redirect binding's query signature (SAMLResponse=..&RelayState=..&SigAlg=..
// &Signature=..) through the public iya_saml_acs. The binding accepts exactly the
// XML Signature method set, and each method runs only with a key of its own type:
// rsa-sha* an RSA key of 2048 bits or more, ecdsa-sha* an EC key, ml-dsa-NN and
// slh-dsa-sha2-128s that exact parameter set. Keys and self-signed certificates
// are made here with OpenSSL; the identity provider's metadata names the
// certificate, never the message.

#include "iya_saml.h"
#include "sigalg.hpp"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <zlib.h>

#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace {

const char* const kIdp = "https://idp.test/saml2";
const char* const kSp = "https://sp.test/saml/metadata";
const char* const kAcs = "https://sp.test/saml/acs";
const std::string kMore = "http://www.w3.org/2001/04/xmldsig-more#";
const std::string kPq = "http://www.w3.org/2026/08/xmldsig-more#";

int failures = 0;

void check(bool ok, const std::string& what) {
  if (!ok) {
    failures++;
    std::cerr << "FAIL: " << what << "\n";
  }
}

struct PkeyFree {
  void operator()(EVP_PKEY* key) const { EVP_PKEY_free(key); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;

Pkey rsa_key(unsigned int bits) { return Pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(bits))); }
Pkey ec_key(const char* curve) { return Pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", curve)); }
Pkey pq_key(const char* name) { return Pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, name)); }

bool is_pq(EVP_PKEY* key) { return EVP_PKEY_is_a(key, "RSA") != 1 && EVP_PKEY_is_a(key, "EC") != 1; }

std::string bio_text(BIO* bio) {
  char* data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string out(data, static_cast<size_t>(len));
  BIO_free(bio);
  return out;
}

// A self-signed certificate for key, as PEM.
std::string self_signed(EVP_PKEY* key, const char* cn) {
  X509* cert = X509_new();
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
  X509_gmtime_adj(X509_getm_notAfter(cert), 3600L * 24 * 365);
  X509_set_pubkey(cert, key);
  X509_NAME* name = X509_get_subject_name(cert);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
  X509_set_issuer_name(cert, name);
  // ML-DSA and SLH-DSA sign without a separate digest.
  if (X509_sign(cert, key, is_pq(key) ? nullptr : EVP_sha256()) <= 0) {
    X509_free(cert);
    return "";
  }
  BIO* bio = BIO_new(BIO_s_mem());
  PEM_write_bio_X509(bio, cert);
  X509_free(cert);
  return bio_text(bio);
}

std::string private_pem(EVP_PKEY* key) {
  BIO* bio = BIO_new(BIO_s_mem());
  PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr);
  return bio_text(bio);
}

std::string pem_body(const std::string& pem) {
  std::string out;
  size_t start = pem.find('\n') + 1;
  size_t end = pem.find("-----END");
  for (size_t i = start; i < end; i++)
    if (pem[i] != '\n' && pem[i] != '\r') out.push_back(pem[i]);
  return out;
}

std::string b64(const std::string& data) {
  std::vector<unsigned char> out(4 * ((data.size() + 2) / 3) + 1);
  int len = EVP_EncodeBlock(out.data(), reinterpret_cast<const unsigned char*>(data.data()), static_cast<int>(data.size()));
  return std::string(reinterpret_cast<char*>(out.data()), static_cast<size_t>(len));
}

std::string uri_escape(const std::string& text) {
  static const char* hex = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : text) {
    if (std::isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(hex[c >> 4]);
      out.push_back(hex[c & 15]);
    }
  }
  return out;
}

std::string json_quote(const std::string& text) {
  std::string out = "\"";
  for (char c : text) {
    if (c == '"' || c == '\\') {
      out.push_back('\\');
      out.push_back(c);
    } else if (c == '\n') {
      out += "\\n";
    } else if (c != '\r') {
      out.push_back(c);
    }
  }
  return out + "\"";
}

std::string deflate_raw(const std::string& text) {
  z_stream stream{};
  if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) return "";
  std::string out(deflateBound(&stream, text.size()), '\0');
  stream.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(text.data()));
  stream.avail_in = static_cast<uInt>(text.size());
  stream.next_out = reinterpret_cast<Bytef*>(&out[0]);
  stream.avail_out = static_cast<uInt>(out.size());
  deflate(&stream, Z_FINISH);
  out.resize(stream.total_out);
  deflateEnd(&stream);
  return out;
}

std::string iso(long offset_seconds) {
  std::time_t t = std::time(nullptr) + offset_seconds;
  std::tm tm{};
  gmtime_r(&t, &tm);
  char buf[32];
  std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
  return buf;
}

std::string new_id() {
  unsigned char raw[16];
  RAND_bytes(raw, sizeof raw);
  std::string out = "_";
  static const char* hex = "0123456789abcdef";
  for (unsigned char c : raw) {
    out.push_back(hex[c >> 4]);
    out.push_back(hex[c & 15]);
  }
  return out;
}

// A Success Response answering _r with one unsigned assertion: the query
// signature alone authenticates it (wantAssertionsSigned is false).
std::string response_xml() {
  std::string now = iso(0);
  std::string later = iso(300);
  return "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
         "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"" + new_id() + "\" Version=\"2.0\" IssueInstant=\"" +
         now + "\" Destination=\"" + kAcs + "\" InResponseTo=\"_r\">"
         "<saml:Issuer>" + kIdp + "</saml:Issuer>"
         "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>"
         "<saml:Assertion ID=\"" + new_id() + "\" Version=\"2.0\" IssueInstant=\"" + now + "\">"
         "<saml:Issuer>" + kIdp + "</saml:Issuer>"
         "<saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent\">alice-1234</saml:NameID>"
         "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">"
         "<saml:SubjectConfirmationData Recipient=\"" + kAcs + "\" NotOnOrAfter=\"" + later + "\" InResponseTo=\"_r\"/>"
         "</saml:SubjectConfirmation></saml:Subject>"
         "<saml:Conditions NotBefore=\"" + iso(-5) + "\" NotOnOrAfter=\"" + later + "\">"
         "<saml:AudienceRestriction><saml:Audience>" + kSp + "</saml:Audience></saml:AudienceRestriction></saml:Conditions>"
         "<saml:AuthnStatement AuthnInstant=\"" + iso(-1) + "\" SessionIndex=\"_s1\"><saml:AuthnContext>"
         "<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>"
         "</saml:AuthnContext></saml:AuthnStatement></saml:Assertion></samlp:Response>";
}

// The service provider's own key and certificate, made once.
const std::string& sp_key_pem() {
  static Pkey key = rsa_key(2048);
  static const std::string pem = private_pem(key.get());
  return pem;
}

const std::string& sp_cert_pem() {
  static const std::string pem = [] {
    BIO* bio = BIO_new_mem_buf(sp_key_pem().data(), static_cast<int>(sp_key_pem().size()));
    EVP_PKEY* key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    std::string cert = self_signed(key, "sp.test");
    EVP_PKEY_free(key);
    return cert;
  }();
  return pem;
}

// A service provider whose identity provider metadata names exactly idp_cert.
iya_saml_sp* sp_trusting(const std::string& idp_cert, iya_saml_error* err) {
  std::string metadata =
      "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" "
      "entityID=\"" + std::string(kIdp) + "\">"
      "<md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">"
      "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>" + pem_body(idp_cert) +
      "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
      "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"https://idp.test/saml2/sso\"/>"
      "</md:IDPSSODescriptor></md:EntityDescriptor>";
  std::string json = "{\"entityId\":\"" + std::string(kSp) + "\",\"acsUrl\":\"" + kAcs + "\",\"privateKey\":" +
                     json_quote(sp_key_pem()) + ",\"certificate\":" + json_quote(sp_cert_pem()) +
                     ",\"idpMetadata\":" + json_quote(metadata) + ",\"wantAssertionsSigned\":false}";
  return iya_saml_create(json.c_str(), "", err);
}

enum class Encoding { Natural, Raw };

// key's signature of data: RSA PKCS#1 v1.5 or ECDSA with md, or pure ML-DSA /
// SLH-DSA (md null). ECDSA comes out DER; Encoding::Raw turns it into r || s.
std::string sign(EVP_PKEY* key, const EVP_MD* md, const std::string& data, Encoding encoding = Encoding::Natural) {
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  size_t len = 0;
  std::string sig;
  if (EVP_DigestSignInit(ctx, nullptr, md, nullptr, key) == 1 &&
      EVP_DigestSign(ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1) {
    sig.resize(len);
    if (EVP_DigestSign(ctx, reinterpret_cast<unsigned char*>(&sig[0]), &len,
                       reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1) {
      sig.resize(len);
    } else {
      sig.clear();
    }
  }
  EVP_MD_CTX_free(ctx);
  if (encoding == Encoding::Raw && EVP_PKEY_is_a(key, "EC") == 1 && !sig.empty()) {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(sig.data());
    ECDSA_SIG* parsed = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(sig.size()));
    int field = (EVP_PKEY_get_bits(key) + 7) / 8;
    std::string raw(static_cast<size_t>(field) * 2, '\0');
    BN_bn2binpad(ECDSA_SIG_get0_r(parsed), reinterpret_cast<unsigned char*>(&raw[0]), field);
    BN_bn2binpad(ECDSA_SIG_get0_s(parsed), reinterpret_cast<unsigned char*>(&raw[static_cast<size_t>(field)]), field);
    ECDSA_SIG_free(parsed);
    sig = raw;
  }
  return sig;
}

// A redirect query labelled sig_alg whose Signature is signer(signed octets).
std::string query(const std::string& sig_alg, const std::function<std::string(const std::string&)>& signer) {
  std::string signed_text = "SAMLResponse=" + uri_escape(b64(deflate_raw(response_xml()))) +
                            "&RelayState=" + uri_escape("/there") + "&SigAlg=" + uri_escape(sig_alg);
  return signed_text + "&Signature=" + uri_escape(b64(signer(signed_text)));
}

struct Result {
  bool ok = false;
  std::string code;
  std::string message;
};

Result acs(const std::string& idp_cert, const std::string& q) {
  Result out;
  iya_saml_error err{};
  iya_saml_sp* sp = sp_trusting(idp_cert, &err);
  if (!sp) {
    out.code = "create";
    out.message = err.message;
    return out;
  }
  std::string url = "/saml/acs?" + q;
  iya_saml_acs_result login{};
  const char* ids[] = {"_r"};
  if (iya_saml_acs(sp, "GET", url.c_str(), nullptr, ids, 1, &login, &err) == 0) {
    out.ok = std::strcmp(login.binding, "redirect") == 0 && login.relay_state && std::string(login.relay_state) == "/there";
    if (!out.ok) out.message = "signed in through another binding or with another RelayState";
  } else {
    out.code = err.code;
    out.message = err.message;
  }
  iya_saml_login_free(&login);
  iya_saml_sp_free(sp);
  return out;
}

void accepts(const std::string& what, const std::string& cert, const std::string& q) {
  Result got = acs(cert, q);
  check(got.ok, what + " should verify: " + got.code + " " + got.message);
}

// Refused as a query signature: the signature error, and the query (not some
// later check) is what refused it.
void refuses(const std::string& what, const std::string& cert, const std::string& q) {
  Result got = acs(cert, q);
  check(!got.ok, what + " should be refused");
  if (got.ok) return;
  check(got.code == "signature", what + " refused with " + got.code + " (" + got.message + "), not signature");
  check(got.message.find("query") != std::string::npos, what + " refused, but not by the query signature: " + got.message);
}

struct Method {
  std::string uri;
  std::function<Pkey()> key;
  const EVP_MD* md;
};

const std::vector<Method>& methods() {
  static const std::vector<Method> table = {
      {kMore + "rsa-sha256", [] { return rsa_key(2048); }, EVP_sha256()},
      {kMore + "rsa-sha384", [] { return rsa_key(2048); }, EVP_sha384()},
      {kMore + "rsa-sha512", [] { return rsa_key(2048); }, EVP_sha512()},
      {kMore + "ecdsa-sha256", [] { return ec_key("P-256"); }, EVP_sha256()},
      {kMore + "ecdsa-sha384", [] { return ec_key("P-384"); }, EVP_sha384()},
      {kPq + "ml-dsa-44", [] { return pq_key("ML-DSA-44"); }, nullptr},
      {kPq + "ml-dsa-65", [] { return pq_key("ML-DSA-65"); }, nullptr},
      {kPq + "ml-dsa-87", [] { return pq_key("ML-DSA-87"); }, nullptr},
      {kPq + "slh-dsa-sha2-128s", [] { return pq_key("SLH-DSA-SHA2-128s"); }, nullptr},
  };
  return table;
}

// Every method the binding accepts verifies with a key of its own type, and the
// binding's method set is the XML Signature method set.
void TestRedirectVerifiesEveryXmlSignatureMethod() {
  std::set<std::string> passing;
  for (const auto& method : methods()) {
    Pkey key = method.key();
    check(key != nullptr, "could not make a key for " + method.uri);
    if (!key) continue;
    std::string cert = self_signed(key.get(), "idp.test");
    const EVP_MD* md = method.md;
    EVP_PKEY* k = key.get();
    Result got = acs(cert, query(method.uri, [&](const std::string& data) { return sign(k, md, data, Encoding::Raw); }));
    check(got.ok, method.uri + " should verify: " + got.code + " " + got.message);
    if (got.ok) passing.insert(method.uri);
  }
  for (const auto& uri : iya::saml::sigalg::xml_signature_methods()) {
    check(passing.count(uri) == 1, "XML signatures accept " + uri + ", and no redirect query signed with it verifies");
  }
  // Larger RSA keys, and DER as well as raw ECDSA (as the XML path reads both).
  for (unsigned int bits : {3072u, 4096u}) {
    Pkey rsa = rsa_key(bits);
    std::string cert = self_signed(rsa.get(), "idp.test");
    accepts("rsa-sha256 with RSA-" + std::to_string(bits), cert,
            query(kMore + "rsa-sha256", [&](const std::string& d) { return sign(rsa.get(), EVP_sha256(), d); }));
  }
  Pkey p256 = ec_key("P-256");
  accepts("a DER ecdsa-sha256 signature", self_signed(p256.get(), "idp.test"),
          query(kMore + "ecdsa-sha256", [&](const std::string& d) { return sign(p256.get(), EVP_sha256(), d); }));
}

// rsa-sha* needs an RSA key of 2048 bits or more, as XML signatures do.
void TestRedirectRefusesAnRsaKeyUnder2048Bits() {
  Pkey small = rsa_key(1024);
  check(small != nullptr, "could not make an RSA-1024 key");
  if (!small) return;
  std::string cert = self_signed(small.get(), "idp.test");
  for (const char* name : {"rsa-sha256", "rsa-sha384", "rsa-sha512"}) {
    const EVP_MD* md = std::string(name) == "rsa-sha256" ? EVP_sha256()
                       : std::string(name) == "rsa-sha384" ? EVP_sha384() : EVP_sha512();
    refuses(std::string(name) + " with RSA-1024", cert,
            query(kMore + name, [&](const std::string& d) { return sign(small.get(), md, d); }));
  }
}

// A query labelled rsa-sha256 never verifies with an EC key, whichever way the
// ECDSA signature is encoded (algorithm/key-type confusion).
void TestRedirectRsaLabelNeverVerifiesWithAnEcKey() {
  for (const char* curve : {"P-256", "P-384"}) {
    Pkey ec = ec_key(curve);
    std::string cert = self_signed(ec.get(), "idp.test");
    for (const char* name : {"rsa-sha256", "rsa-sha384", "rsa-sha512"}) {
      const EVP_MD* md = std::string(name) == "rsa-sha256" ? EVP_sha256()
                         : std::string(name) == "rsa-sha384" ? EVP_sha384() : EVP_sha512();
      refuses(std::string(name) + " label with a DER ECDSA signature by a " + curve + " key", cert,
              query(kMore + name, [&](const std::string& d) { return sign(ec.get(), md, d); }));
      refuses(std::string(name) + " label with a raw ECDSA signature by a " + curve + " key", cert,
              query(kMore + name, [&](const std::string& d) { return sign(ec.get(), md, d, Encoding::Raw); }));
    }
  }
}

// Every other method is bound to its own key type too: a genuine signature by
// the configured key, under another method's label, is refused.
void TestRedirectRefusesAMethodWithAnotherKeyType() {
  Pkey mldsa65 = pq_key("ML-DSA-65");
  Pkey mldsa44 = pq_key("ML-DSA-44");
  Pkey rsa = rsa_key(2048);
  Pkey p256 = ec_key("P-256");
  Pkey slh = pq_key("SLH-DSA-SHA2-128s");
  auto by = [](EVP_PKEY* key, const EVP_MD* md, Encoding encoding = Encoding::Natural) {
    return [=](const std::string& d) { return sign(key, md, d, encoding); };
  };
  refuses("ml-dsa-44 label with an ML-DSA-65 key", self_signed(mldsa65.get(), "idp.test"),
          query(kPq + "ml-dsa-44", by(mldsa65.get(), nullptr)));
  refuses("ml-dsa-87 label with an ML-DSA-65 key", self_signed(mldsa65.get(), "idp.test"),
          query(kPq + "ml-dsa-87", by(mldsa65.get(), nullptr)));
  refuses("ml-dsa-65 label with an ML-DSA-44 key", self_signed(mldsa44.get(), "idp.test"),
          query(kPq + "ml-dsa-65", by(mldsa44.get(), nullptr)));
  refuses("slh-dsa-sha2-128s label with an ML-DSA-44 key", self_signed(mldsa44.get(), "idp.test"),
          query(kPq + "slh-dsa-sha2-128s", by(mldsa44.get(), nullptr)));
  refuses("ml-dsa-44 label with an SLH-DSA key", self_signed(slh.get(), "idp.test"),
          query(kPq + "ml-dsa-44", by(slh.get(), nullptr)));
  refuses("ecdsa-sha256 label with an RSA key", self_signed(rsa.get(), "idp.test"),
          query(kMore + "ecdsa-sha256", by(rsa.get(), EVP_sha256())));
  refuses("ml-dsa-44 label with an EC key", self_signed(p256.get(), "idp.test"),
          query(kPq + "ml-dsa-44", by(p256.get(), EVP_sha256(), Encoding::Raw)));
  refuses("rsa-sha256 label with an ML-DSA-44 key", self_signed(mldsa44.get(), "idp.test"),
          query(kMore + "rsa-sha256", by(mldsa44.get(), nullptr)));
}

// SHA-1 and methods outside the XML set are refused before any key is tried.
void TestRedirectRefusesSha1AndUnknownMethods() {
  Pkey rsa = rsa_key(2048);
  std::string cert = self_signed(rsa.get(), "idp.test");
  for (const std::string& uri : {std::string("http://www.w3.org/2000/09/xmldsig#rsa-sha1"),
                                 std::string("http://www.w3.org/2000/09/xmldsig#dsa-sha1"),
                                 kMore + "rsa-sha224", std::string("urn:example:not-a-method"), std::string("")}) {
    const EVP_MD* md = uri.find("sha1") != std::string::npos ? EVP_sha1() : EVP_sha256();
    Result got = acs(cert, query(uri, [&](const std::string& d) { return sign(rsa.get(), md, d); }));
    check(!got.ok && got.code == "signature" && got.message.find("which is refused") != std::string::npos,
          "SigAlg " + (uri.empty() ? std::string("(empty)") : uri) + " should be refused: " + got.code + " " + got.message);
  }
}

const std::map<std::string, std::function<void()>>& cases() {
  static const std::map<std::string, std::function<void()>> table = {
      {"TestRedirectVerifiesEveryXmlSignatureMethod", TestRedirectVerifiesEveryXmlSignatureMethod},
      {"TestRedirectRefusesAnRsaKeyUnder2048Bits", TestRedirectRefusesAnRsaKeyUnder2048Bits},
      {"TestRedirectRsaLabelNeverVerifiesWithAnEcKey", TestRedirectRsaLabelNeverVerifiesWithAnEcKey},
      {"TestRedirectRefusesAMethodWithAnotherKeyType", TestRedirectRefusesAMethodWithAnotherKeyType},
      {"TestRedirectRefusesSha1AndUnknownMethods", TestRedirectRefusesSha1AndUnknownMethods},
  };
  return table;
}

}  // namespace

int main(int argc, char** argv) {
  std::vector<std::string> names;
  if (argc > 1) {
    for (int i = 1; i < argc; i++) names.push_back(argv[i]);
  } else {
    for (const auto& item : cases()) names.push_back(item.first);
  }
  for (const auto& name : names) {
    auto found = cases().find(name);
    if (found == cases().end()) {
      std::cerr << "no test named " << name << "\n";
      return 2;
    }
    int before = failures;
    try {
      found->second();
    } catch (const std::exception& ex) {
      failures++;
      std::cerr << "FAIL: " << name << " threw " << ex.what() << "\n";
    }
    std::cout << (failures == before ? "ok   " : "FAIL ") << name << "\n";
  }
  return failures == 0 ? 0 : 1;
}
