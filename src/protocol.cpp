// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "internal.hpp"
#include "crypto_table.hpp"
#include "xmlenc.hpp"
#include "xmlsec_std.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace iya::saml {
namespace {

namespace fs = std::filesystem;

std::string or_none(const std::string& value) { return value.empty() ? "(none)" : value; }

std::string read_file(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return "";
  std::ostringstream buffer;
  buffer << in.rdbuf();
  if (!in && !in.eof()) return "";
  return buffer.str();
}

bool file_ok(const fs::path& path) {
  std::error_code ec;
  return fs::is_regular_file(path, ec);
}

std::string expand_value(std::string value) {
  int seen = 0;
  while (starts_with(value, "env:") || starts_with(value, "file:")) {
    if (++seen > 4) throw Failure("config", "the placeholder " + value + " is nested too deeply");
    if (starts_with(value, "env:")) {
      std::string name = value.substr(4);
      const char* got = name.empty() ? nullptr : std::getenv(name.c_str());
      if (name.empty() || got == nullptr) throw Failure("config", "environment variable " + (name.empty() ? value : name) + " is not set");
      value = got;
      continue;
    }
    value = value.substr(5);
  }
  return value;
}

bool looks_like_pem(const std::string& value) { return value.find("-----BEGIN ") != std::string::npos; }

std::string material(const std::string& raw, const fs::path& base, const std::string& what) {
  std::string value = expand_value(raw);
  if (looks_like_pem(value)) return value;
  fs::path path(value);
  if (path.is_relative()) path = base / path;
  path = path.lexically_normal();
  std::ifstream in(path, std::ios::binary);
  if (!in) throw Failure("config", what + " is neither a PEM nor a readable file (" + path.string() + ")");
  std::ostringstream buffer;
  buffer << in.rdbuf();
  return buffer.str();
}

bool absolute_http(const std::string& value) { return starts_with(value, "https://") || starts_with(value, "http://"); }

std::string require_absolute(const Json* value, const std::string& what) {
  if (!value || value->type != Json::Type::String || trim_copy(value->text).empty()) throw Failure("config", what + " is required");
  if (!absolute_http(value->text)) throw Failure("config", what + " must be an absolute http(s) URL, not " + value->text);
  return value->text;
}

std::string one_of(const Json* value, const std::vector<std::string>& allowed, const std::string& fallback, const std::string& what) {
  if (!value || value->type == Json::Type::Null || (value->type == Json::Type::String && value->text.empty())) return fallback;
  if (!value || value->type != Json::Type::String) {
    std::string shown = value && value->type == Json::Type::String ? value->text : json_dump(*value);
    throw Failure("config", what + " must be one of " + join_strings(allowed, ", ") + ", not " + shown);
  }
  for (const auto& item : allowed) {
    if (value->text == item) return value->text;
  }
  throw Failure("config", what + " must be one of " + join_strings(allowed, ", ") + ", not " + value->text);
}

bool bool_or(const Json& value, bool fallback) {
  if (value.type != Json::Type::Bool) return fallback;
  return value.b;
}

std::string uri_escape(const std::string& value) {
  static const char* hex = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : value) {
    if (std::isalnum(c) || std::string("-_.!~*'()").find(static_cast<char>(c)) != std::string::npos) out.push_back(static_cast<char>(c));
    else {
      out.push_back('%');
      out.push_back(hex[c >> 4]);
      out.push_back(hex[c & 15]);
    }
  }
  return out;
}

bool is_hex(char c) { return std::isxdigit(static_cast<unsigned char>(c)); }

bool bad_percent(const std::string& value) {
  for (size_t i = 0; i < value.size(); i++) {
    if (value[i] != '%') continue;
    if (i + 2 >= value.size() || !is_hex(value[i + 1]) || !is_hex(value[i + 2])) return true;
    i += 2;
  }
  return false;
}

std::string percent_decode(const std::string& value) {
  std::string out;
  for (size_t i = 0; i < value.size(); i++) {
    if (value[i] == '%' && i + 2 < value.size() && is_hex(value[i + 1]) && is_hex(value[i + 2])) {
      auto nyb = [](char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return c - 'A' + 10;
      };
      out.push_back(static_cast<char>((nyb(value[i + 1]) << 4) | nyb(value[i + 2])));
      i += 2;
    } else {
      out.push_back(value[i]);
    }
  }
  return out;
}

std::string uri_unescape(const std::string& value) {
  std::string text = value;
  for (char& c : text) {
    if (c == '+') c = ' ';
  }
  std::string encoded;
  for (size_t i = 0; i < value.size(); i++) {
    if (value[i] == '+') encoded += "%20";
    else encoded.push_back(value[i]);
  }
  if (bad_percent(encoded)) throw Failure("binding", "the query string is not validly percent-encoded");
  return percent_decode(encoded);
}

std::string query_unescape(const std::string& value) {
  std::string plus = value;
  for (char& c : plus) {
    if (c == '+') c = ' ';
  }
  std::string encoded;
  for (char c : value) {
    if (c == '+') encoded += "%20";
    else encoded.push_back(c);
  }
  if (bad_percent(encoded)) return plus;
  return percent_decode(encoded);
}

xmlNodePtr document_root(xmlNodePtr el) {
  while (el && el->parent && el->parent->type == XML_ELEMENT_NODE) el = el->parent;
  return el;
}

std::optional<std::chrono::system_clock::time_point> parse_instant(const std::string& value, const std::string& what) {
  if (value.empty()) return std::nullopt;
  auto bad = [&](const std::string& prefix) { throw Failure("validation", prefix + value); };
  if (value.size() < 20 || value[4] != '-' || value[7] != '-' || value[10] != 'T' || value[13] != ':' || value[16] != ':' || value.back() != 'Z') {
    bad(what + " is not a UTC dateTime: ");
  }
  for (int i : {0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18}) {
    if (!std::isdigit(static_cast<unsigned char>(value[static_cast<size_t>(i)]))) bad(what + " is not a UTC dateTime: ");
  }
  size_t frac_at = std::string::npos;
  if (value.size() > 20) {
    if (value[19] != '.') bad(what + " is not a UTC dateTime: ");
    frac_at = 20;
    if (frac_at + 1 >= value.size()) bad(what + " is not a UTC dateTime: ");
    for (size_t i = frac_at; i + 1 < value.size(); i++) {
      if (!std::isdigit(static_cast<unsigned char>(value[i]))) bad(what + " is not a UTC dateTime: ");
    }
  }
  std::tm tm {};
  tm.tm_year = std::stoi(value.substr(0, 4)) - 1900;
  tm.tm_mon = std::stoi(value.substr(5, 2)) - 1;
  tm.tm_mday = std::stoi(value.substr(8, 2));
  tm.tm_hour = std::stoi(value.substr(11, 2));
  tm.tm_min = std::stoi(value.substr(14, 2));
  tm.tm_sec = std::stoi(value.substr(17, 2));
  int millis = 0;
  if (frac_at != std::string::npos) {
    std::string digits = value.substr(frac_at, value.size() - frac_at - 1);
    if (digits.size() > 3) digits.resize(3);
    while (digits.size() < 3) digits.push_back('0');
    millis = std::stoi(digits);
  }
  time_t sec = timegm(&tm);
  if (sec == static_cast<time_t>(-1) && tm.tm_year < 70) bad(what + " is not a dateTime: ");
  return std::chrono::system_clock::from_time_t(sec) + std::chrono::milliseconds(millis);
}

void issuer_of(xmlNodePtr el, bool required, const std::string& expected, const std::string& what) {
  xmlNodePtr issuer = one_child(el, kNsSaml, "Issuer");
  if (!issuer) {
    if (required) throw Failure("validation", what + " has no Issuer");
    return;
  }
  std::string form = attr_of(issuer, "Format");
  if (!form.empty() && form != "urn:oasis:names:tc:SAML:2.0:nameid-format:entity") throw Failure("validation", what + "'s Issuer has the Format " + form);
  if (text_of(issuer) != expected) throw Failure("validation", what + " was issued by " + text_of(issuer) + ", not by " + expected);
}

struct Status {
  std::string code;
  std::string sub;
  std::string message;
};

Status status_of(xmlNodePtr response) {
  xmlNodePtr status = one_child(response, kNsSamlp, "Status");
  if (!status) throw Failure("validation", "the Response has no Status");
  xmlNodePtr top = one_child(status, kNsSamlp, "StatusCode");
  if (!top) throw Failure("validation", "the Response has no StatusCode");
  Status out;
  out.code = attr_of(top, "Value");
  xmlNodePtr sub = one_child(top, kNsSamlp, "StatusCode");
  if (sub && !attr_of(sub, "Value").empty()) out.sub = attr_of(sub, "Value");
  xmlNodePtr message = one_child(status, kNsSamlp, "StatusMessage");
  if (!text_of(message).empty()) out.message = text_of(message);
  return out;
}

std::string b64_fields(const std::string& value) {
  std::string compact;
  for (char c : value) {
    if (!std::isspace(static_cast<unsigned char>(c))) compact.push_back(c);
  }
  return compact;
}

// Every cryptographic failure is this one Failure; refusals of what the message asks
// for (an algorithm, a key type) name it, since they say nothing about the key.
[[noreturn]] void decrypt_failed() { throw Failure("decryption", xmlenc::kDecryptFailed); }

std::string random_key(size_t len) {
  std::string out(len, '\0');
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&out[0]), static_cast<int>(len)) != 1) decrypt_failed();
  return out;
}

std::string b64_or_fail(xmlNodePtr el) {
  try {
    return b64_decode(b64_fields(text_of(el)));
  } catch (...) {
    decrypt_failed();
  }
}

std::string cipher_value_of(xmlNodePtr parent) {
  xmlNodePtr data = one_child(parent, kNsXenc, "CipherData");
  xmlNodePtr value = data ? one_child(data, kNsXenc, "CipherValue") : nullptr;
  if (!value) throw Failure("decryption", "<" + node_local(parent) + "> has no CipherData/CipherValue");
  return b64_or_fail(value);
}

std::string rsa_transport(xmlNodePtr encrypted_key, xmlNodePtr method, const std::string& alg, EVP_PKEY* key, size_t key_len) {
  // The OAEP parameters this library accepts; xmlsec1 reads the same elements.
  xmlNodePtr digest_method = one_child(method, kNsDsig, "DigestMethod");
  if (digest_method) {
    std::string digest_alg = attr_of(digest_method, "Algorithm");
    if (digest_alg != "http://www.w3.org/2000/09/xmldsig#sha1" && digest_alg != kDigest256 && digest_alg != kDigest384 &&
        digest_alg != kDigest512)
      throw Failure("decryption", "the OAEP digest " + digest_alg + " is not supported");
  }
  if (alg == xmlenc::kRsaOaep11) {
    xmlNodePtr mgf_el = one_child(method, kNsXenc11, "MGF");
    if (mgf_el && !attr_of(mgf_el, "Algorithm").empty()) {
      std::string mgf_alg = attr_of(mgf_el, "Algorithm");
      if (mgf_alg != "http://www.w3.org/2009/xmlenc11#mgf1sha1" && mgf_alg != "http://www.w3.org/2009/xmlenc11#mgf1sha256" &&
          mgf_alg != "http://www.w3.org/2009/xmlenc11#mgf1sha384" && mgf_alg != "http://www.w3.org/2009/xmlenc11#mgf1sha512")
        throw Failure("decryption", "the OAEP mask generation function " + mgf_alg + " is not supported");
    }
  }
  if (xmlenc::key_kind(key) != "RSA") throw Failure("decryption", "the content key is wrapped with RSA-OAEP, and this service provider's decryption key is not RSA");
  cipher_value_of(encrypted_key);
  std::string cek;
  if (!crypto::is_standard(crypto::Family::XmlKeyTransport, alg)) decrypt_failed();
  // Any failure goes on with a random content key, so it fails at the content
  // cipher like every other failure, and a padding error is never its own.
  if (!xmlsec_std::decrypt_key(encrypted_key, key, alg, cek) || cek.size() != key_len) cek = random_key(key_len);
  return cek;
}

std::string mlkem_transport(xmlNodePtr encrypted_key, xmlNodePtr method, const std::string& alg, EVP_PKEY* key, const std::string& cipher_uri,
                            size_t key_len) {
  xmlNodePtr kdm = one_child(method, kNsXenc11, "KeyDerivationMethod");
  if (!kdm || attr_of(kdm, "Algorithm") != xmlenc::kHkdf) throw Failure("decryption", "an ML-KEM EncryptedKey must name the HKDF key derivation");
  xmlNodePtr params = one_child(kdm, xmlenc::kNsDsigMore, "HKDFParams");
  xmlNodePtr prf = params ? one_child(params, xmlenc::kNsDsigMore, "PRF") : nullptr;
  xmlNodePtr info = params ? one_child(params, xmlenc::kNsDsigMore, "Info") : nullptr;
  xmlNodePtr length = params ? one_child(params, xmlenc::kNsDsigMore, "KeyLength") : nullptr;
  if (!prf || !length) throw Failure("decryption", "the ML-KEM HKDFParams must carry PRF and KeyLength");
  if (trim_copy(text_of(length)) != std::to_string(key_len))
    throw Failure("decryption", "the HKDF KeyLength is " + trim_copy(text_of(length)) + "; " + cipher_uri + " needs " + std::to_string(key_len));
  std::string info_bytes = info ? b64_or_fail(info) : "";
  try {
    return xmlenc::mlkem_content_key(key, alg, cipher_value_of(encrypted_key), info_bytes, attr_of(prf, "Algorithm"), key_len);
  } catch (const xmlenc::Error& e) {
    throw Failure("decryption", e.what());
  }
}

std::string ecdh_transport(xmlNodePtr encrypted_key, const std::string& alg, EVP_PKEY* key, size_t key_len) {
  xmlNodePtr info = one_child(encrypted_key, kNsDsig, "KeyInfo");
  xmlNodePtr agreement = info ? one_child(info, kNsXenc, "AgreementMethod") : nullptr;
  if (!agreement || attr_of(agreement, "Algorithm") != xmlenc::kEcdhEs)
    throw Failure("decryption", "a key wrapped with " + alg + " must carry an ECDH-ES AgreementMethod");
  xmlNodePtr kdm = one_child(agreement, kNsXenc11, "KeyDerivationMethod");
  if (!kdm || attr_of(kdm, "Algorithm") != xmlenc::kConcatKdf) throw Failure("decryption", "the ECDH-ES agreement must use ConcatKDF");
  xmlNodePtr params = one_child(kdm, kNsXenc11, "ConcatKDFParams");
  xmlNodePtr digest = params ? one_child(params, kNsDsig, "DigestMethod") : nullptr;
  if (!params || !digest) throw Failure("decryption", "the ConcatKDF parameters are missing");
  xmlNodePtr originator = one_child(agreement, kNsXenc, "OriginatorKeyInfo");
  xmlNodePtr value = originator ? one_child(originator, kNsDsig, "KeyValue") : nullptr;
  xmlNodePtr ec = value ? one_child(value, xmlenc::kNsDsig11, "ECKeyValue") : nullptr;
  xmlNodePtr curve = ec ? one_child(ec, xmlenc::kNsDsig11, "NamedCurve") : nullptr;
  xmlNodePtr point = ec ? one_child(ec, xmlenc::kNsDsig11, "PublicKey") : nullptr;
  if (!curve || !point) throw Failure("decryption", "the ECDH-ES agreement carries no originator ECKeyValue");
  std::string oid = attr_of(curve, "URI");
  if (starts_with(oid, "urn:oid:")) oid = oid.substr(8);
  try {
    xmlenc::check_ecdh_es(key, oid, b64_or_fail(point), attr_of(params, "AlgorithmID"), attr_of(params, "PartyUInfo"),
                          attr_of(params, "PartyVInfo"), attr_of(digest, "Algorithm"));
  } catch (const xmlenc::Error& e) {
    throw Failure("decryption", e.what());
  }
  cipher_value_of(encrypted_key);
  if (!crypto::is_standard(crypto::Family::XmlKeyTransport, alg)) decrypt_failed();
  std::string cek;
  if (!xmlsec_std::decrypt_key(encrypted_key, key, alg, cek) || cek.size() != key_len) decrypt_failed();
  return cek;
}

std::string content_key(xmlNodePtr encrypted_key, EVP_PKEY* key, const std::string& cipher_uri, size_t key_len) {
  xmlNodePtr method = one_child(encrypted_key, kNsXenc, "EncryptionMethod");
  std::string alg = method ? attr_of(method, "Algorithm") : "";
  if (alg == xmlenc::kRsaOaepMgf1p || alg == xmlenc::kRsaOaep11) return rsa_transport(encrypted_key, method, alg, key, key_len);
  if (alg == xmlenc::kMlKem512 || alg == xmlenc::kMlKem768 || alg == xmlenc::kMlKem1024)
    return mlkem_transport(encrypted_key, method, alg, key, cipher_uri, key_len);
  if (alg == xmlenc::kKwAes256) return ecdh_transport(encrypted_key, alg, key, key_len);
  throw Failure("decryption", "the content key is protected with " + or_none(alg) +
                                  "; RSA-OAEP, ECDH-ES with kw-aes256, and ML-KEM-512/768/1024 are accepted");
}

std::vector<X509*> certs_of(const IdpInfo& idp) { return idp.cert_ptrs(); }

}  // namespace

std::string expand_placeholder(std::string value) { return expand_value(std::move(value)); }

std::string material_text(const std::string& raw, const std::string& base, const std::string& what) {
  std::filesystem::path root = base.empty() ? std::filesystem::current_path() : std::filesystem::path(base);
  return material(raw, root, what);
}

std::vector<X509*> IdpInfo::cert_ptrs() const {
  std::vector<X509*> out;
  for (const auto& cert : certs) out.push_back(cert.cert);
  return out;
}

std::string iso_at(std::chrono::system_clock::time_point when) {
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(when.time_since_epoch());
  time_t sec = static_cast<time_t>(ms.count() / 1000);
  int millis = static_cast<int>(ms.count() % 1000);
  if (millis < 0) {
    millis += 1000;
    sec -= 1;
  }
  std::tm tm {};
  gmtime_r(&sec, &tm);
  char buf[40];
  std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, millis);
  return buf;
}

std::string iso_now() { return iso_at(std::chrono::system_clock::now()); }

std::int64_t unix_ms(std::chrono::system_clock::time_point when) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(when.time_since_epoch()).count();
}

std::string new_id() {
  unsigned char buf[20];
  RAND_bytes(buf, sizeof buf);
  static const char* hex = "0123456789abcdef";
  std::string out = "_";
  for (unsigned char b : buf) {
    out.push_back(hex[b >> 4]);
    out.push_back(hex[b & 15]);
  }
  return out;
}

ResolvedConfig resolve_config(const Json& config, const std::string& base_dir) {
  if (config.type != Json::Type::Object) throw Failure("config", "the configuration must be an object");
  fs::path base = base_dir.empty() ? fs::current_path() : fs::path(base_dir);
  const Json* entity = config.find("entityId");
  if (!entity || entity->type != Json::Type::String || trim_copy(entity->text).empty()) throw Failure("config", "entityId is required");
  std::string acs = require_absolute(config.find("acsUrl"), "acsUrl");
  const Json* key_text = config.find("privateKey");
  const Json* cert_text = config.find("certificate");
  if (!key_text || key_text->type != Json::Type::String || !cert_text || cert_text->type != Json::Type::String) {
    throw Failure("config", "privateKey and certificate are required: every AuthnRequest is signed");
  }
  std::string key_pem = material(key_text->text, base, "privateKey");
  std::string cert_pem = material(cert_text->text, base, "certificate");
  OwnedKey signer = load_private_key(key_pem);
  OwnedCert certificate = load_certificate(cert_pem);
  std::shared_ptr<sigalg::Signer> xml_signer;
  try {
    xml_signer = std::make_shared<sigalg::Signer>(sigalg::Signer::FromPem(key_pem));
  } catch (const sigalg::KeyError& e) {
    throw Failure("config", std::string("privateKey cannot sign: ") + e.what());
  }
  if (xml_signer->xml_methods().empty()) {
    throw Failure("config", "privateKey is a " + xml_signer->kty() + (xml_signer->crv().empty() ? "" : " " + xml_signer->crv()) +
                                " key, which has no XML Signature method; use RSA (2048 bits or more), EC P-256/P-384/P-521, ML-DSA or SLH-DSA");
  }
  if (!same_public_key(signer.key, certificate.cert)) throw Failure("config", "the certificate is not for the private key");
  std::string method = xml_signer->default_xml_method();
  if (const Json* raw = config.find("signatureAlgorithm"); raw && raw->type != Json::Type::Null) {
    if (raw->type != Json::Type::String) throw Failure("config", "signatureAlgorithm must be a SignatureMethod URI or its name after '#'");
    method = "";
    for (const auto& uri : xml_signer->xml_methods()) {
      if (uri == raw->text || uri.substr(uri.find('#') + 1) == raw->text) method = uri;
    }
    if (method.empty()) {
      std::string offered;
      for (const auto& uri : xml_signer->xml_methods()) offered += (offered.empty() ? "" : ", ") + uri.substr(uri.find('#') + 1);
      throw Failure("config", "signatureAlgorithm " + raw->text + " does not fit privateKey, which signs " + offered);
    }
  }
  OwnedKey decryption_key;
  OwnedCert encryption_certificate;
  const Json* enc_key_text = config.find("encryptionKey");
  const Json* enc_cert_text = config.find("encryptionCertificate");
  bool has_enc_key = enc_key_text && enc_key_text->type != Json::Type::Null;
  bool has_enc_cert = enc_cert_text && enc_cert_text->type != Json::Type::Null;
  if (has_enc_key != has_enc_cert) throw Failure("config", "encryptionKey and encryptionCertificate go together");
  if (has_enc_key) {
    if (enc_key_text->type != Json::Type::String || enc_cert_text->type != Json::Type::String)
      throw Failure("config", "encryptionKey and encryptionCertificate must be strings");
    decryption_key = load_private_key(material(enc_key_text->text, base, "encryptionKey"));
    encryption_certificate = load_certificate(material(enc_cert_text->text, base, "encryptionCertificate"));
    try {
      xmlenc::check_decryption_key(decryption_key.key);
    } catch (const xmlenc::Error& e) {
      throw Failure("config", std::string("encryptionKey: ") + e.what());
    }
    if (!same_public_key(decryption_key.key, encryption_certificate.cert)) throw Failure("config", "encryptionCertificate is not for encryptionKey");
  } else if (xmlenc::key_kind(signer.key) == "RSA" || xmlenc::key_kind(signer.key) == "EC") {
    bool usable = true;
    try {
      xmlenc::check_decryption_key(signer.key);
    } catch (const xmlenc::Error&) {
      usable = false;
    }
    if (usable) decryption_key = load_private_key(key_pem);
  }
  const Json* idp_meta = config.find("idpMetadata");
  if (!idp_meta || idp_meta->type != Json::Type::String || trim_copy(idp_meta->text).empty()) throw Failure("config", "idpMetadata is required");
  std::string idp = expand_value(trim_copy(idp_meta->text));
  if (!absolute_http(idp) && !starts_with(idp, "<")) {
    fs::path path(idp);
    if (path.is_relative()) path = base / path;
    idp = path.lexically_normal().string();
  }
  double skew = 60;
  if (const Json* raw = config.find("clockSkewSeconds"); raw && raw->type != Json::Type::Null) {
    if (raw->type != Json::Type::Number || raw->num < 0 || raw->num > 600) throw Failure("config", "clockSkewSeconds must be a number from 0 to 600");
    skew = raw->num;
  }
  if (const Json* raw = config.find("signals")) {
    if (raw->type != Json::Type::Bool) throw Failure("config", "signals must be true or false");
  }
  ResolvedConfig out;
  out.entity_id = entity->text;
  out.acs_url = acs;
  out.private_key_pem = private_key_to_pem(signer.key);
  out.certificate_pem = certificate_to_pem(certificate.cert);
  out.private_key = std::move(signer);
  out.certificate = std::move(certificate);
  out.signer = std::move(xml_signer);
  out.signature_method = method;
  out.decryption_key = std::move(decryption_key);
  if (encryption_certificate.cert) out.encryption_certificate_pem = certificate_to_pem(encryption_certificate.cert);
  out.encryption_certificate = std::move(encryption_certificate);
  if (const Json* raw = config.find("allowCbcEncryption"); raw && raw->type != Json::Type::Null) {
    if (raw->type != Json::Type::Bool) throw Failure("config", "allowCbcEncryption must be true or false");
    out.allow_cbc = raw->b;
  }
  out.idp_metadata = idp;
  out.clock_skew_ms = static_cast<std::int64_t>(static_cast<int>(skew)) * 1000;
  if (const Json* raw = config.find("wantAssertionsSigned"); raw && raw->type != Json::Type::Null) out.want_assertions_signed = bool_or(*raw, true);
  if (const Json* raw = config.find("wantAssertionsEncrypted"); raw && raw->type != Json::Type::Null) out.want_assertions_encrypted = bool_or(*raw, false);
  if (out.want_assertions_encrypted && !out.decryption_key.key)
    throw Failure("config", "wantAssertionsEncrypted needs a decryption key: privateKey is " + out.signer->kty() +
                                ", which cannot decrypt; set encryptionKey and encryptionCertificate (RSA, EC or ML-KEM)");
  if (const Json* raw = config.find("allowUnsolicited"); raw && raw->type != Json::Type::Null) out.allow_unsolicited = bool_or(*raw, false);
  out.request_binding = one_of(config.find("requestBinding"), {"redirect", "post"}, "redirect", "requestBinding");
  out.response_binding = one_of(config.find("responseBinding"), {"post", "redirect", "artifact"}, "post", "responseBinding");
  if (const Json* raw = config.find("signals"); raw && raw->type == Json::Type::Bool && !raw->b) {
    out.signals_present = true;
    out.signals_value = false;
  }
  if (const Json* raw = config.find("idpCa"); raw && raw->type == Json::Type::String && !raw->text.empty()) out.idp_ca = material(raw->text, base, "idpCa");
  if (const Json* raw = config.find("idpEntityId"); raw && raw->type == Json::Type::String && !raw->text.empty()) out.idp_entity_id = raw->text;
  if (const Json* raw = config.find("nameIdFormat"); raw && raw->type == Json::Type::String && !raw->text.empty()) out.name_id_format = raw->text;
  fill_pep_and_ssf(out, config, base.string());
  return out;
}

ResolvedConfig read_config_file(const std::string& path, const std::map<std::string, std::string>& overrides) {
  std::ifstream in(path, std::ios::binary);
  if (!in) throw Failure("config", path + " cannot be read as JSON: cannot open");
  std::ostringstream buffer;
  buffer << in.rdbuf();
  Json parsed;
  try {
    parsed = parse_json(buffer.str());
  } catch (const Failure& failure) {
    throw Failure("config", path + " cannot be read as JSON: " + failure.what());
  }
  if (parsed.type != Json::Type::Object) throw Failure("config", "the configuration must be an object");
  for (const auto& item : overrides) {
    Json value;
    value.type = Json::Type::String;
    value.text = item.second;
    bool found = false;
    for (auto& field : parsed.fields) {
      if (field.first == item.first) {
        field.second = value;
        found = true;
        break;
      }
    }
    if (!found) parsed.fields.emplace_back(item.first, value);
  }
  fs::path abs = fs::absolute(path);
  return resolve_config(parsed, abs.parent_path().string());
}

IdpInfo read_idp_metadata(const std::string& xml, const std::string& wanted) {
  XmlDoc doc = parse_xml(xml, "the identity provider metadata");
  xmlNodePtr root = doc.root();
  xmlNodePtr entity = nullptr;
  if (same_element(root, kNsMd, "EntityDescriptor")) entity = root;
  else if (same_element(root, kNsMd, "EntitiesDescriptor")) {
    std::vector<xmlNodePtr> all;
    for (xmlNodePtr item : descendant_elements(root, kNsMd, "EntityDescriptor")) {
      if (!descendant_elements(item, kNsMd, "IDPSSODescriptor").empty()) all.push_back(item);
    }
    if (!wanted.empty()) {
      for (xmlNodePtr item : all) {
        if (attr_of(item, "entityID") == wanted) {
          entity = item;
          break;
        }
      }
    } else if (all.size() == 1) entity = all[0];
    if (!entity) {
      if (!wanted.empty()) throw Failure("metadata", "the metadata aggregate has no identity provider " + wanted);
      throw Failure("metadata", "the metadata aggregate holds " + std::to_string(all.size()) + " identity providers; name one with idpEntityId");
    }
  } else {
    throw Failure("metadata", "the identity provider metadata is not an EntityDescriptor");
  }
  std::string identifier = attr_of(entity, "entityID");
  if (identifier.empty()) throw Failure("metadata", "the identity provider metadata has no entityID");
  if (!wanted.empty() && identifier != wanted) throw Failure("metadata", "the metadata describes " + identifier + ", not " + wanted);
  auto roles = child_elements(entity, kNsMd, "IDPSSODescriptor");
  if (roles.empty()) throw Failure("metadata", identifier + "'s metadata has no IDPSSODescriptor");
  xmlNodePtr role = roles[0];
  IdpInfo info;
  info.entity_id = identifier;
  for (xmlNodePtr item : child_elements(role, kNsMd, "SingleSignOnService")) {
    std::string location = attr_of(item, "Location");
    if (location.empty()) continue;
    std::string binding = attr_of(item, "Binding");
    if (binding == kBindingRedirect && info.sso_redirect.empty()) info.sso_redirect = location;
    if (binding == kBindingPost && info.sso_post.empty()) info.sso_post = location;
  }
  for (xmlNodePtr ars : child_elements(role, kNsMd, "ArtifactResolutionService")) {
    std::string location = attr_of(ars, "Location");
    if (attr_of(ars, "Binding") == kBindingSoap && !location.empty()) {
      int index = std::atoi(attr_of(ars, "index").c_str());
      if (!info.artifact.count(index)) {
        info.artifact[index] = location;
        if (info.first_ars.empty()) info.first_ars = location;
      }
    }
  }
  for (xmlNodePtr descriptor : child_elements(role, kNsMd, "KeyDescriptor")) {
    std::string use = attr_of(descriptor, "use");
    if (!use.empty() && use != "signing") continue;
    for (xmlNodePtr data : descendant_elements(descriptor, kNsDsig, "X509Data")) {
      auto first = child_elements(data, kNsDsig, "X509Certificate");
      if (first.empty()) continue;
      try {
        info.certs.push_back(load_certificate(to_pem_cert(text_of(first[0]))));
      } catch (...) {
        throw Failure("metadata", "a signing certificate in the identity provider's metadata cannot be read");
      }
    }
  }
  if (info.certs.empty()) throw Failure("metadata", identifier + "'s metadata names no signing certificate");
  if (info.sso_redirect.empty() && info.sso_post.empty()) throw Failure("metadata", identifier + "'s metadata has no HTTP-Redirect or HTTP-POST SingleSignOnService");
  info.want_authn_requests_signed = attr_of(role, "WantAuthnRequestsSigned") == "true";
  return info;
}

std::string write_sp_metadata(const ResolvedConfig& cfg) {
  auto key_info = [](X509* cert) {
    return "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>" + pem_body(certificate_to_pem(cert)) + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo>";
  };
  std::string signing = "    <md:KeyDescriptor use=\"signing\">\n      " + key_info(cfg.certificate.cert) + "\n    </md:KeyDescriptor>";
  // The encryption certificate, by the decryption key's type: RSA and ML-KEM are published.
  // An EC one is not: iya-sts refuses SP metadata with an EC encryption key (rcbj/iya-sts#2710);
  // its operator sets samlEncryptionCertificate instead, and ECDH-ES then works.
  std::string encryption;
  std::string kind = xmlenc::key_kind(cfg.decryption_key.key);
  if (cfg.decryption_key.key && kind != "EC") {
    X509* cert = cfg.encryption_certificate.cert ? cfg.encryption_certificate.cert : cfg.certificate.cert;
    std::string methods;
    // XML Encryption algorithm identifiers, written into metadata, never fetched.
    for (const auto& uri : xmlenc::content_ciphers(cfg.allow_cbc)) methods += "\n      <md:EncryptionMethod Algorithm=\"" + uri + "\"/>";
    for (const auto& uri : xmlenc::key_management_for(cfg.decryption_key.key)) methods += "\n      <md:EncryptionMethod Algorithm=\"" + uri + "\"/>";
    encryption = "\n    <md:KeyDescriptor use=\"encryption\">\n      " + key_info(cert) + methods + "\n    </md:KeyDescriptor>";
  }
  std::string name_id;
  if (!cfg.name_id_format.empty()) name_id = "\n    <md:NameIDFormat>" + escape_xml(cfg.name_id_format) + "</md:NameIDFormat>";
  std::string want = cfg.want_assertions_signed ? "true" : "false";
  std::string acs = escape_xml(cfg.acs_url);
  return std::string("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n") + "<md:EntityDescriptor xmlns:md=\"" + kNsMd + "\" xmlns:ds=\"" + kNsDsig + "\" entityID=\"" +
         escape_xml(cfg.entity_id) + "\">\n  <md:SPSSODescriptor protocolSupportEnumeration=\"" + kNsSamlp + "\" AuthnRequestsSigned=\"true\" WantAssertionsSigned=\"" + want +
         "\">\n" + signing + encryption + name_id + "\n    <md:AssertionConsumerService Binding=\"" + kBindingPost + "\" Location=\"" + acs +
         "\" index=\"0\" isDefault=\"true\"/>\n    <md:AssertionConsumerService Binding=\"" + kBindingRedirect + "\" Location=\"" + acs +
         "\" index=\"1\"/>\n    <md:AssertionConsumerService Binding=\"" + kBindingArtifact + "\" Location=\"" + acs + "\" index=\"2\"/>\n  </md:SPSSODescriptor>\n</md:EntityDescriptor>\n";
}

ReplayCache::ReplayCache(int max_entries) : max_(max_entries > 0 ? max_entries : 10000) {}

void ReplayCache::check_and_record(const std::string& assertion_id, std::int64_t expires_ms) {
  std::int64_t now = unix_ms(std::chrono::system_clock::now());
  std::string slot = tokencache::SlotKey(&key_, "saml-replay", assertion_id);
  std::lock_guard<std::mutex> lock(mu_);
  auto found = entries_.find(slot);
  if (found != entries_.end() && found->second > now) throw Failure("replay", "the assertion " + assertion_id.substr(assertion_id.find(' ') + 1) + " has been accepted before");
  if (static_cast<int>(entries_.size()) >= max_) {
    for (auto it = entries_.begin(); it != entries_.end();) {
      if (it->second <= now) it = entries_.erase(it);
      else ++it;
    }
    if (static_cast<int>(entries_.size()) >= max_) throw Failure("replay", "the replay cache holds " + std::to_string(max_) + " live assertions and cannot record another");
  }
  entries_[slot] = expires_ms;
}

std::string node_local(xmlNodePtr node) {
  if (!node || !node->name) return "";
  return reinterpret_cast<const char*>(node->name);
}

std::string decrypt_element(xmlNodePtr encrypted, EVP_PKEY* key, bool allow_cbc) {
  xmlNodePtr data = one_child(encrypted, kNsXenc, "EncryptedData");
  if (!data) throw Failure("decryption", "<" + node_local(encrypted) + "> has no EncryptedData");
  xmlNodePtr method = one_child(data, kNsXenc, "EncryptionMethod");
  std::string alg = method ? attr_of(method, "Algorithm") : "";
  const xmlenc::Cipher* cipher = xmlenc::content_cipher(alg);
  if (!cipher) throw Failure("decryption", "the content is encrypted with " + or_none(alg) + ", which is not supported");
  if (!cipher->gcm && !allow_cbc)
    throw Failure("decryption", "the content is encrypted with " + alg + " (AES-CBC, unauthenticated); set allowCbcEncryption to accept it");
  auto keys = descendant_elements(encrypted, kNsXenc, "EncryptedKey");
  if (keys.empty()) throw Failure("decryption", "<" + node_local(encrypted) + "> carries no EncryptedKey");
  if (!key) throw Failure("decryption", "the assertion is encrypted, and this service provider has no decryption key");
  std::string cek = content_key(keys[0], key, alg, cipher->key_len);
  cipher_value_of(data);
  std::string plain;
  if (!crypto::is_standard(crypto::Family::XmlContent, alg) || !xmlsec_std::decrypt_content(data, cek, alg, plain)) decrypt_failed();
  // AES-CBC has no tag: a wrong key passes the padding check one time in sixteen. The
  // result must be an element, and is refused with the same error when it is not, so
  // the error never tells padding from parsing.
  try {
    XmlDoc check = parse_xml(plain, "the decrypted element");
    if (!check.root()) decrypt_failed();
  } catch (const Failure&) {
    decrypt_failed();
  }
  return plain;
}

}  // namespace iya::saml
