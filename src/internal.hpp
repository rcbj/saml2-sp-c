// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#pragma once

#include "token_cache.hpp"
#include "iya/saml.hpp"
#include "sigalg.hpp"
#include "signer.hpp"

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <libxml/tree.h>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace iya::saml {

// XML namespace names and algorithm identifiers. They are compared and written
// into documents, never fetched; the W3C fixed the http:// ones, and an
// https:// spelling would be a different name that no peer recognises.
constexpr const char* kNsSamlp = "urn:oasis:names:tc:SAML:2.0:protocol";
constexpr const char* kNsSaml = "urn:oasis:names:tc:SAML:2.0:assertion";
constexpr const char* kNsMd = "urn:oasis:names:tc:SAML:2.0:metadata";
constexpr const char* kNsDsig = "http://www.w3.org/2000/09/xmldsig#";
constexpr const char* kNsXenc = "http://www.w3.org/2001/04/xmlenc#";
constexpr const char* kNsXenc11 = "http://www.w3.org/2009/xmlenc11#";
constexpr const char* kNsSoap = "http://schemas.xmlsoap.org/soap/envelope/";

constexpr const char* kBindingRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
constexpr const char* kBindingPost = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
constexpr const char* kBindingArtifact = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact";
constexpr const char* kBindingSoap = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP";
constexpr const char* kStatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success";
constexpr const char* kBearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

constexpr const char* kExcC14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
constexpr const char* kExcC14NComments = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
constexpr const char* kC14N10 = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
constexpr const char* kC14N10Comments = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
constexpr const char* kEnveloped = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
constexpr const char* kRsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
constexpr const char* kRsaSha384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
constexpr const char* kRsaSha512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
constexpr const char* kDigest256 = "http://www.w3.org/2001/04/xmlenc#sha256";
constexpr const char* kDigest384 = "http://www.w3.org/2001/04/xmldsig-more#sha384";
constexpr const char* kDigest512 = "http://www.w3.org/2001/04/xmlenc#sha512";
constexpr const char* kPollMethod = "urn:ietf:rfc:8936";
constexpr const char* kDefaultSubject = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier";
constexpr const char* kEmailNameId = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";

struct Json {
  enum class Type { Null, Bool, Number, String, Array, Object };
  Type type = Type::Null;
  bool b = false;
  double num = 0;
  std::string text;
  std::vector<Json> items;
  std::vector<std::pair<std::string, Json>> fields;

  const Json* find(const std::string& key) const;
  bool has(const std::string& key) const;
  std::string str_or(const std::string& key) const;
};

Json parse_json(const std::string& text);
// parse_json for a JOSE header or claim set: a member named twice is refused.
Json parse_jose_json(const std::string& text);
std::string json_dump(const Json& value);

struct OwnedKey {
  EVP_PKEY* key = nullptr;
  OwnedKey() = default;
  explicit OwnedKey(EVP_PKEY* k) : key(k) {}
  ~OwnedKey() { EVP_PKEY_free(key); }
  OwnedKey(const OwnedKey&) = delete;
  OwnedKey& operator=(const OwnedKey&) = delete;
  OwnedKey(OwnedKey&& other) noexcept : key(other.key) { other.key = nullptr; }
  OwnedKey& operator=(OwnedKey&& other) noexcept {
    if (this != &other) {
      EVP_PKEY_free(key);
      key = other.key;
      other.key = nullptr;
    }
    return *this;
  }
};

struct OwnedCert {
  X509* cert = nullptr;
  OwnedCert() = default;
  explicit OwnedCert(X509* c) : cert(c) {}
  ~OwnedCert() { X509_free(cert); }
  OwnedCert(const OwnedCert&) = delete;
  OwnedCert& operator=(const OwnedCert&) = delete;
  OwnedCert(OwnedCert&& other) noexcept : cert(other.cert) { other.cert = nullptr; }
  OwnedCert& operator=(OwnedCert&& other) noexcept {
    if (this != &other) {
      X509_free(cert);
      cert = other.cert;
      other.cert = nullptr;
    }
    return *this;
  }
};

OwnedKey load_private_key(const std::string& pem);
OwnedCert load_certificate(const std::string& pem);
std::string certificate_to_pem(X509* cert);
std::string private_key_to_pem(EVP_PKEY* key);
std::string certificate_der_b64(X509* cert);
// The certificate's SubjectPublicKeyInfo is the key's public half.
bool same_public_key(EVP_PKEY* key, X509* cert);
std::string fingerprint_sha256(X509* cert);
std::string valid_to_text(X509* cert);
// organization and san_uri are left out when empty.
KeyPair make_key_pair(const std::string& common_name, int days, int bits, const std::string& organization = "",
                      const std::string& san_uri = "");
// type is one of key_types(); bits is for RSA (2048 or more). An ML-KEM key's
// certificate is issued by issuer_key / issuer_cert (an ML-KEM key cannot sign).
KeyPair make_typed_key_pair(const std::string& type, const std::string& common_name, int days, int bits, const std::string& organization,
                            const std::string& san_uri, EVP_PKEY* issuer_key, X509* issuer_cert);

std::string b64_encode(const unsigned char* data, size_t len);
std::string b64_encode(const std::string& data);
std::string b64_decode(const std::string& in);
std::string b64url_encode(const unsigned char* data, size_t len);
std::string b64url_encode(const std::string& data);
std::string b64url_decode(const std::string& in, const std::string& what);
std::string sha256_raw(const std::string& data);
std::string sha1_raw(const std::string& data);
std::string rsa_sign_pkcs1(EVP_PKEY* key, const std::string& data, const EVP_MD* md);
std::string deflate_raw(const std::string& data);
std::string inflate_raw(const std::string& data);

struct HttpResult {
  int status = 0;
  std::string content_type;
  std::string body;
};

struct TlsOpt {
  std::string ca;
  std::string cert;
  std::string key;
};

HttpResult http_send(const std::string& url, const std::string& method, const std::vector<std::pair<std::string, std::string>>& headers,
                     const std::string& body, const TlsOpt* tls, const std::string& code);

struct XmlDoc {
  xmlDocPtr doc = nullptr;
  explicit XmlDoc(xmlDocPtr d = nullptr) : doc(d) {}
  ~XmlDoc() {
    if (doc) xmlFreeDoc(doc);
  }
  XmlDoc(const XmlDoc&) = delete;
  XmlDoc& operator=(const XmlDoc&) = delete;
  XmlDoc(XmlDoc&& other) noexcept : doc(other.doc) { other.doc = nullptr; }
  XmlDoc& operator=(XmlDoc&& other) noexcept {
    if (this != &other) {
      if (doc) xmlFreeDoc(doc);
      doc = other.doc;
      other.doc = nullptr;
    }
    return *this;
  }
  xmlNodePtr root() const { return doc ? xmlDocGetRootElement(doc) : nullptr; }
};

XmlDoc parse_xml(const std::string& text, const std::string& what);
std::string serialize_xml(xmlNodePtr node);
// An enveloped signature on the element whose ID is element_id: exclusive C14N, the
// digest xml_digest_for(method) names, the SignatureValue from signer.sign_xml.
std::string sign_enveloped(const std::string& xml, const std::string& element_id, const sigalg::Signer& signer, const std::string& method, X509* cert);
// The node canonicalized with algorithm (a C14N URI), no InclusiveNamespaces.
std::string canonical_xml(xmlNodePtr node, const std::string& algorithm);
std::string verify_signed(xmlNodePtr element, const std::vector<X509*>& certs, const std::string& what);
void assert_unique_ids(xmlNodePtr root);
bool same_element(xmlNodePtr el, const char* ns, const char* local);
std::vector<xmlNodePtr> child_elements(xmlNodePtr el, const char* ns, const char* local);
xmlNodePtr one_child(xmlNodePtr el, const char* ns, const char* local);
std::vector<xmlNodePtr> descendant_elements(xmlNodePtr el, const char* ns, const char* local);
std::string text_of(xmlNodePtr el);
std::string iter_text(xmlNodePtr el);
std::string attr_of(xmlNodePtr el, const char* name);
bool has_attr(xmlNodePtr el, const char* name);
std::string escape_xml(const std::string& value);
xmlNodePtr element_by_id(xmlNodePtr root, const std::string& id);
std::string pem_body(const std::string& pem);
std::string to_pem_cert(const std::string& b64);

struct ResolvedConfig {
  std::string entity_id;
  std::string acs_url;
  OwnedKey private_key;
  std::string private_key_pem;
  OwnedCert certificate;
  std::string certificate_pem;
  // privateKey as a signer, and the SignatureMethod URI every request is signed with.
  std::shared_ptr<sigalg::Signer> signer;
  std::string signature_method;
  // The key encrypted assertions are opened with: encryptionKey, else privateKey when
  // it is RSA or EC; null when there is none. encryption_certificate is the one SP
  // metadata publishes for it (null when it is the signing certificate).
  OwnedKey decryption_key;
  OwnedCert encryption_certificate;
  std::string encryption_certificate_pem;
  bool allow_cbc = false;
  std::string idp_metadata;
  std::string request_binding = "redirect";
  std::string response_binding = "post";
  std::int64_t clock_skew_ms = 60000;
  bool want_assertions_signed = true;
  bool want_assertions_encrypted = false;
  bool allow_unsolicited = false;
  bool signals_present = false;
  bool signals_value = true;
  std::string idp_ca;
  std::string idp_entity_id;
  std::string name_id_format;
  bool has_pep = false;
  Json pep_section;
#if IYA_SAML_PEP
  std::shared_ptr<iya::pep::Pep> pep;
#endif
  std::string ssf_client_certificate;
  std::string ssf_client_key;
  bool add_subjects = true;
};

struct IdpInfo {
  std::string entity_id;
  std::string sso_redirect;
  std::string sso_post;
  std::map<int, std::string> artifact;
  std::string first_ars;
  std::vector<OwnedCert> certs;
  bool want_authn_requests_signed = false;
  std::vector<X509*> cert_ptrs() const;
};

ResolvedConfig resolve_config(const Json& config, const std::string& base_dir);
ResolvedConfig read_config_file(const std::string& path, const std::map<std::string, std::string>& overrides);
IdpInfo read_idp_metadata(const std::string& xml, const std::string& entity_id);
std::string write_sp_metadata(const ResolvedConfig& cfg);
std::string new_id();
std::string iso_now();
std::string iso_at(std::chrono::system_clock::time_point when);
std::int64_t unix_ms(std::chrono::system_clock::time_point when);

// Assertions already accepted, kept as HMAC-SHA-256 of the issuer and id
// under a random key made with the cache (docs/token-cache.md).
class ReplayCache {
 public:
  explicit ReplayCache(int max_entries = 10000);
  void check_and_record(const std::string& assertion_id, std::int64_t expires_ms);

 private:
  std::mutex mu_;
  tokencache::SecretKey key_ = tokencache::SecretKey::Random();
  std::map<std::string, std::int64_t> entries_;
  int max_;
};

struct Received {
  std::string xml;
  xmlNodePtr response = nullptr;
  std::string binding;
  std::optional<std::string> relay_state;
  bool authenticated_by_binding = false;
};

SamlLogin validate_response(const Received& received, ResolvedConfig& cfg, const IdpInfo& idp, ReplayCache& replay,
                            const std::vector<std::string>& request_ids);

std::string node_local(xmlNodePtr node);
// Decrypts an EncryptedAssertion / EncryptedID / EncryptedAttribute with the SP's
// decryption key (nullptr: none). AES-CBC only with allow_cbc.
std::string decrypt_element(xmlNodePtr encrypted, EVP_PKEY* key, bool allow_cbc);

struct RedirectMessage {
  std::string xml;
  std::optional<std::string> relay_state;
  bool signed_ok = false;
};

std::string redirect_query(const std::string& param, const std::string& xml, const std::optional<std::string>& relay, const sigalg::Signer& signer, const std::string& method);
RedirectMessage read_redirect(const std::string& raw_query, const std::string& param, const std::vector<X509*>& certs);
std::string read_post(const std::string& value, const std::string& param);
std::string post_form_html(const std::string& action, const std::vector<std::pair<std::string, std::string>>& fields, const std::string& nonce,
                           const std::string& title);
std::map<std::string, std::string> query_map(const std::string& raw);

struct ArtifactParsed {
  int endpoint_index = 0;
  std::string source_id;
};

std::string resolve_artifact(const std::string& artifact, const ResolvedConfig& cfg, const IdpInfo& idp, xmlNodePtr& response_out, std::string& xml_out);

struct ArtifactResolveView {
  std::string id;
  std::string artifact;
  bool signature_ok = false;
};
ArtifactResolveView read_artifact_resolve(const std::string& xml, const std::string& cert_pem);

SessionRecord tracked_from(const std::string& local_id, const SamlLogin& login, const std::string& subject_attribute,
                           std::optional<std::chrono::system_clock::time_point> expires);

struct SpImpl;

std::string expand_placeholder(std::string value);
std::string material_text(const std::string& raw, const std::string& base, const std::string& what);
void fill_pep_and_ssf(ResolvedConfig& out, const Json& config, const std::string& base);
void attach_pep(SpImpl& sp);
#if IYA_SAML_PEP
iya::pep::J to_pep_j(const Json& value);
Json pep_status_json(const iya::pep::Pep* pep, bool configured, const std::string& load_error);
#endif
// The PEP's status for a host's page: {} when nothing is configured, and only
// running false and lastError when the service provider did not load.
Json pep_status_of(const ServiceProvider* sp, bool configured, const std::string& load_error);
// The refusal of a pep section in a build without the embedded PEP.
extern const char* const kNoPepBuild;
std::string display_name(const SamlLogin& login);

std::map<std::string, std::string> subject_of(const Json& sub_id, const std::string& issuer);
std::string verify_compact_jws(const std::string& token, const std::vector<Json>& keys, Json& header_out, Json& payload_out);

const std::vector<std::pair<const char*, const char*>>& event_table();
std::vector<std::string> events_with_prefix(const char* prefix);
std::vector<std::string> default_events_requested();
std::vector<std::string> default_ending_events();

struct SpImpl {
  ResolvedConfig config;
  IdpInfo idp;
  ReplayCache replay;
  bool loaded = false;
  void refresh();
  const IdpInfo& require_idp() const;
};

struct SubjectCall {
  bool add = true;
  std::string format;
  std::string value;
};

struct Flight {
  std::mutex mu;
  std::condition_variable cv;
  bool done = false;
  bool result = false;
  std::exception_ptr err;
};

struct ReceiverImpl {
  std::string transmitter;
  std::function<void(const std::vector<std::string>&, SignalEvent&)> on_end;
  TlsOpt tls;
  bool has_tls = false;
  std::vector<std::string> events_requested;
  std::map<std::string, bool> end_on;
  SessionIndex index;
  std::string subject_attribute;
  std::string description;
  int poll_interval_ms = 5000;
  int max_events = 50;
  std::function<void(const std::string& level, const std::string& message)> log;
  bool add_subjects = true;
#if IYA_SAML_PEP
  // Set only when the PEP wants policy events (local, or a central permit cache).
  std::shared_ptr<iya::pep::Pep> pep;
#endif
  // Held across a track or untrack: the index change, the decision whether the
  // person's last session ended, and queueing the Add/Remove Subject call are
  // one step, so the calls are queued in the order the decisions were made. A
  // track and an untrack of the same person on two threads used to interleave
  // between the decision and the queueing and leave the transmitter's last
  // word on that person as Remove while a session was still tracked.
  std::mutex subjects_mu;
  std::vector<SubjectCall> subject_calls;
  std::optional<std::string> subject_error;
#if IYA_SAML_PEP
  std::optional<iya::pep::EventStream> pep_carried;
#endif

  mutable std::mutex mu;
  Json config;
  Json stream;
  std::vector<Json> keys;
  std::chrono::steady_clock::time_point keys_at{};
  std::vector<std::string> ack;
  std::map<std::string, Json> errs;
  std::map<std::string, std::vector<std::function<void(SignalEvent&)>>> handlers;

  std::mutex sched;
  std::condition_variable cv;
  bool running = false;
  // start() does its network calls outside sched. starting is set for that
  // time, and stop() bumps epoch and waits for starting to clear, so a stop
  // during a start wins: the start sees the epoch moved and does not run.
  bool starting = false;
  std::uint64_t epoch = 0;
  int inflight = 0;
  int next_delay_ms = 5000;
  std::shared_ptr<Flight> flight;
  std::thread worker;
  bool worker_started = false;

  void start();
  void stop();
  bool poll_once();
  void cycle();
  std::string stream_id() const;
};

std::string lower_copy(std::string value);
std::string trim_copy(const std::string& value);
bool starts_with(const std::string& value, const std::string& prefix);
bool ends_with(const std::string& value, const std::string& suffix);
std::string join_strings(const std::vector<std::string>& parts, const std::string& sep);

}  // namespace iya::saml
