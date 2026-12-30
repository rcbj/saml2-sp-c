// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#pragma once

#include "iya/saml_build.h"

// Without the embedded PEP (-DIYA_SAML_PEP=OFF) the PEP members below are left
// out, and a configuration with a pep section is refused at load.
#if IYA_SAML_PEP
#include "iya/pep.hpp"
#endif

#include <chrono>
#include <cstdint>
#include <functional>
#include <iosfwd>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace iya::saml {

// Protocol failures. what() is the message. C wrappers log it once.
class Failure : public std::runtime_error {
 public:
  std::string kind;
  std::string status_code;
  std::string status_subcode;
  std::string status_message;

  Failure(std::string kind, std::string message);
  static Failure status_error(std::string message, std::string code, std::string sub, std::string text);
};

struct LoginOptions {
  std::optional<std::string> relay_state;
  bool force_authn = false;
  bool passive = false;
  std::optional<std::string> subject_hint;
  std::optional<std::string> subject_hint_format;
  std::string request_binding;
  std::string response_binding;
  std::string nonce;
};

struct LoginRequest {
  std::string id;
  std::string binding;
  std::string response_binding;
  std::string url;
  std::string xml;
  std::string html;
  std::map<std::string, std::string> fields;
};

struct SamlLogin {
  std::string name_id;
  std::string name_id_format;
  std::string name_qualifier;
  std::string sp_name_qualifier;
  std::string session_index;
  std::optional<std::chrono::system_clock::time_point> session_not_on_or_after;
  std::chrono::system_clock::time_point authn_instant{};
  std::string authn_context_class_ref;
  std::map<std::string, std::vector<std::string>> attributes;
  std::map<std::string, std::string> attribute_friendly_names;
  std::string issuer;
  std::optional<std::string> in_response_to;
  std::optional<std::string> relay_state;
  std::string binding;
  bool encrypted = false;
  std::string response_id;
  std::string assertion_id;

  // The first non-empty username-shaped attribute, or empty.
  std::string username() const;
};

// A local sign-in the Shared Signals receiver can end, and decide_session can see.
struct SessionRecord {
  std::string local_id;
  std::string person;
  std::string email;
  std::string idp_session;
  std::optional<std::chrono::system_clock::time_point> expires;
};

// What the receiver knows of the application's sign-ins (docs/token-cache.md):
// each row is sealed (AES-256-GCM) under a random key made with the index and
// held only in memory, and looked up by HMAC-SHA-256 of its id, person, email
// and IdP session, never by the values themselves. A row older than the
// absolute lifetime (default 30 days) or idle for the idle timeout (off by
// default) is gone at the next read; 0 turns either off.
class SessionIndex {
 public:
  explicit SessionIndex(int max_entries = 100000);
  ~SessionIndex();
  SessionIndex(const SessionIndex&) = delete;
  SessionIndex& operator=(const SessionIndex&) = delete;
  void add(SessionRecord record);
  void remove(const std::string& local_id);
  // False when the id is missing, past its expiry, or past a lifetime. Does
  // not drop the row. A true answer counts as use (written at most once a
  // minute).
  bool contains(const std::string& local_id) const;
  // The row, then dropped, including one that has already expired.
  std::optional<SessionRecord> take(const std::string& local_id);
  std::vector<std::string> by_person(const std::string& person) const;
  std::vector<std::string> by_email(const std::string& email) const;
  std::vector<std::string> by_idp_session(const std::string& idp_session) const;
  // Every session of the people (or, without a person, the email addresses)
  // the rows of this IdP session belong to, those rows included.
  std::vector<std::string> by_account_of_idp_session(const std::string& idp_session) const;
  // Those of local_ids whose session began at or before cut_ms (Unix
  // milliseconds); one with no known start time counts as covered.
  std::vector<std::string> created_at_or_before(const std::vector<std::string>& local_ids, std::int64_t cut_ms) const;
  // Idle timeout and absolute lifetime; 0 turns one off. A negative value
  // throws Failure("config") and changes nothing.
  void set_lifetimes(std::chrono::seconds idle_timeout, std::chrono::seconds absolute_lifetime);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

#if IYA_SAML_PEP
// The AuthZEN subject a sign-in is. The id is username() or the NameID.
iya::pep::Subject subject_of(const SamlLogin& login);
#endif

struct KeyPair {
  std::string private_key_pem;
  std::string certificate_pem;
  std::string fingerprint_sha256;
  std::string valid_to;
};

// Printing a KeyPair never shows the private key.
std::ostream& operator<<(std::ostream& out, const KeyPair& pair);

// Opt-in process hardening (docs/token-cache.md); the library never calls it.
// kHardenNoDumps is prctl(PR_SET_DUMPABLE, 0), kHardenNoCoreFiles is
// setrlimit(RLIMIT_CORE, 0), kHardenLockKeys holds every cache key made
// afterwards in OpenSSL's secure heap (NO_DUMPS is Linux only).
// Throws Failure("config") naming a step that
// failed; the others still apply. Call it before starting any thread:
// setting up the secure heap is not safe while other threads use OpenSSL.
enum HardenFlags : unsigned { kHardenNoDumps = 1, kHardenNoCoreFiles = 2, kHardenLockKeys = 4, kHardenAll = 7 };
void harden_process(unsigned flags = kHardenAll);

struct KeyDestination {
  std::string key_path;
  std::string cert_path;
  std::string common_name;
};

struct IdpDescription {
  std::string entity_id;
  std::string sso;
  std::vector<std::string> artifact_services;
};

class ServiceProvider {
 public:
  static ServiceProvider create(const std::string& config_json, const std::string& base_dir);
  static ServiceProvider from_file(const std::string& path, const std::map<std::string, std::string>& overrides = {});

  ServiceProvider(ServiceProvider&&) noexcept;
  ServiceProvider& operator=(ServiceProvider&&) noexcept;
  ~ServiceProvider();
  ServiceProvider(const ServiceProvider&) = delete;
  ServiceProvider& operator=(const ServiceProvider&) = delete;

  LoginRequest login(const LoginOptions& options);
  // body is null-equivalent when empty and the method is not POST. A leading '{' is a JSON object of strings.
  SamlLogin acs(const std::string& method, const std::string& raw_url, const std::string& body,
                const std::vector<std::string>& request_ids);

  std::string metadata() const;
  const std::string& entity_id() const;
  const std::string& acs_url() const;
  const std::string& request_binding() const;
  const std::string& response_binding() const;
  bool want_assertions_signed() const;
  bool want_assertions_encrypted() const;
  bool allow_unsolicited() const;
  std::int64_t clock_skew_ms() const;
  bool has_signals() const;
  std::optional<bool> signals() const;
  const std::string& idp_entity_id() const;
  const std::string* idp_sso(const std::string& binding) const;
  int idp_certificate_count() const;
  const std::string& certificate_pem() const;
  const std::string& private_key_pem() const;
  const std::string& idp_ca() const;
  // True when the configuration carries a pep section (its PEP then runs).
  bool has_pep() const;
#if IYA_SAML_PEP
  // Empty when the configuration has no pep section, or the PEP did not start.
  std::shared_ptr<iya::pep::Pep> pep() const;
  // A Permit is the only decision whose HTTP status is 200. This does not throw:
  // a missing section and a failure of the PEP are Unavailable.
  iya::pep::Decision decide(const SamlLogin& login, const iya::pep::Access& access) const;
  // Deny "no signed-in session" when the index does not hold local_id, without asking the PEP.
  iya::pep::Decision decide_session(const SessionIndex& sessions, const std::string& local_id, const SamlLogin& login,
                                    const iya::pep::Access& access) const;
#endif
  bool add_subjects() const;
  const std::string& ssf_client_certificate() const;
  const std::string& ssf_client_key() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl;
  explicit ServiceProvider(std::unique_ptr<Impl> impl);
};

KeyPair create_key_pair(const std::string& common_name, int days, int bits);
// The key types create_typed_key_pair makes.
const std::vector<std::string>& key_types();
// A key of type (key_types()) and its certificate (CN=common_name or "saml2-sp service provider",
// O=saml2-sp, a URI subjectAltName of entity_id). Signing types are self-signed; an ML-KEM
// certificate is issued by issuer_key_pem / issuer_cert_pem (keyUsage keyEncipherment, RFC 9935).
KeyPair create_typed_key_pair(const std::string& type, const std::string& common_name, const std::string& entity_id, int days,
                              const std::string& issuer_key_pem = "", const std::string& issuer_cert_pem = "");
// An enveloped signature on the element with ID element_id. method is a SignatureMethod URI or its
// name after '#'; empty is the key's default (sigalg Signer::default_xml_method).
std::string sign_xml(const std::string& xml, const std::string& element_id, const std::string& key_pem, const std::string& cert_pem,
                     const std::string& method = "");
// The SignatureMethod URIs this library signs with, for any key.
const std::vector<std::string>& xml_signing_methods();
// The SP's own key pair: CN=common_name (blank is "saml2-sp service provider"),
// O=saml2-sp, and a URI subjectAltName of the entityID when it is a URI. Never
// a bare host name, so a certificate never reads CN=localhost.
KeyPair create_service_provider_key_pair(const std::string& common_name, const std::string& entity_id, int days, int bits);
// The subject create_service_provider_key_pair writes, as "CN=..., O=saml2-sp".
std::string service_provider_subject(const std::string& common_name);
KeyDestination key_destination(const std::string& config_path, const std::string& key, const std::string& cert,
                               const std::string& common_name);
std::string metadata_for_config(const std::string& path, const std::string& entity_id, const std::string& acs_url);
IdpDescription describe_idp(const std::string& metadata_xml);

std::vector<std::string> caep_events();
std::vector<std::string> risc_events();
const char* event_uri(const char* name);

struct SignalEvent {
  std::string type;
  std::string jti;
  bool ended = false;
  std::vector<std::string> sessions;
  std::map<std::string, std::string> subject;
  std::string payload_json;
};

struct ReceiverOptions {
  std::string transmitter;
  std::function<void(const std::vector<std::string>&, SignalEvent&)> on_end_sessions;
  std::string tls_ca;
  std::string tls_cert;
  std::string tls_key;
  std::string description;
  int poll_interval_ms = 0;
  int max_events = 0;
  // level is "info", "warn", or "error". Empty prints the message.
  std::function<void(const std::string& level, const std::string& message)> log;
  // Add Subject at sign-in and Remove Subject when the last one ends. Default on.
  bool add_subjects = true;
  // Event types that also end the sessions they name, beyond the defaults
  // (session-revoked, sessions-revoked, account-disabled, account-purged,
  // credential-compromise): for example credential-change,
  // token-claims-change or identifier-changed. Empty by default.
  std::vector<std::string> also_end_on;
#if IYA_SAML_PEP
  // When set, and the PEP wants policy events, they ride this receiver's stream.
  std::shared_ptr<iya::pep::Pep> pep;
#endif
};

class SignalsReceiver {
 public:
  static SignalsReceiver create(ReceiverOptions options);
  SignalsReceiver(SignalsReceiver&&) noexcept;
  SignalsReceiver& operator=(SignalsReceiver&&) noexcept;
  ~SignalsReceiver();
  SignalsReceiver(const SignalsReceiver&) = delete;
  SignalsReceiver& operator=(const SignalsReceiver&) = delete;

  void track(const std::string& local_id, const SamlLogin& login,
             std::optional<std::chrono::system_clock::time_point> expires = std::nullopt);
  void untrack(const std::string& local_id);
  void on(const std::string& event_type, std::function<void(SignalEvent&)> handler);
  void start();
  void stop();
  bool poll_once();
  std::string stream_id() const;
  std::vector<std::string> sessions_for_person(const std::string& person) const;
  SessionIndex& sessions();
  // The last Add/Remove Subject refusal or failure. Never fatal, never retried.
  std::optional<std::string> subject_error() const;
  const std::vector<std::string>& events_requested() const;
  // Asks the transmitter for a verification event on this stream (SSF 1.0
  // section 8.1.4). state, when not empty, is echoed in the event. Throws
  // when the transmitter publishes no verification_endpoint, when there is no
  // stream yet (call start() first), or when it answers other than 200 or 204.
  void verify(const std::string& state = "");
  // Whether an event type ends the sessions it names (see
  // ReceiverOptions::also_end_on). Call it before start().
  void end_on(const std::string& event_type, bool ends);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl;
  explicit SignalsReceiver(std::unique_ptr<Impl> impl);
};

}  // namespace iya::saml
