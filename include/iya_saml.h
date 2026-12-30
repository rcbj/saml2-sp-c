/* SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC */
/* SPDX-License-Identifier: MIT */

#ifndef IYA_SAML_H
#define IYA_SAML_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct iya_saml_sp iya_saml_sp;
typedef struct iya_saml_receiver iya_saml_receiver;

typedef struct iya_saml_error {
  int failed;
  char code[64];
  char message[4096];
  char status_code[512];
  char status_subcode[512];
  char status_message[1024];
} iya_saml_error;

typedef struct iya_saml_login_options {
  const char* relay_state; /* NULL omits RelayState */
  int force_authn;
  int passive;
  const char* subject_hint; /* NULL omits the subject */
  const char* subject_hint_format;
  const char* request_binding; /* NULL uses the configuration */
  const char* response_binding;
  const char* nonce;
} iya_saml_login_options;

typedef struct iya_saml_login_request {
  char* id;
  char* binding;
  char* response_binding;
  char* url;
  char* xml;
  char* html;
  char* saml_request;
  char* relay_state;
} iya_saml_login_request;

typedef struct iya_saml_acs_result {
  char* name_id;
  char* name_id_format;
  char* session_index;
  char* authn_context;
  char* binding;
  char* relay_state; /* NULL if the binding carried none */
  char* in_response_to; /* NULL if the response omitted it */
  int encrypted;
  char* assertion_id;
  char* issuer;
  int attr_count;
  char** attr_name;
  char** attr_values;
  char** attr_friendly;
  long long authn_instant_ms; /* 0 when the assertion carried none */
} iya_saml_acs_result;

typedef struct iya_saml_event {
  const char* type;
  const char* jti;
  int ended;
  const char* const* sessions;
  int session_count;
  const char* person;
  const char* email;
  const char* idp_session;
} iya_saml_event;

typedef int (*iya_saml_end_fn)(const char* const* ids, int count, const iya_saml_event* event, void* user, char* err,
                               size_t err_cap);
typedef int (*iya_saml_handler_fn)(const iya_saml_event* event, void* user, char* err, size_t err_cap);
typedef void (*iya_saml_log_fn)(const char* level, const char* message, void* user);

/* Returns NULL and fills err on failure. Prints the message once. */
iya_saml_sp* iya_saml_create(const char* config_json, const char* base_dir, iya_saml_error* err);
void iya_saml_sp_free(iya_saml_sp* sp);

const char* iya_saml_entity_id(const iya_saml_sp* sp);
const char* iya_saml_acs_url(const iya_saml_sp* sp);
const char* iya_saml_request_binding(const iya_saml_sp* sp);
const char* iya_saml_response_binding(const iya_saml_sp* sp);
int iya_saml_want_assertions_signed(const iya_saml_sp* sp);
int iya_saml_want_assertions_encrypted(const iya_saml_sp* sp);
int iya_saml_allow_unsolicited(const iya_saml_sp* sp);
long long iya_saml_clock_skew_ms(const iya_saml_sp* sp);
int iya_saml_has_signals(const iya_saml_sp* sp);
int iya_saml_signals_value(const iya_saml_sp* sp);
const char* iya_saml_idp_entity_id(const iya_saml_sp* sp);
const char* iya_saml_idp_sso(const iya_saml_sp* sp, const char* binding);
int iya_saml_idp_certificate_count(const iya_saml_sp* sp);

int iya_saml_metadata(const iya_saml_sp* sp, char** out, iya_saml_error* err);
int iya_saml_login(iya_saml_sp* sp, const iya_saml_login_options* options, iya_saml_login_request* out,
                   iya_saml_error* err);
void iya_saml_login_request_free(iya_saml_login_request* request);

/* body NULL is no body. A body starting with '{' is a JSON object of strings; otherwise it is form-urlencoded. */
int iya_saml_acs(iya_saml_sp* sp, const char* method, const char* raw_url, const char* body, const char* const* request_ids,
                 int request_id_count, iya_saml_acs_result* out, iya_saml_error* err);
void iya_saml_login_free(iya_saml_acs_result* login);

int iya_saml_create_key_pair(const char* common_name, int days, int bits, char** key_pem, char** cert_pem,
                             iya_saml_error* err);
/* type: "rsa" (3072 bits), "ec-p256", "ec-p384", "ec-p521", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
   "slh-dsa-sha2-128s", "slh-dsa-shake-128s" (self-signed), or "ml-kem-512", "ml-kem-768", "ml-kem-1024"
   (an encryption key; its certificate is issued by issuer_key_pem / issuer_cert_pem, the SP's signing pair).
   entity_id, when a URI, becomes a URI subjectAltName. */
int iya_saml_create_typed_key_pair(const char* type, const char* common_name, const char* entity_id, int days, const char* issuer_key_pem,
                                   const char* issuer_cert_pem, char** key_pem, char** cert_pem, iya_saml_error* err);
/* An enveloped signature with the SignatureMethod the key decides (RSA rsa-sha256, EC by its curve,
   ML-DSA / SLH-DSA by the parameter set). */
int iya_saml_sign_xml(const char* xml, const char* element_id, const char* key_pem, const char* cert_pem, char** out,
                      iya_saml_error* err);
/* The same with method a SignatureMethod URI or its name after '#' ("ecdsa-sha384"); NULL or "" is the key's default. */
int iya_saml_sign_xml_with(const char* xml, const char* element_id, const char* key_pem, const char* cert_pem, const char* method,
                           char** out, iya_saml_error* err);
int iya_saml_signature_verifies(const char* xml, const char* cert_pem, iya_saml_error* err);
int iya_saml_xml_well_formed(const char* xml);

/* signature_ok is 0 or 1. A bad signature is not an error return. */
int iya_saml_read_artifact_resolve(const char* xml, const char* cert_pem, char* id, size_t id_cap, char* artifact,
                                   size_t artifact_cap, int* signature_ok);

int iya_saml_caep_event_count(void);
int iya_saml_risc_event_count(void);
const char* iya_saml_event_uri(const char* name);
int iya_saml_subject(const char* sub_json, const char* issuer, char* person, size_t person_cap, char* email,
                     size_t email_cap, char* idp_session, size_t idp_cap, iya_saml_error* err);
int iya_saml_verify_jws(const char* token, const char* keys_json, char** payload_json, iya_saml_error* err);

iya_saml_receiver* iya_saml_receiver_new(const char* transmitter, int poll_interval_ms, iya_saml_end_fn on_end,
                                         void* user, iya_saml_log_fn log, void* log_user, iya_saml_error* err);
void iya_saml_receiver_free(iya_saml_receiver* receiver);
void iya_saml_receiver_on(iya_saml_receiver* receiver, const char* event_type, iya_saml_handler_fn fn, void* user);
void iya_saml_receiver_track(iya_saml_receiver* receiver, const char* local_id, const char* person,
                             const char* email, const char* idp_session);
int iya_saml_receiver_start(iya_saml_receiver* receiver, iya_saml_error* err);
void iya_saml_receiver_stop(iya_saml_receiver* receiver);
int iya_saml_receiver_poll(iya_saml_receiver* receiver, int* more, iya_saml_error* err);
int iya_saml_receiver_stream_id(const iya_saml_receiver* receiver, char* buf, size_t cap);
int iya_saml_receiver_sessions_for_person(const iya_saml_receiver* receiver, const char* person, char* buf, size_t cap);

/* The receiver's session index and the opt-in hardening (docs/token-cache.md).
   iya_saml_receiver_end_on: whether event_type also ends the sessions it
   names (1) or not (0), beyond the defaults; call it before start.
   iya_saml_receiver_set_session_lifetimes: idle timeout and absolute lifetime
   in seconds (defaults 0, off, and 2592000; 0 turns one off; a negative
   value is refused with a log line and changes nothing).
   iya_saml_harden_process: IYA_SAML_HARDEN_NO_DUMPS is
   prctl(PR_SET_DUMPABLE, 0), IYA_SAML_HARDEN_NO_CORE_FILES is
   setrlimit(RLIMIT_CORE, 0), IYA_SAML_HARDEN_LOCK_KEYS holds every cache key
   made afterwards in OpenSSL's secure heap (NO_DUMPS is Linux only); 0, or -1 naming a step that failed (the
   others apply). The library never calls it.
   Call it before starting any thread: setting up the secure heap is not
   safe while other threads use OpenSSL. */
void iya_saml_receiver_end_on(iya_saml_receiver* receiver, const char* event_type, int ends);
void iya_saml_receiver_set_session_lifetimes(iya_saml_receiver* receiver, long idle_timeout_sec,
                                             long absolute_lifetime_sec);
#define IYA_SAML_HARDEN_NO_DUMPS 1u
#define IYA_SAML_HARDEN_NO_CORE_FILES 2u
#define IYA_SAML_HARDEN_LOCK_KEYS 4u
#define IYA_SAML_HARDEN_ALL 7u
int iya_saml_harden_process(unsigned flags, iya_saml_error* err);

/* The Shared Signals receiver, with its TLS client identity, Add/Remove
   Subject and the embedded PEP. tls_* NULL or "" are left out. add_subjects
   is 1 (the default after iya_saml_receiver_options_init) or 0. pep_of is
   the service provider whose PEP the stream serves, or NULL; it must outlive
   the receiver. Refused when tls_key is that PEP's key. */
typedef struct iya_saml_receiver_options {
  const char* transmitter;
  int poll_interval_ms;
  const char* tls_ca;
  const char* tls_cert;
  const char* tls_key;
  const char* description;
  int add_subjects;
  const iya_saml_sp* pep_of;
} iya_saml_receiver_options;
void iya_saml_receiver_options_init(iya_saml_receiver_options* options);
iya_saml_receiver* iya_saml_receiver_create(const iya_saml_receiver_options* options, iya_saml_end_fn on_end, void* user,
                                            iya_saml_log_fn log, void* log_user, iya_saml_error* err);
/* The last Add/Remove Subject refusal or failure, or "" (returns its length). */
int iya_saml_receiver_subject_error(const iya_saml_receiver* receiver, char* buf, size_t cap);
/* Asks the transmitter for a verification event. state may be NULL. */
int iya_saml_receiver_verify(iya_saml_receiver* receiver, const char* state, iya_saml_error* err);

/* The SP's Shared Signals client identity (ssf.clientCertificate and
   ssf.clientKey), "" when the configuration has none, and ssf.addSubjects. */
const char* iya_saml_ssf_client_certificate(const iya_saml_sp* sp);
const char* iya_saml_ssf_client_key(const iya_saml_sp* sp);
int iya_saml_add_subjects(const iya_saml_sp* sp);

/* The embedded PEP. 1 when this library was built with it (-DIYA_SAML_PEP=ON,
   the default), 0 when not; a configuration with a pep section is then
   refused at load, and every decision is "unavailable" (403).
   The *_json members of the access are JSON objects, or NULL for {}: the
   action's and the resource's AuthZEN properties, and further AuthZEN context
   (its application and supported_obligations are the PEP's). */
int iya_saml_has_pep(void);

typedef struct iya_saml_access {
  const char* action;
  const char* resource_type;
  const char* resource_id;
  const char* resource_properties_json;
  const char* action_properties_json;
  const char* context_json;
} iya_saml_access;

/* kind is "permit", "deny" or "unavailable". A Permit is http_status 200 and
   permit 1; everything else is 403. obligations_json and advice_json are the
   Permit's obligations (each must be discharged before access is given) and
   advice (may be ignored), each a JSON array of {id, type, properties}, "[]"
   when there are none; free both with iya_saml_decision_free. */
typedef struct iya_saml_decision {
  char kind[32];
  char why[2048];
  int http_status;
  int permit;
  char* obligations_json;
  char* advice_json;
} iya_saml_decision;

/* login NULL is no signed-in session (a Deny). A missing pep section is
   "unavailable" and does not fail the call; only bad arguments do. */
int iya_saml_decide(const iya_saml_sp* sp, const iya_saml_acs_result* login, const iya_saml_access* access,
                    iya_saml_decision* out, iya_saml_error* err);
/* A Deny without asking when receiver does not track local_id. */
int iya_saml_decide_session(const iya_saml_sp* sp, iya_saml_receiver* receiver, const char* local_id,
                            const iya_saml_acs_result* login, const iya_saml_access* access, iya_saml_decision* out,
                            iya_saml_error* err);
void iya_saml_decision_free(iya_saml_decision* decision);
/* The PEP's status as a JSON object ({} without a pep section). Holds no secret. */
int iya_saml_pep_status(const iya_saml_sp* sp, char** json_out, iya_saml_error* err);

void iya_saml_string_free(char* value);

#ifdef __cplusplus
}
#endif

#endif
