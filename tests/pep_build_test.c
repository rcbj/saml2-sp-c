// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The C API's PEP calls in the build this tree was configured as. With the
// embedded PEP (-DIYA_SAML_PEP=ON) and without it (OFF): a configuration with
// no pep section decides Unavailable (403) with empty obligations and advice,
// and with OFF a pep section is refused at load, as Rust's library without its
// `pep` feature refuses it.

#include "iya/saml_build.h"
#include "iya_saml.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failed = 0;
static int g_checks = 0;

static void expect(int ok, const char* what) {
  g_checks++;
  if (!ok) {
    g_failed++;
    fprintf(stderr, "FAIL %s\n", what);
  }
}

static int has(const char* text, const char* part) { return text && strstr(text, part) != NULL; }

// A PEM as a JSON string body: newlines escaped.
static char* json_text(const char* pem) {
  size_t n = strlen(pem);
  char* out = malloc(2 * n + 1);
  size_t j = 0;
  for (size_t i = 0; i < n; i++) {
    if (pem[i] == '\n') {
      out[j++] = '\\';
      out[j++] = 'n';
    } else if (pem[i] != '\r') {
      out[j++] = pem[i];
    }
  }
  out[j] = '\0';
  return out;
}

// The base64 between a PEM's armour lines, on one line.
static char* pem_body(const char* pem) {
  const char* start = strstr(pem, "-----\n");
  const char* end = strstr(pem, "-----END");
  if (!start || !end) return strdup("");
  start += 6;
  char* out = malloc((size_t)(end - start) + 1);
  size_t j = 0;
  for (const char* p = start; p < end; p++) {
    if (*p != '\n' && *p != '\r') out[j++] = *p;
  }
  out[j] = '\0';
  return out;
}

static char* config_json(const char* sp_key, const char* sp_cert, const char* idp_cert, const char* extra) {
  char* key = json_text(sp_key);
  char* cert = json_text(sp_cert);
  char* body = pem_body(idp_cert);
  size_t cap = strlen(key) + strlen(cert) + strlen(body) + strlen(extra) + 2048;
  char* out = malloc(cap);
  snprintf(out, cap,
           "{\"entityId\":\"https://sp.saml-sp.test/saml/metadata\",\"acsUrl\":\"https://sp.saml-sp.test/saml/acs\","
           "\"privateKey\":\"%s\",\"certificate\":\"%s\",\"idpMetadata\":\"<md:EntityDescriptor "
           "xmlns:md='urn:oasis:names:tc:SAML:2.0:metadata' xmlns:ds='http://www.w3.org/2000/09/xmldsig#' "
           "entityID='https://idp.saml-sp.test'><md:IDPSSODescriptor "
           "protocolSupportEnumeration='urn:oasis:names:tc:SAML:2.0:protocol'><md:KeyDescriptor use='signing'><ds:KeyInfo>"
           "<ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
           "<md:SingleSignOnService Binding='urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect' "
           "Location='https://idp.saml-sp.test/saml2/sso'/></md:IDPSSODescriptor></md:EntityDescriptor>\"%s}",
           key, cert, body, extra);
  free(key);
  free(cert);
  free(body);
  return out;
}

static int end_none(const char* const* ids, int count, const iya_saml_event* event, void* user, char* err, size_t cap) {
  (void)ids;
  (void)count;
  (void)event;
  (void)user;
  (void)err;
  (void)cap;
  return 0;
}

int main(void) {
  iya_saml_error err;
  memset(&err, 0, sizeof err);
  char *sp_key = NULL, *sp_cert = NULL, *idp_key = NULL, *idp_cert = NULL;
  if (iya_saml_create_key_pair("saml2-sp-c pep build SP", 2, 2048, &sp_key, &sp_cert, &err) != 0 ||
      iya_saml_create_key_pair("saml2-sp-c pep build IdP", 2, 2048, &idp_key, &idp_cert, &err) != 0) {
    fprintf(stderr, "key pairs: %s\n", err.message);
    return 1;
  }

  expect(iya_saml_has_pep() == IYA_SAML_PEP, "iya_saml_has_pep is the build's IYA_SAML_PEP");

  // A pep section: refused at load without the PEP, with the way to enable it.
  char* with_section = config_json(sp_key, sp_cert, idp_cert, ",\"pep\":{\"name\":\"pep-c\",\"assertionKey\":\"/nonexistent/pep.pem\"}");
  memset(&err, 0, sizeof err);
  iya_saml_sp* refused = iya_saml_create(with_section, "/tmp", &err);
  expect(refused == NULL, "a pep section with a missing key file never loads");
  if (IYA_SAML_PEP) {
    expect(!has(err.message, "no embedded PEP"), "with the PEP built, the section is read (and its key file is what fails)");
  } else {
    expect(strcmp(err.code, "config") == 0, "the refusal is a config failure");
    expect(has(err.message, "pep is configured, and this build has no embedded PEP") && has(err.message, "-DIYA_SAML_PEP=ON"),
           "the refusal names the build option");
  }
  if (refused) iya_saml_sp_free(refused);
  free(with_section);

  // "pep": null is no section in either build.
  char* null_section = config_json(sp_key, sp_cert, idp_cert, ",\"pep\":null");
  iya_saml_sp* nulled = iya_saml_create(null_section, "/tmp", &err);
  expect(nulled != NULL, "pep null is no section");
  if (nulled) iya_saml_sp_free(nulled);
  free(null_section);

  char* plain = config_json(sp_key, sp_cert, idp_cert, "");
  iya_saml_sp* sp = iya_saml_create(plain, "/tmp", &err);
  free(plain);
  expect(sp != NULL, "a configuration without a pep section loads");
  if (sp) {
    iya_saml_acs_result login;
    memset(&login, 0, sizeof login);
    login.name_id = "alice";
    iya_saml_access access = {"read", "order", "42", "{\"owner\":\"alice\"}", "{\"method\":\"GET\"}", "{\"ip\":\"192.0.2.1\"}"};
    iya_saml_decision decision;
    memset(&decision, 0, sizeof decision);
    expect(iya_saml_decide(sp, &login, &access, &decision, &err) == 0, "decide returns 0 with no section");
    expect(strcmp(decision.kind, "unavailable") == 0 && decision.http_status == 403 && !decision.permit,
           "no section is Unavailable, 403");
    expect(has(decision.why, "no pep section is configured"), "the why names the missing section");
    expect(decision.obligations_json && strcmp(decision.obligations_json, "[]") == 0, "no obligations");
    expect(decision.advice_json && strcmp(decision.advice_json, "[]") == 0, "no advice");
    iya_saml_decision_free(&decision);
    expect(decision.obligations_json == NULL && decision.advice_json == NULL, "free clears both arrays");

    expect(iya_saml_decide(sp, NULL, &access, &decision, &err) == 0 && strcmp(decision.kind, "deny") == 0 &&
               decision.http_status == 403,
           "no login is a Deny");
    iya_saml_decision_free(&decision);

    iya_saml_access bad = {"read", "order", "42", NULL, NULL, "[1]"};
    memset(&err, 0, sizeof err);
    expect(iya_saml_decide(sp, &login, &bad, &decision, &err) != 0 && has(err.message, "access.context_json must be a JSON object"),
           "a context that is not an object is refused");
    expect(iya_saml_decide(sp, &login, NULL, &decision, &err) != 0, "no access is refused");

    char* status = NULL;
    expect(iya_saml_pep_status(sp, &status, &err) == 0 && status && strcmp(status, "{}") == 0, "no section: the status is {}");
    iya_saml_string_free(status);

    iya_saml_receiver_options options;
    iya_saml_receiver_options_init(&options);
    options.transmitter = "http://127.0.0.1:9";
    options.poll_interval_ms = 60000;
    options.pep_of = sp;
    iya_saml_receiver* receiver = iya_saml_receiver_create(&options, end_none, NULL, NULL, NULL, &err);
    expect(receiver != NULL, "a receiver for the service provider");
    if (receiver) {
      iya_saml_receiver_track(receiver, "L1", "urn:uuid:alice", "", "IDP-1");
      expect(iya_saml_decide_session(sp, receiver, "L-none", &login, &access, &decision, &err) == 0 &&
                 strcmp(decision.kind, "deny") == 0 && has(decision.why, "no signed-in session"),
             "decide_session: an untracked session is a Deny");
      iya_saml_decision_free(&decision);
      expect(iya_saml_decide_session(sp, receiver, "L1", &login, &access, &decision, &err) == 0 &&
                 strcmp(decision.kind, "unavailable") == 0 && decision.http_status == 403 && decision.advice_json,
             "decide_session: a tracked session with no section is Unavailable");
      iya_saml_decision_free(&decision);
      iya_saml_receiver_free(receiver);
    }
    iya_saml_sp_free(sp);
  }
  iya_saml_string_free(sp_key);
  iya_saml_string_free(sp_cert);
  iya_saml_string_free(idp_key);
  iya_saml_string_free(idp_cert);
  if (g_failed) {
    fprintf(stderr, "%d of %d check(s) failed\n", g_failed, g_checks);
    return 1;
  }
  printf("pep build checks passed (%d, IYA_SAML_PEP=%d)\n", g_checks, IYA_SAML_PEP);
  return 0;
}
