// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The embedded iya-sts remote PEP, through this library's own API: the
// subject a SAML sign-in becomes, the pep section, the key refusals, the two
// modes against a stub PDP, the Shared Signals receiver's part, and
// tests/authzen/cases.json run offline through a local ServiceProvider.
//
//   pep_tests [saml-demo path]
//
// Every stub binds 127.0.0.1 on a port the kernel picks.

#include "iya/saml.hpp"
#include "iya_saml.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <ctime>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using iya::pep::J;
using iya::pep::JType;

int g_failed = 0;
int g_checks = 0;

void expect(bool ok, const std::string& what) {
  g_checks++;
  if (ok) return;
  std::cerr << "FAIL " << what << "\n";
  g_failed++;
}

bool has(const std::string& text, const std::string& needle) { return text.find(needle) != std::string::npos; }

std::string text_of(const iya::pep::J* value) { return value && value->type == iya::pep::JType::String ? value->s : ""; }
std::string text_of_j(const iya::pep::J* value) { return text_of(value); }

// ---------------------------------------------------------------------------
// A small HTTP/1.1 server: one request per connection.
// ---------------------------------------------------------------------------

struct Request {
  std::string method;
  std::string path;
  std::map<std::string, std::string> headers;
  std::string body;
};

struct Reply {
  int status = 200;
  std::string type = "application/json";
  std::string body;
};

std::string lower(std::string text) {
  for (char& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return text;
}

class Stub {
 public:
  using Handler = std::function<Reply(const Request&)>;

  explicit Stub(Handler handler) : handler_(std::move(handler)) {
    fd_ = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    listen(fd_, 64);
    socklen_t len = sizeof addr;
    getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len);
    port_ = ntohs(addr.sin_port);
    url_ = "http://127.0.0.1:" + std::to_string(port_);
    thread_ = std::thread([this] { run(); });
  }

  ~Stub() {
    stop_ = true;
    if (thread_.joinable()) thread_.join();
    close(fd_);
  }

  const std::string& url() const { return url_; }
  int port() const { return port_; }
  int hits() const { return hits_.load(); }

 private:
  void run() {
    while (!stop_) {
      pollfd p{fd_, POLLIN, 0};
      if (::poll(&p, 1, 100) <= 0) continue;
      int client = accept(fd_, nullptr, nullptr);
      if (client < 0) continue;
      hits_++;
      std::thread([this, client] { serve(client); }).detach();
    }
  }

  void serve(int client) {
    std::string data;
    char buf[4096];
    size_t split = std::string::npos;
    while ((split = data.find("\r\n\r\n")) == std::string::npos) {
      ssize_t n = recv(client, buf, sizeof buf, 0);
      if (n <= 0) break;
      data.append(buf, static_cast<size_t>(n));
    }
    Request request;
    if (split != std::string::npos) {
      std::istringstream head(data.substr(0, split));
      std::string line;
      std::getline(head, line);
      std::istringstream first(line);
      first >> request.method >> request.path;
      while (std::getline(head, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string value = line.substr(colon + 1);
        while (!value.empty() && value.front() == ' ') value.erase(0, 1);
        request.headers[lower(line.substr(0, colon))] = value;
      }
      size_t want = 0;
      if (request.headers.count("content-length")) want = std::strtoul(request.headers["content-length"].c_str(), nullptr, 10);
      std::string body = data.substr(split + 4);
      while (body.size() < want) {
        ssize_t n = recv(client, buf, sizeof buf, 0);
        if (n <= 0) break;
        body.append(buf, static_cast<size_t>(n));
      }
      request.body = body.substr(0, want);
    }
    size_t query = request.path.find('?');
    if (query != std::string::npos) request.path = request.path.substr(0, query);
    Reply reply;
    try {
      reply = handler_(request);
    } catch (const std::exception& ex) {
      reply.status = 500;
      reply.body = std::string("{\"error\":\"") + ex.what() + "\"}";
    }
    std::string out = "HTTP/1.1 " + std::to_string(reply.status) + " X\r\nContent-Type: " + reply.type +
                      "\r\nContent-Length: " + std::to_string(reply.body.size()) + "\r\nConnection: close\r\n\r\n" + reply.body;
    size_t sent = 0;
    while (sent < out.size()) {
      ssize_t n = send(client, out.data() + sent, out.size() - sent, MSG_NOSIGNAL);
      if (n <= 0) break;
      sent += static_cast<size_t>(n);
    }
    close(client);
  }

  Handler handler_;
  int fd_ = -1;
  int port_ = 0;
  std::string url_;
  std::atomic<bool> stop_{false};
  std::atomic<int> hits_{0};
  std::thread thread_;
};

Reply json_reply(int status, const J& body) {
  Reply reply;
  reply.status = status;
  reply.body = iya::pep::Stringify(body);
  return reply;
}

Reply json_text(int status, const std::string& body) {
  Reply reply;
  reply.status = status;
  reply.body = body;
  return reply;
}

bool dpop(const Request& request) {
  auto found = request.headers.find("authorization");
  return found != request.headers.end() && found->second.compare(0, 5, "DPoP ") == 0;
}

// ---------------------------------------------------------------------------
// Keys, files and configurations.
// ---------------------------------------------------------------------------

std::string ec_pkcs8() {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  EVP_PKEY* pkey = nullptr;
  if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) <= 0 ||
      EVP_PKEY_keygen(ctx, &pkey) <= 0) {
    if (ctx) EVP_PKEY_CTX_free(ctx);
    return "";
  }
  EVP_PKEY_CTX_free(ctx);
  BIO* bio = BIO_new(BIO_s_mem());
  std::string pem;
  if (bio && PEM_write_bio_PKCS8PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr) == 1) {
    char* data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    if (data && len > 0) pem.assign(data, static_cast<size_t>(len));
  }
  if (bio) BIO_free(bio);
  EVP_PKEY_free(pkey);
  return pem;
}

std::string g_dir;

std::string write_file(const std::string& name, const std::string& body) {
  std::string path = g_dir + "/" + name;
  std::ofstream out(path, std::ios::binary);
  out << body;
  return path;
}

std::string read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

std::string pem_body(const std::string& pem) {
  std::string out;
  std::string line;
  bool on = false;
  std::istringstream lines(pem);
  while (std::getline(lines, line)) {
    if (has(line, "-----BEGIN")) on = true;
    else if (has(line, "-----END")) on = false;
    else if (on) out += line;
  }
  return out;
}

const char* kSp = "https://sp.saml-sp.test/saml/metadata";
const char* kAcs = "https://sp.saml-sp.test/saml/acs";
const char* kIdp = "https://idp.saml-sp.test";

iya::saml::KeyPair g_sp;
iya::saml::KeyPair g_idp;

std::string idp_metadata(const std::string& entity) {
  return "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" entityID=\"" +
         entity +
         "\"><md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">"
         "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>" +
         pem_body(g_idp.certificate_pem) +
         "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
         "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"https://idp.saml-sp.test/saml2/sso\"/>"
         "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://idp.saml-sp.test/saml2/sso\"/>"
         "</md:IDPSSODescriptor></md:EntityDescriptor>";
}

// The service provider's configuration, with `extra` members merged in (a
// member of extra replaces the base one of the same name).
std::string config_with(const J& extra, const std::string& idp_entity = kIdp) {
  J config = J::obj();
  config.set("entityId", J::str(kSp));
  config.set("acsUrl", J::str(kAcs));
  config.set("privateKey", J::str(g_sp.private_key_pem));
  config.set("certificate", J::str(g_sp.certificate_pem));
  config.set("idpMetadata", J::str(idp_metadata(idp_entity)));
  for (const auto& member : extra.o) config.set(member.first, member.second);
  return iya::pep::Stringify(config);
}

J pep_section(const std::string& key_path, const std::string& pdp_url, const std::string& mode = "local") {
  J section = J::obj();
  section.set("name", J::str("pep-saml-test"));
  section.set("mode", J::str(mode));
  section.set("assertionKey", J::str(key_path));
  if (!pdp_url.empty()) section.set("pdpUrl", J::str(pdp_url));
  section.set("timeoutMs", J::integer(2000));
  section.set("pollIntervalMs", J::integer(60000));
  section.set("fallbackPollMs", J::integer(60000));
  section.set("heartbeatIntervalMs", J::integer(60000));
  section.set("decisionRecords", J::boolean(false));
  return section;
}

J with_pep(const J& section) {
  J extra = J::obj();
  extra.set("pep", section);
  return extra;
}

std::string create_error(const std::string& config) {
  try {
    iya::saml::ServiceProvider sp = iya::saml::ServiceProvider::create(config, g_dir);
    if (sp.pep()) sp.pep()->Stop();
  } catch (const std::exception& ex) {
    return ex.what();
  }
  return "";
}

bool wait_for(const std::function<bool()>& ready, int seconds) {
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
  while (std::chrono::steady_clock::now() < deadline) {
    if (ready()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  return ready();
}

std::chrono::system_clock::time_point at_seconds(long long seconds) {
  return std::chrono::system_clock::time_point(std::chrono::seconds(seconds));
}

iya::saml::SamlLogin login_of(const std::string& name_id) {
  iya::saml::SamlLogin login;
  login.name_id = name_id;
  login.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
  login.session_index = "IDP-1";
  login.issuer = kIdp;
  login.binding = "post";
  return login;
}

// ---------------------------------------------------------------------------
// The PDP stub: register, heartbeat, catalogue, policies, PIP, records, and
// the central evaluation endpoint.
// ---------------------------------------------------------------------------

const char* kReadOnly =
    "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"orders\" Version=\"1.0\" "
    "RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\">"
    "<Target/><Rule RuleId=\"read\" Effect=\"Permit\"><Target><AnyOf><AllOf>"
    "<Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\">"
    "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">read</AttributeValue>"
    "<AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:action\" "
    "AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" "
    "DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/>"
    "</Match></AllOf></AnyOf></Target></Rule></Policy>";

struct Pdp {
  std::mutex mu;
  bool policies_up = true;
  int policy_gets = 0;
  int evaluations = 0;
  int registrations = 0;
  std::string catalogue_rows = "[]";
  // The central evaluation answer: status and body.
  int eval_status = 200;
  std::string eval_body = "{\"decision\":true}";
  std::vector<std::string> evaluation_bodies;

  Reply serve(const Request& request) {
    if (request.method == "POST" && request.path == "/oauth2/token") {
      return json_text(200, "{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
    }
    if (!dpop(request)) return json_text(401, "{\"error\":\"invalid_token\"}");
    std::lock_guard<std::mutex> lock(mu);
    if (request.path == "/xacml/pep/register") {
      registrations++;
      return json_text(201, "{\"registered\":true}");
    }
    if (request.path == "/xacml/pep/heartbeat") return json_text(200, "{\"acknowledged\":true,\"current\":true}");
    if (request.path == "/xacml/pep/authzen-catalogue") {
      return json_text(200, "{\"syncToken\":\"c1\",\"rows\":" + catalogue_rows + ",\"settings\":{\"obligationsProfile\":false}}");
    }
    if (request.path == "/xacml/pep/policies") {
      policy_gets++;
      if (!policies_up) return json_text(503, "{\"error\":\"server_error\",\"error_description\":\"not now\"}");
      J row = J::obj();
      row.set("name", J::str("orders"));
      row.set("policyId", J::str("orders"));
      row.set("kind", J::str("Policy"));
      row.set("version", J::str("1.0"));
      row.set("isRoot", J::boolean(true));
      row.set("description", J::str(""));
      row.set("document", J::str(kReadOnly));
      J rows = J::arr();
      rows.a.push_back(row);
      J body = J::obj();
      body.set("syncToken", J::str("p1"));
      body.set("policies", rows);
      body.set("withheld", J::arr());
      body.set("note", J::str(""));
      return json_reply(200, body);
    }
    if (request.path == "/xacml/pip") {
      Reply reply;
      reply.type = "application/xml";
      reply.body = "<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"/>";
      return reply;
    }
    if (request.path == "/admin-api/pep-audit") return json_text(200, "{\"acknowledged\":0}");
    if (request.path == "/access/v1/evaluation") {
      evaluations++;
      evaluation_bodies.push_back(request.body);
      Reply reply = json_text(eval_status, eval_body);
      return reply;
    }
    return json_text(404, "{\"error\":\"not_found\"}");
  }
};

// ---------------------------------------------------------------------------
// The tests.
// ---------------------------------------------------------------------------

void test_subject_and_session_gate() {
  iya::saml::SamlLogin login = login_of("nameid");
  login.attributes["username"] = {"", "from-username"};
  login.attributes["uid"] = {"from-uid"};
  login.attributes["groups"] = {};
  login.attributes["roles"] = {"one", "two"};
  login.attributes["amr"] = {"pwd"};
  login.attributes["http://schemas.microsoft.com/claims/authnmethodsreferences"] = {"hwk"};
  login.attribute_friendly_names["uid"] = "user-id";
  login.authn_context_class_ref = "urn:example:acr";
  login.authn_instant = at_seconds(1700000000);
  expect(login.username() == "from-username", "username() skips an empty value");
  iya::pep::Subject subject = iya::saml::subject_of(login);
  expect(subject.kind == "user", "the subject is a user");
  expect(subject.id == "from-username", "the subject id is the username");
  const J* amr = subject.properties.find("amr");
  expect(amr && amr->type == JType::Array && amr->a.size() == 1 && amr->a[0].s == "pwd", "amr is the first amr attribute, an array");
  const J* acr = subject.properties.find("acr");
  expect(acr && acr->s == "urn:example:acr", "acr is the AuthnContextClassRef");
  const J* stamp = subject.properties.find("auth_time");
  expect(stamp && stamp->type == JType::Int && stamp->i == 1700000000, "auth_time is the AuthnInstant in epoch seconds");
  const J* groups = subject.properties.find("groups");
  expect(groups && groups->type == JType::Array && groups->a.empty(), "an attribute with no value is an empty array");
  const J* roles = subject.properties.find("roles");
  expect(roles && roles->type == JType::Array && roles->a.size() == 2, "several values are an array");
  const J* label = subject.properties.find("user-id");
  expect(label && label->s == "from-uid", "a FriendlyName names the value too");
  login.authn_instant = std::chrono::system_clock::time_point{};
  expect(!iya::saml::subject_of(login).properties.has("auth_time"), "no AuthnInstant, no auth_time");

  iya::saml::SamlLogin bare = login_of("_transient-9");
  expect(iya::saml::subject_of(bare).id == "_transient-9", "without a username the id is the NameID");

  expect(iya::pep::Decision::Permit().HttpStatus() == 200, "a Permit is 200");
  expect(iya::pep::Decision::Deny("no").HttpStatus() == 403, "a Deny is 403");
  expect(iya::pep::Decision::Unavailable("down").HttpStatus() == 403, "Unavailable is 403");

  iya::saml::ServiceProvider sp = iya::saml::ServiceProvider::create(config_with(J::obj()), g_dir);
  expect(sp.pep() == nullptr, "no pep section, no PEP");
  iya::pep::Decision none = sp.decide(login, iya::pep::Access::Of("read", "order", "42"));
  expect(none.kind == iya::pep::DecisionKind::Unavailable && none.HttpStatus() == 403 && has(none.why, "no pep section is configured"),
         "no pep section is Unavailable: " + none.why);
  iya::saml::SessionIndex index;
  iya::pep::Decision missing = sp.decide_session(index, "nobody", login, iya::pep::Access::Of("read", "order", "1"));
  expect(missing.kind == iya::pep::DecisionKind::Deny && missing.why == "no signed-in session" && missing.HttpStatus() == 403,
         "an untracked session is a Deny: " + missing.why);
  iya::saml::SessionRecord old;
  old.local_id = "old";
  old.expires = std::chrono::system_clock::now() - std::chrono::minutes(1);
  index.add(old);
  expect(!index.contains("old"), "an expired session does not count");
  iya::pep::Decision ended = sp.decide_session(index, "old", login, iya::pep::Access::Of("read", "order", "1"));
  expect(ended.kind == iya::pep::DecisionKind::Deny, "an ended session is a Deny");
  auto taken = index.take("old");
  expect(taken && taken->local_id == "old" && !index.take("old"), "take() returns the row once");

  J off = J::obj();
  J ssf = J::obj();
  ssf.set("addSubjects", J::boolean(false));
  off.set("ssf", ssf);
  expect(!iya::saml::ServiceProvider::create(config_with(off), g_dir).add_subjects(), "ssf.addSubjects false is kept");
  expect(iya::saml::ServiceProvider::create(config_with(J::obj()), g_dir).add_subjects(), "ssf.addSubjects defaults to true");
  ssf.set("addSubjects", J::str("no"));
  off.set("ssf", ssf);
  expect(has(create_error(config_with(off)), "ssf.addSubjects must be true or false"), "ssf.addSubjects must be a boolean");
}

void test_section_refusals() {
  J extra = J::obj();
  extra.set("pep", J::str("local"));
  expect(has(create_error(config_with(extra)), "pep must be an object"), "pep must be an object");

  std::string key = write_file("named.pem", ec_pkcs8());
  J section = pep_section(key, "http://127.0.0.1:9");
  section.set("surprise", J::boolean(true));
  expect(!create_error(config_with(with_pep(section))).empty(), "an unknown pep member is refused");
  section = pep_section(key, "http://127.0.0.1:9");
  section.set("name", J::str("bad name"));
  expect(has(create_error(config_with(with_pep(section))), "pep.name"), "a pep.name with a space is refused");
  section = pep_section(key, "http://127.0.0.1:9");
  section.set("permitCacheMs", J::integer(1000));
  expect(!create_error(config_with(with_pep(section))).empty(), "permitCacheMs is refused in local mode");
}

void test_key_refusals() {
  Stub hits([](const Request&) { return json_text(404, "{}"); });
  std::string same = write_file("same.pem", g_sp.private_key_pem);
  std::string error = create_error(config_with(with_pep(pep_section(same, hits.url()))));
  expect(has(error, "pep.assertionKey is the service provider's privateKey"), "the PEP key may not be privateKey: " + error);

  iya::saml::KeyPair fresh = iya::saml::create_key_pair("saml2-sp-c test other", 30, 2048);
  J extra = with_pep(pep_section(same, hits.url()));
  extra.set("privateKey", J::str(fresh.private_key_pem));
  extra.set("certificate", J::str(fresh.certificate_pem));
  J ssf = J::obj();
  ssf.set("clientCertificate", J::str(g_idp.certificate_pem));
  ssf.set("clientKey", J::str(g_sp.private_key_pem));
  extra.set("ssf", ssf);
  error = create_error(config_with(extra));
  expect(has(error, "pep.assertionKey is ssf.clientKey"), "the PEP key may not be ssf.clientKey: " + error);

  J lone = J::obj();
  J half = J::obj();
  half.set("clientCertificate", J::str(g_idp.certificate_pem));
  lone.set("ssf", half);
  expect(has(create_error(config_with(lone)), "go together"), "ssf.clientCertificate needs ssf.clientKey");

  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  expect(hits.hits() == 0, "the PEP dialed nothing before the key check");
}

void test_pdp_url_hint() {
  Stub hits([](const Request&) { return json_text(404, "{}"); });
  std::string key = write_file("hint.pem", ec_pkcs8());
  std::string error = create_error(config_with(with_pep(pep_section(key, "")), hits.url() + "/?x=1"));
  expect(has(error, "pep.pdpUrl") && has(error, "name the service in pep.pdpUrl"), "an entityID with a query names pep.pdpUrl: " + error);
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  expect(hits.hits() == 0, "an unusable entityID was not dialed");
}

void test_defaults() {
  std::string key = write_file("defaults.pem", ec_pkcs8());
  J extra = with_pep(pep_section(key, ""));
  J section = *extra.find("pep");
  section.erase("mode");
  extra.set("pep", section);
  extra.set("idpCa", J::str(g_idp.certificate_pem));
  J ssf = J::obj();
  ssf.set("transmitter", J::str("http://127.0.0.1:9"));
  extra.set("ssf", ssf);
  iya::saml::ServiceProvider sp = iya::saml::ServiceProvider::create(config_with(extra, "http://127.0.0.1:9"), g_dir);
  expect(sp.pep() != nullptr, "a pep section starts a PEP");
  if (!sp.pep()) return;
  const iya::pep::PepConfig& config = sp.pep()->Config();
  expect(config.mode == iya::pep::Mode::Local, "the mode defaults to local");
  expect(config.pdp_url == "http://127.0.0.1:9", "pdpUrl defaults to the IdP's entityID");
  expect(config.application == kSp, "the PEP is keyed on the SP's entityID");
  expect(config.client_id == "sts-remote-pep", "clientId defaults to sts-remote-pep");
  expect(config.assertion_key == key, "assertionKey is the key file");
  expect(has(config.tls_ca, "BEGIN CERTIFICATE"), "tlsCa follows idpCa");
  expect(config.signals, "signals follows the ssf section");
  expect(sp.pep()->GetStatus().running, "the PEP is running");
  sp.pep()->Stop();

  J quiet = with_pep(pep_section(key, "http://127.0.0.1:9"));
  quiet.set("signals", J::boolean(false));
  quiet.set("ssf", ssf);
  iya::saml::ServiceProvider off = iya::saml::ServiceProvider::create(config_with(quiet), g_dir);
  expect(off.pep() && !off.pep()->Config().signals, "signals false leaves pep.signals off");
  if (off.pep()) off.pep()->Stop();
}

void test_local_mode() {
  Pdp pdp;
  pdp.policies_up = false;
  Stub server([&](const Request& request) { return pdp.serve(request); });
  std::string key = write_file("local.pem", ec_pkcs8());
  J section = pep_section(key, server.url());
  section.set("pollIntervalMs", J::integer(1000));
  iya::saml::ServiceProvider sp = iya::saml::ServiceProvider::create(config_with(with_pep(section)), g_dir);
  iya::saml::SamlLogin login = login_of("alice");
  iya::pep::Decision closed = sp.decide(login, iya::pep::Access::Of("read", "order", "42"));
  expect(closed.kind == iya::pep::DecisionKind::Unavailable && closed.HttpStatus() == 403, "no policy held is Unavailable: " + closed.why);
  {
    std::lock_guard<std::mutex> lock(pdp.mu);
    pdp.policies_up = true;
  }
  bool held = wait_for([&] { return sp.pep()->GetStatus().holds_policy; }, 15);
  expect(held, "the local PEP holds the policy: " + sp.pep()->GetStatus().last_error);
  iya::pep::Decision read = sp.decide(login, iya::pep::Access::Of("read", "order", "42"));
  iya::pep::Decision write = sp.decide(login, iya::pep::Access::Of("write", "order", "42"));
  expect(read.IsPermit() && read.HttpStatus() == 200, "read is a Permit: " + read.why);
  expect(write.kind == iya::pep::DecisionKind::Deny && write.HttpStatus() == 403, "write is a Deny");
  iya::pep::Status status = sp.pep()->GetStatus();
  expect(status.registered, "the PEP registered");
  std::lock_guard<std::mutex> lock(pdp.mu);
  expect(pdp.evaluations == 0, "local mode never asks the evaluation endpoint");
  expect(pdp.policy_gets > 0, "the PEP pulled the policy");
  sp.pep()->Stop();
}

void test_central_mode() {
  Pdp pdp;
  Stub server([&](const Request& request) { return pdp.serve(request); });
  std::string key = write_file("central.pem", ec_pkcs8());
  J section = pep_section(key, server.url(), "central");
  section.set("supportedObligations", [] {
    J list = J::arr();
    list.a.push_back(J::str("step-up"));
    return list;
  }());
  iya::saml::ServiceProvider sp = iya::saml::ServiceProvider::create(config_with(with_pep(section)), g_dir);
  iya::saml::SamlLogin login = login_of("alice");
  login.attributes["uid"] = {"alice"};
  auto ask = [&](int status, const std::string& body) {
    {
      std::lock_guard<std::mutex> lock(pdp.mu);
      pdp.eval_status = status;
      pdp.eval_body = body;
    }
    return sp.decide(login, iya::pep::Access::Of("read", "order", "42"));
  };
  iya::pep::Decision permit = ask(200, "{\"decision\":true}");
  expect(permit.IsPermit() && permit.HttpStatus() == 200, "central true is a Permit: " + permit.why);
  iya::pep::Decision deny = ask(200, "{\"decision\":false}");
  expect(deny.kind == iya::pep::DecisionKind::Deny && deny.HttpStatus() == 403, "central false is a Deny");
  iya::pep::Decision broken = ask(500, "{\"error\":\"server_error\"}");
  expect(broken.kind == iya::pep::DecisionKind::Unavailable && broken.HttpStatus() == 403, "a 500 is Unavailable");
  iya::pep::Decision garbage = ask(200, "not json");
  expect(garbage.kind == iya::pep::DecisionKind::Unavailable && garbage.HttpStatus() == 403, "a bad answer is Unavailable, never a Permit");
  iya::pep::Decision stringy = ask(200, "{\"decision\":\"true\"}");
  expect(!stringy.IsPermit(), "a decision that is not a boolean is not a Permit");
  {
    std::lock_guard<std::mutex> lock(pdp.mu);
    expect(pdp.evaluations >= 5, "central mode asks the evaluation endpoint");
    const std::string& body = pdp.evaluation_bodies.empty() ? std::string() : pdp.evaluation_bodies.front();
    expect(has(body, "\"alice\"") && has(body, kSp), "the evaluation names the subject and the SP's entityID: " + body);
  }
  sp.pep()->Stop();

  // Port 1 on loopback refuses the connection.
  std::string other = write_file("unreachable.pem", ec_pkcs8());
  J gone = pep_section(other, "http://127.0.0.1:1", "central");
  gone.set("timeoutMs", J::integer(500));
  iya::saml::ServiceProvider unreachable = iya::saml::ServiceProvider::create(config_with(with_pep(gone)), g_dir);
  iya::pep::Decision down = unreachable.decide(login, iya::pep::Access::Of("read", "order", "42"));
  expect(down.kind == iya::pep::DecisionKind::Unavailable && down.HttpStatus() == 403, "an unreachable PDP is Unavailable: " + down.why);
  unreachable.pep()->Stop();
}

// ---------------------------------------------------------------------------
// The Shared Signals receiver's part.
// ---------------------------------------------------------------------------

// The transmitter's SET signing key (RS256) and its JWK.
EVP_PKEY* g_tx_key = nullptr;
EVP_PKEY* g_other_key = nullptr;

EVP_PKEY* load_key(const std::string& pem) {
  BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
  EVP_PKEY* key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  return key;
}

std::string b64url(const std::string& raw) {
  static const char* table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  size_t i = 0;
  for (; i + 2 < raw.size(); i += 3) {
    unsigned v = (static_cast<unsigned char>(raw[i]) << 16) | (static_cast<unsigned char>(raw[i + 1]) << 8) | static_cast<unsigned char>(raw[i + 2]);
    out += table[(v >> 18) & 63];
    out += table[(v >> 12) & 63];
    out += table[(v >> 6) & 63];
    out += table[v & 63];
  }
  if (i + 1 == raw.size()) {
    unsigned v = static_cast<unsigned char>(raw[i]) << 16;
    out += table[(v >> 18) & 63];
    out += table[(v >> 12) & 63];
  } else if (i + 2 == raw.size()) {
    unsigned v = (static_cast<unsigned char>(raw[i]) << 16) | (static_cast<unsigned char>(raw[i + 1]) << 8);
    out += table[(v >> 18) & 63];
    out += table[(v >> 12) & 63];
    out += table[(v >> 6) & 63];
  }
  return out;
}

std::string bn_bytes(EVP_PKEY* key, const char* name) {
  BIGNUM* bn = nullptr;
  if (EVP_PKEY_get_bn_param(key, name, &bn) != 1) return "";
  std::string out(static_cast<size_t>(BN_num_bytes(bn)), '\0');
  BN_bn2bin(bn, reinterpret_cast<unsigned char*>(out.data()));
  BN_free(bn);
  return out;
}

std::string jwk_of(EVP_PKEY* key) {
  return "{\"kty\":\"RSA\",\"n\":\"" + b64url(bn_bytes(key, "n")) + "\",\"e\":\"" + b64url(bn_bytes(key, "e")) +
         "\",\"kid\":\"k1\",\"alg\":\"RS256\",\"use\":\"sig\"}";
}

std::string sign_set(const J& payload, EVP_PKEY* key) {
  std::string signing = b64url("{\"alg\":\"RS256\",\"kid\":\"k1\",\"typ\":\"secevent+jwt\"}") + "." + b64url(iya::pep::Stringify(payload));
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  size_t len = 0;
  EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, key);
  EVP_DigestSignUpdate(ctx, signing.data(), signing.size());
  EVP_DigestSignFinal(ctx, nullptr, &len);
  std::string sig(len, '\0');
  EVP_DigestSignFinal(ctx, reinterpret_cast<unsigned char*>(sig.data()), &len);
  sig.resize(len);
  EVP_MD_CTX_free(ctx);
  return signing + "." + b64url(sig);
}

struct Transmitter {
  std::mutex mu;
  std::string url;
  bool verification = true;
  int poll_status = 200;
  std::vector<J> verifications;
  std::vector<std::pair<std::string, std::string>> queue;
  std::vector<std::string> acked;
  int set_count = 0;

  // A SET of one event, on this transmitter's key unless another is given.
  std::string put_set(const std::string& type, const J& subject, const J& body, EVP_PKEY* key = nullptr) {
    std::lock_guard<std::mutex> lock(mu);
    std::string jti = "set-" + std::to_string(++set_count);
    J event = body.type == JType::Object ? body : J::obj();
    event.set("event_timestamp", J::integer(1));
    J events = J::obj();
    events.set(type, event);
    J payload = J::obj();
    payload.set("iss", J::str(url));
    payload.set("aud", J::str(kSp));
    payload.set("jti", J::str(jti));
    payload.set("iat", J::integer(static_cast<std::int64_t>(std::time(nullptr))));
    payload.set("sub_id", subject);
    payload.set("events", events);
    queue.emplace_back(jti, sign_set(payload, key ? key : g_tx_key));
    return jti;
  }
  bool subject_endpoints = true;
  bool refuse_subjects = false;
  J streams = J::arr();
  std::vector<J> patches;
  std::vector<J> subjects;
  int created = 0;

  Reply serve(const Request& request) {
    std::lock_guard<std::mutex> lock(mu);
    if (request.path == "/.well-known/ssf-configuration") {
      J body = J::obj();
      body.set("issuer", J::str(url));
      body.set("jwks_uri", J::str(url + "/jwks"));
      body.set("configuration_endpoint", J::str(url + "/ssf/stream"));
      J methods = J::arr();
      methods.a.push_back(J::str("urn:ietf:rfc:8936"));
      body.set("delivery_methods_supported", methods);
      if (verification) body.set("verification_endpoint", J::str(url + "/ssf/verify"));
      if (subject_endpoints) {
        body.set("add_subject_endpoint", J::str(url + "/ssf/subjects/add"));
        body.set("remove_subject_endpoint", J::str(url + "/ssf/subjects/remove"));
      }
      return json_reply(200, body);
    }
    if (request.path == "/jwks") return json_text(200, "{\"keys\":[" + jwk_of(g_tx_key) + "]}");
    if (request.path == "/ssf/verify") {
      verifications.push_back(iya::pep::Parse(request.body));
      return json_text(204, "");
    }
    if (request.path == "/ssf/stream" && request.method == "GET") return json_reply(200, streams);
    if (request.path == "/ssf/stream" && request.method == "POST") {
      J asked = iya::pep::Parse(request.body);
      created++;
      std::string id = "s" + std::to_string(created);
      J stream = J::obj();
      stream.set("stream_id", J::str(id));
      stream.set("iss", J::str(url));
      stream.set("aud", J::str(kSp));
      J delivery = J::obj();
      delivery.set("method", J::str("urn:ietf:rfc:8936"));
      delivery.set("endpoint_url", J::str(url + "/ssf/poll/" + id));
      stream.set("delivery", delivery);
      const J* events = asked.find("events_requested");
      stream.set("events_requested", events ? *events : J::arr());
      stream.set("events_delivered", events ? *events : J::arr());
      streams.a.push_back(stream);
      return json_reply(201, stream);
    }
    if (request.path == "/ssf/stream" && request.method == "PATCH") {
      J asked = iya::pep::Parse(request.body);
      patches.push_back(asked);
      J answer = J::obj();
      const J* id = asked.find("stream_id");
      answer.set("stream_id", id ? *id : J::str(""));
      const J* events = asked.find("events_requested");
      answer.set("events_requested", events ? *events : J::arr());
      answer.set("events_delivered", events ? *events : J::arr());
      // No delivery member: the receiver keeps the one it listed.
      return json_reply(200, answer);
    }
    if (request.path.compare(0, 10, "/ssf/poll/") == 0) {
      if (poll_status != 200) return json_text(poll_status, "{\"err\":\"unavailable\"}");
      J asked = request.body.empty() ? J::obj() : iya::pep::Parse(request.body);
      if (const J* ack = asked.find("ack")) {
        for (const J& item : ack->a) {
          acked.push_back(item.s);
          for (size_t i = 0; i < queue.size(); i++) {
            if (queue[i].first == item.s) {
              queue.erase(queue.begin() + static_cast<long>(i));
              break;
            }
          }
        }
      }
      if (const J* errs = asked.find("setErrs")) {
        for (const auto& member : errs->o) {
          acked.push_back(member.first);
          for (size_t i = 0; i < queue.size(); i++) {
            if (queue[i].first == member.first) {
              queue.erase(queue.begin() + static_cast<long>(i));
              break;
            }
          }
        }
      }
      J sets = J::obj();
      for (const auto& item : queue) sets.set(item.first, J::str(item.second));
      J body = J::obj();
      body.set("sets", sets);
      body.set("moreAvailable", J::boolean(false));
      return json_reply(200, body);
    }
    if (request.path == "/ssf/subjects/add" || request.path == "/ssf/subjects/remove") {
      J body = iya::pep::Parse(request.body);
      body.set("_path", J::str(request.path));
      subjects.push_back(body);
      if (refuse_subjects) return json_text(403, "{\"err\":\"refused\"}");
      return json_text(200, "");
    }
    return json_text(404, "{\"err\":\"not found\"}");
  }

  std::vector<J> subjects_copy() {
    std::lock_guard<std::mutex> lock(mu);
    return subjects;
  }
};

std::shared_ptr<iya::pep::Pep> bare_pep(const std::string& key_path, iya::pep::Mode mode, uint64_t permit_cache_ms = 0) {
  iya::pep::PepConfig config = iya::pep::PepConfig::New("pep-saml-test", mode, key_path, "http://127.0.0.1:9", kSp);
  config.permit_cache_ms = permit_cache_ms;
  config.poll_interval_ms = 60000;
  config.heartbeat_interval_ms = 60000;
  config.fallback_poll_ms = 60000;
  config.timeout_ms = 500;
  return std::make_shared<iya::pep::Pep>(iya::pep::Pep::Create(std::move(config)));
}

iya::saml::ReceiverOptions receiver_options(const std::string& url) {
  iya::saml::ReceiverOptions options;
  options.transmitter = url;
  options.poll_interval_ms = 60000;
  options.on_end_sessions = [](const std::vector<std::string>&, iya::saml::SignalEvent&) {};
  options.log = [](const std::string&, const std::string&) {};
  return options;
}

bool has_event(const std::vector<std::string>& events, const std::string& wanted) {
  for (const std::string& event : events) {
    if (event == wanted) return true;
  }
  return false;
}

bool saw_subject(const std::vector<J>& bodies, const std::string& format, const std::string& member, const std::string& value) {
  for (const J& body : bodies) {
    const J* subject = body.find("subject");
    if (!subject) continue;
    const J* f = subject->find("format");
    const J* v = subject->find(member);
    if (f && v && f->s == format && v->s == value) return true;
  }
  return false;
}

void test_receiver_refuses_the_pep_key() {
  Stub hits([](const Request&) { return json_text(404, "{}"); });
  std::string pem = ec_pkcs8();
  std::string key = write_file("receiver.pem", pem);
  auto pep = bare_pep(key, iya::pep::Mode::Local);
  iya::saml::ReceiverOptions options = receiver_options(hits.url());
  options.tls_key = pem;
  options.tls_cert = g_sp.certificate_pem;
  options.pep = pep;
  std::string error;
  try {
    iya::saml::SignalsReceiver receiver = iya::saml::SignalsReceiver::create(std::move(options));
    receiver.start();
  } catch (const std::exception& ex) {
    error = ex.what();
  }
  expect(has(error, "pep.assertionKey"), "the receiver refuses a TLS client key that is the PEP key: " + error);
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  expect(hits.hits() == 0, "discovery did not run after the key clash");
}

void test_central_without_a_cache_asks_for_no_policy_events() {
  Transmitter tx;
  Stub server([&](const Request& request) { return tx.serve(request); });
  tx.url = server.url();
  std::string key = write_file("central-rx.pem", ec_pkcs8());
  iya::saml::ReceiverOptions options = receiver_options(server.url());
  options.pep = bare_pep(key, iya::pep::Mode::Central);
  iya::saml::SignalsReceiver receiver = iya::saml::SignalsReceiver::create(std::move(options));
  iya::saml::SamlLogin login = login_of("ada");
  login.attributes["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"] = {"urn:uuid:ada"};
  receiver.track("local", login);
  receiver.start();
  expect(!has_event(receiver.events_requested(), iya::pep::kPoliciesChangedEvent), "a central PEP with no permit cache wants no policy events");
  wait_for([&] { return !tx.subjects_copy().empty(); }, 5);
  std::vector<J> subjects = tx.subjects_copy();
  expect(!saw_subject(subjects, "opaque", "id", kSp), "the application is not added for a PEP that wants no events");
  expect(saw_subject(subjects, "iss_sub", "sub", "urn:uuid:ada"), "the signed-in person is added as iss_sub");
  receiver.untrack("local");
  receiver.poll_once();
  bool removed = false;
  for (const J& body : tx.subjects_copy()) {
    const J* path = body.find("_path");
    if (path && path->s == "/ssf/subjects/remove") removed = true;
  }
  expect(removed, "the last sign-in ending removes the person");
  receiver.stop();

  Transmitter cached_tx;
  Stub cached_server([&](const Request& request) { return cached_tx.serve(request); });
  cached_tx.url = cached_server.url();
  iya::saml::ReceiverOptions cached = receiver_options(cached_server.url());
  cached.pep = bare_pep(key, iya::pep::Mode::Central, 1000);
  iya::saml::SignalsReceiver with_cache = iya::saml::SignalsReceiver::create(std::move(cached));
  expect(has_event(with_cache.events_requested(), iya::pep::kPoliciesChangedEvent), "a central PEP with a permit cache wants policy events");
}

void test_stream_patch_adds_the_policy_event_and_the_application() {
  Transmitter tx;
  Stub server([&](const Request& request) { return tx.serve(request); });
  tx.url = server.url();
  iya::saml::SignalsReceiver plain = iya::saml::SignalsReceiver::create(receiver_options(server.url()));
  J requested = J::arr();
  for (const std::string& event : plain.events_requested()) requested.a.push_back(J::str(event));
  {
    std::lock_guard<std::mutex> lock(tx.mu);
    J stream = J::obj();
    stream.set("stream_id", J::str("s-seed"));
    stream.set("iss", J::str(tx.url));
    stream.set("aud", J::str(kSp));
    J delivery = J::obj();
    delivery.set("method", J::str("urn:ietf:rfc:8936"));
    delivery.set("endpoint_url", J::str(tx.url + "/ssf/poll/s-seed"));
    stream.set("delivery", delivery);
    stream.set("events_requested", requested);
    stream.set("events_delivered", requested);
    tx.streams.a.push_back(stream);
  }
  std::string key = write_file("patch.pem", ec_pkcs8());
  iya::saml::ReceiverOptions options = receiver_options(server.url());
  auto pep = bare_pep(key, iya::pep::Mode::Local);
  options.pep = pep;
  iya::saml::SignalsReceiver receiver = iya::saml::SignalsReceiver::create(std::move(options));
  expect(has_event(receiver.events_requested(), iya::pep::kPoliciesChangedEvent), "a local PEP wants policy events");
  std::string error;
  try {
    receiver.start();
  } catch (const std::exception& ex) {
    error = ex.what();
  }
  expect(error.empty(), "the receiver starts on a patched stream: " + error);
  expect(receiver.stream_id() == "s-seed", "the listed stream is reused");
  {
    std::lock_guard<std::mutex> lock(tx.mu);
    bool patched = false;
    for (const J& body : tx.patches) {
      const J* list = body.find("events_requested");
      if (!list) continue;
      for (const J& item : list->a) {
        if (item.s == iya::pep::kPoliciesChangedEvent) patched = true;
      }
    }
    expect(patched, "the PATCH adds the policy event");
    expect(tx.created == 0, "no second stream was created");
  }
  wait_for([&] { return saw_subject(tx.subjects_copy(), "opaque", "id", kSp); }, 5);
  expect(saw_subject(tx.subjects_copy(), "opaque", "id", kSp), "the application is added as an opaque subject");
  expect(pep->GetStatus().event_stream == iya::pep::EventStream::Requested, "the PEP is told the stream carries its event");
  receiver.stop();
  expect(pep->GetStatus().event_stream == iya::pep::EventStream::Down, "stopping the receiver tells the PEP the stream is down");
}

void test_subject_refusal_does_not_fail_the_receiver() {
  Transmitter tx;
  tx.refuse_subjects = true;
  Stub server([&](const Request& request) { return tx.serve(request); });
  tx.url = server.url();
  std::string key = write_file("refuse.pem", ec_pkcs8());
  iya::saml::ReceiverOptions options = receiver_options(server.url());
  options.pep = bare_pep(key, iya::pep::Mode::Local);
  iya::saml::SignalsReceiver receiver = iya::saml::SignalsReceiver::create(std::move(options));
  std::string error;
  try {
    receiver.start();
  } catch (const std::exception& ex) {
    error = ex.what();
  }
  expect(error.empty(), "a refused Add Subject does not fail the start: " + error);
  wait_for([&] { return receiver.subject_error().has_value(); }, 5);
  std::optional<std::string> problem = receiver.subject_error();
  expect(problem && has(*problem, "was refused (403"), "the refusal is reported: " + problem.value_or(""));
  receiver.poll_once();
  expect(tx.subjects_copy().size() == 1, "a refusal is not retried: " + std::to_string(tx.subjects_copy().size()));
  receiver.stop();

  Transmitter quiet;
  Stub quiet_server([&](const Request& request) { return quiet.serve(request); });
  quiet.url = quiet_server.url();
  iya::saml::ReceiverOptions off = receiver_options(quiet_server.url());
  off.add_subjects = false;
  off.pep = bare_pep(key, iya::pep::Mode::Local);
  iya::saml::SignalsReceiver none = iya::saml::SignalsReceiver::create(std::move(off));
  iya::saml::SamlLogin login = login_of("ada");
  login.attributes["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"] = {"urn:uuid:ada"};
  none.track("local", login);
  none.start();
  none.poll_once();
  expect(quiet.subjects_copy().empty(), "ssf.addSubjects false adds nobody");
  none.stop();
}

// ---------------------------------------------------------------------------
// The rest of the Rust port's pep_test.rs, sp_test.rs's receiver identity,
// ssf_test.rs's Add/Remove Subject, verification, the SP certificate and the
// C API.
// ---------------------------------------------------------------------------

void test_from_file_keeps_the_pep_section() {
  Pdp pdp;
  Stub server([&](const Request& request) { return pdp.serve(request); });
  std::string dir = g_dir + "/from-file";
  std::filesystem::create_directories(dir);
  {
    std::ofstream key(dir + "/pep-key.pem");
    key << ec_pkcs8();
  }
  J section = pep_section("file:pep-key.pem", server.url(), "central");
  section.set("name", J::str("pep-demo"));
  {
    std::ofstream config(dir + "/saml.json");
    config << config_with(with_pep(section));
  }
  iya::saml::ServiceProvider sp = iya::saml::ServiceProvider::from_file(dir + "/saml.json");
  expect(sp.pep() != nullptr, "from_file builds the configuration file's PEP");
  if (!sp.pep()) return;
  expect(sp.pep()->Config().name == "pep-demo", "with the file's name");
  expect(sp.pep()->Config().assertion_key == dir + "/pep-key.pem", "the key is relative to the file's directory: " + sp.pep()->Config().assertion_key);
  expect(sp.pep()->GetStatus().running, "and starts it");
  expect(wait_for(
             [&] {
               std::lock_guard<std::mutex> lock(pdp.mu);
               return pdp.registrations >= 1;
             },
             10),
         "the PEP registered");
  sp.pep()->Stop();
}

void test_bad_sections() {
  std::string key = write_file("bad.pem", ec_pkcs8());
  struct Bad {
    J section;
    const char* says;
  };
  J bad_mode = pep_section(key, "http://127.0.0.1:9");
  bad_mode.set("mode", J::str("remote"));
  J misspelt = pep_section(key, "http://127.0.0.1:9");
  misspelt.set("polIntervalMs", J::integer(1));
  J keyless = pep_section(key, "http://127.0.0.1:9");
  keyless.erase("assertionKey");
  J missing = pep_section("/nowhere.pem", "http://127.0.0.1:9");
  for (const Bad& bad : {Bad{bad_mode, "pep.mode"}, Bad{misspelt, "polIntervalMs"}, Bad{keyless, "assertionKey"}, Bad{missing, "could not be read"}}) {
    std::string error = create_error(config_with(with_pep(bad.section)));
    expect(has(error, bad.says), std::string("a bad section names ") + bad.says + ": " + error);
  }
  std::string error = create_error(config_with(with_pep(pep_section(key, "")), "urn:example:idp"));
  expect(has(error, "name the service in pep.pdpUrl"), "an IdP that is not iya-sts gives no pdpUrl: " + error);
  J null_section = J::obj();
  null_section.set("pep", J::nul());
  expect(iya::saml::ServiceProvider::create(config_with(null_section), g_dir).pep() == nullptr, "pep null is no PEP");
}

iya::saml::SamlLogin alice() {
  iya::saml::SamlLogin login = login_of("_transient-alice");
  login.attributes["uid"] = {"alice"};
  login.attributes["urn:oid:0.9.2342.19200300.100.1.3"] = {"alice@example.com"};
  login.attribute_friendly_names["urn:oid:0.9.2342.19200300.100.1.3"] = "mail";
  login.attributes["urn:oid:1.3.6.1.4.1.5923.1.1.1.7"] = {"staff", "legal"};
  login.attribute_friendly_names["urn:oid:1.3.6.1.4.1.5923.1.1.1.7"] = "groups-oid";
  login.authn_context_class_ref = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
  login.authn_instant = at_seconds(1760000000);
  return login;
}

void test_decide_sends_the_declared_claims_only() {
  Pdp pdp;
  pdp.catalogue_rows =
      "[{\"object\":\"subject\",\"property\":\"acr\",\"attributeId\":\"urn:example:acr\"},"
      "{\"object\":\"subject\",\"property\":\"mail\",\"attributeId\":\"urn:example:mail\"}]";
  Stub server([&](const Request& request) { return pdp.serve(request); });
  std::string key = write_file("declared.pem", ec_pkcs8());
  iya::saml::ServiceProvider sp = iya::saml::ServiceProvider::create(config_with(with_pep(pep_section(key, server.url(), "central"))), g_dir);
  wait_for([&] { return !sp.pep()->GetStatus().catalogue_token.empty(); }, 10);
  iya::pep::Access access = iya::pep::Access::Of("read", "order", "42");
  expect(sp.decide(alice(), access).IsPermit(), "central true is a Permit");
  std::string body;
  {
    std::lock_guard<std::mutex> lock(pdp.mu);
    body = pdp.evaluation_bodies.empty() ? "" : pdp.evaluation_bodies.front();
  }
  J sent = body.empty() ? J::obj() : iya::pep::Parse(body);
  const J* subject = sent.find("subject");
  const J* properties = subject ? subject->find("properties") : nullptr;
  expect(subject && text_of_j(subject->find("type")) == "user" && text_of_j(subject->find("id")) == "alice", "the subject is alice, a user: " + body);
  expect(properties && properties->o.size() == 2 && properties->find("acr") && properties->find("mail") &&
             properties->find("mail")->s == "alice@example.com",
         "only the declared acr and mail are sent: " + body);
  const J* resource = sent.find("resource");
  expect(resource && text_of_j(resource->find("type")) == "order" && text_of_j(resource->find("id")) == "42", "the resource is order 42");
  const J* context = sent.find("context");
  expect(context && text_of_j(context->find("application")) == kSp, "context.application is the SP's entityID");

  iya::saml::SessionIndex index;
  int before = 0;
  {
    std::lock_guard<std::mutex> lock(pdp.mu);
    before = pdp.evaluations;
  }
  expect(sp.decide_session(index, "L1", alice(), access).kind == iya::pep::DecisionKind::Deny, "untracked: a Deny");
  iya::saml::SessionRecord record;
  record.local_id = "L1";
  record.person = "alice";
  index.add(record);
  expect(sp.decide_session(index, "L1", alice(), access).IsPermit(), "tracked: asked");
  index.remove("L1");
  expect(sp.decide_session(index, "L1", alice(), access).kind == iya::pep::DecisionKind::Deny, "removed: a Deny");
  record.local_id = "L2";
  record.expires = at_seconds(1);
  index.add(record);
  expect(sp.decide_session(index, "L2", alice(), access).kind == iya::pep::DecisionKind::Deny, "expired: a Deny");
  {
    std::lock_guard<std::mutex> lock(pdp.mu);
    expect(pdp.evaluations == before + 1, "only the tracked session was asked about");
  }
  sp.pep()->Stop();
}

void test_the_receiver_hands_the_policy_event_to_the_pep() {
  Pdp pdp;
  Stub server([&](const Request& request) { return pdp.serve(request); });
  Transmitter tx;
  Stub tx_server([&](const Request& request) { return tx.serve(request); });
  tx.url = tx_server.url();
  std::string key = write_file("event.pem", ec_pkcs8());
  J section = pep_section(key, server.url(), "central");
  section.set("permitCacheMs", J::integer(30000));
  iya::saml::ServiceProvider sp = iya::saml::ServiceProvider::create(config_with(with_pep(section)), g_dir);
  iya::saml::SignalsReceiver without = iya::saml::SignalsReceiver::create(receiver_options(tx.url));
  expect(!has_event(without.events_requested(), iya::pep::kPoliciesChangedEvent), "no PEP, no policy event asked for");
  iya::saml::ReceiverOptions options = receiver_options(tx.url);
  options.pep = sp.pep();
  iya::saml::SignalsReceiver receiver = iya::saml::SignalsReceiver::create(std::move(options));
  expect(has_event(receiver.events_requested(), iya::pep::kPoliciesChangedEvent) && receiver.events_requested().size() > 1,
         "the policy event is asked for beside the CAEP and RISC events");
  iya::pep::Access access = iya::pep::Access::Of("read", "order", "42");
  auto evaluations = [&] {
    std::lock_guard<std::mutex> lock(pdp.mu);
    return pdp.evaluations;
  };
  expect(sp.decide(alice(), access).IsPermit() && sp.decide(alice(), access).IsPermit(), "two Permits");
  expect(evaluations() == 1, "the second came from the Permit cache");
  receiver.start();
  receiver.stop();
  J subject = J::obj();
  subject.set("format", J::str("opaque"));
  subject.set("id", J::str(kSp));
  J body = J::obj();
  body.set("pep", J::str("pep-saml-test"));
  J changed = J::arr();
  changed.a.push_back(J::str("policies"));
  body.set("changed", changed);
  tx.put_set(iya::pep::kPoliciesChangedEvent, subject, body, g_other_key);
  try {
    receiver.poll_once();
  } catch (const std::exception&) {
  }
  expect(sp.decide(alice(), access).IsPermit() && evaluations() == 1, "an event signed by another key changes nothing");
  tx.put_set(iya::pep::kPoliciesChangedEvent, subject, body);
  receiver.poll_once();
  expect(sp.pep()->GetStatus().events_received >= 1, "the verified event reached the PEP");
  expect(sp.decide(alice(), access).IsPermit() && evaluations() == 2, "the event cleared the Permit cache");
  sp.pep()->Stop();
}

void test_the_peps_stream_state_follows_the_polls() {
  Transmitter tx;
  Stub tx_server([&](const Request& request) { return tx.serve(request); });
  tx.url = tx_server.url();
  std::string key = write_file("polls.pem", ec_pkcs8());
  auto pep = bare_pep(key, iya::pep::Mode::Central, 30000);
  iya::saml::ReceiverOptions options = receiver_options(tx.url);
  options.pep = pep;
  iya::saml::SignalsReceiver receiver = iya::saml::SignalsReceiver::create(std::move(options));
  receiver.start();
  expect(pep->GetStatus().event_stream == iya::pep::EventStream::Requested, "started: requested");
  {
    std::lock_guard<std::mutex> lock(tx.mu);
    tx.poll_status = 503;
  }
  bool failed = false;
  try {
    receiver.poll_once();
  } catch (const std::exception&) {
    failed = true;
  }
  expect(failed, "a 503 poll fails");
  expect(pep->GetStatus().event_stream == iya::pep::EventStream::Down, "a failed poll: down");
  {
    std::lock_guard<std::mutex> lock(tx.mu);
    tx.poll_status = 200;
  }
  receiver.poll_once();
  expect(pep->GetStatus().event_stream == iya::pep::EventStream::Requested, "a good poll: what the stream carries");
  receiver.stop();
  expect(pep->GetStatus().event_stream == iya::pep::EventStream::Down, "stopped: down");
}

void test_the_receivers_own_tls_client_identity() {
  iya::saml::ServiceProvider plain = iya::saml::ServiceProvider::create(config_with(J::obj()), g_dir);
  expect(plain.ssf_client_certificate().empty() && plain.ssf_client_key().empty(), "no ssf client: the SP key pair is used");
  iya::saml::KeyPair issued = iya::saml::create_key_pair("realm-issued", 30, 2048);
  std::string dir = g_dir + "/ssf-client";
  std::filesystem::create_directories(dir + "/generated");
  {
    std::ofstream(dir + "/generated/ssf-client.crt") << issued.certificate_pem;
    std::ofstream(dir + "/generated/ssf-client.key") << issued.private_key_pem;
  }
  auto with = [&](const J& ssf) {
    J extra = J::obj();
    extra.set("idpCa", J::str(issued.certificate_pem));
    extra.set("ssf", ssf);
    return config_with(extra);
  };
  auto ssf_of = [](const char* cert, const char* key) {
    J ssf = J::obj();
    ssf.set("transmitter", J::str("https://idp.test"));
    if (cert) ssf.set("clientCertificate", J::str(cert));
    if (key) ssf.set("clientKey", J::str(key));
    return ssf;
  };
  iya::saml::ServiceProvider separate =
      iya::saml::ServiceProvider::create(with(ssf_of("generated/ssf-client.crt", "file:generated/ssf-client.key")), dir);
  expect(separate.ssf_client_certificate() == issued.certificate_pem, "the receiver presents the realm-issued certificate");
  expect(has(separate.ssf_client_key(), "PRIVATE KEY") && separate.ssf_client_key() != separate.private_key_pem(), "with its own key");
  expect(separate.idp_ca() == issued.certificate_pem, "idpCa still anchors the transmitter");
  expect(separate.certificate_pem() == g_sp.certificate_pem, "the SAML key pair is untouched");
  auto refused = [&](const J& ssf, const char* says) {
    std::string error;
    try {
      iya::saml::ServiceProvider::create(with(ssf), dir);
    } catch (const std::exception& ex) {
      error = ex.what();
    }
    expect(has(error, says), std::string("refused with ") + says + ": " + error);
  };
  refused(ssf_of("generated/ssf-client.crt", nullptr), "go together");
  refused(ssf_of(nullptr, "generated/ssf-client.key"), "go together");
  refused(ssf_of("generated/missing.crt", "generated/ssf-client.key"), "ssf.clientCertificate is neither a PEM nor a readable file");
  refused(ssf_of("generated/ssf-client.crt", "generated/ssf-client.crt"), "not a usable TLS client identity");
  J number = ssf_of(nullptr, "generated/ssf-client.key");
  number.set("clientCertificate", J::integer(7));
  refused(number, "ssf.clientCertificate must be");
}

iya::saml::SamlLogin person(const std::string& sub, const std::string& mail) {
  iya::saml::SamlLogin login = login_of(sub);
  login.attributes["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"] = {sub};
  if (!mail.empty()) login.attributes["mail"] = {mail};
  return login;
}

std::vector<std::string> subject_calls(Transmitter& tx) {
  std::vector<std::string> out;
  for (const J& body : tx.subjects_copy()) {
    const J* subject = body.find("subject");
    std::string format = subject ? text_of_j(subject->find("format")) : "";
    std::string value = format == "email" ? text_of_j(subject->find("email")) : format == "opaque" ? text_of_j(subject->find("id")) : subject ? text_of_j(subject->find("sub")) : "";
    std::string verb = text_of_j(body.find("_path")) == "/ssf/subjects/add" ? "add" : "remove";
    out.push_back(verb + " " + format + " " + value);
  }
  return out;
}

void test_sign_in_adds_and_the_last_sign_out_removes() {
  Transmitter tx;
  Stub tx_server([&](const Request& request) { return tx.serve(request); });
  tx.url = tx_server.url();
  iya::saml::SignalsReceiver receiver = iya::saml::SignalsReceiver::create(receiver_options(tx.url));
  receiver.start();
  receiver.track("L1", person("urn:uuid:ada", "ada@example.com"));
  receiver.track("L2", person("urn:uuid:ada", "ada@example.com"));
  receiver.poll_once();
  std::vector<std::string> calls = subject_calls(tx);
  expect(calls.size() == 4 && calls[0] == "add iss_sub urn:uuid:ada" && calls[1] == "add email ada@example.com",
         "each sign-in adds the person and the address: " + std::to_string(calls.size()));
  receiver.untrack("L1");
  receiver.poll_once();
  expect(subject_calls(tx).size() == 4, "a sign-out with another session left removes nothing");
  receiver.untrack("L2");
  receiver.poll_once();
  calls = subject_calls(tx);
  expect(calls.size() == 6 && calls[4] == "remove iss_sub urn:uuid:ada" && calls[5] == "remove email ada@example.com",
         "the last sign-out removes both");
  for (const J& body : tx.subjects_copy()) {
    bool add = text_of_j(body.find("_path")) == "/ssf/subjects/add";
    const J* verified = body.find("verified");
    expect(add ? (verified && verified->b) : verified == nullptr, "an add says verified true; a remove says nothing");
    expect(text_of_j(body.find("stream_id")) == receiver.stream_id(), "on this stream");
  }
  receiver.stop();
}

void test_a_session_ended_by_an_event_removes_the_subject() {
  Transmitter tx;
  Stub tx_server([&](const Request& request) { return tx.serve(request); });
  tx.url = tx_server.url();
  std::vector<std::string> ended;
  iya::saml::ReceiverOptions options = receiver_options(tx.url);
  options.on_end_sessions = [&](const std::vector<std::string>& ids, iya::saml::SignalEvent&) { ended.insert(ended.end(), ids.begin(), ids.end()); };
  iya::saml::SignalsReceiver receiver = iya::saml::SignalsReceiver::create(std::move(options));
  receiver.start();
  receiver.track("L1", person("urn:uuid:bob", ""));
  receiver.track("L2", person("urn:uuid:eve", ""));
  receiver.poll_once();
  J subject = J::obj();
  subject.set("format", J::str("iss_sub"));
  subject.set("iss", J::str(tx.url));
  subject.set("sub", J::str("urn:uuid:bob"));
  tx.put_set("https://schemas.openid.net/secevent/caep/event-type/session-revoked", subject, J::obj());
  receiver.poll_once();
  receiver.poll_once();
  expect(ended.size() == 1 && ended[0] == "L1", "the event ended bob's session");
  std::vector<std::string> calls = subject_calls(tx);
  bool removed_bob = false;
  bool removed_eve = false;
  for (const std::string& call : calls) {
    if (call == "remove iss_sub urn:uuid:bob") removed_bob = true;
    if (call == "remove iss_sub urn:uuid:eve") removed_eve = true;
  }
  expect(removed_bob && !removed_eve, "bob, whose last session it was, is removed; eve is not");
  receiver.stop();
}

void test_nothing_is_sent_without_the_endpoints() {
  Transmitter tx;
  tx.subject_endpoints = false;
  Stub tx_server([&](const Request& request) { return tx.serve(request); });
  tx.url = tx_server.url();
  std::string key = write_file("no-endpoints.pem", ec_pkcs8());
  iya::saml::ReceiverOptions options = receiver_options(tx.url);
  options.pep = bare_pep(key, iya::pep::Mode::Local);
  iya::saml::SignalsReceiver receiver = iya::saml::SignalsReceiver::create(std::move(options));
  receiver.start();
  receiver.track("L1", person("urn:uuid:ada", "ada@example.com"));
  receiver.poll_once();
  receiver.untrack("L1");
  receiver.poll_once();
  expect(tx.subjects_copy().empty(), "no Add/Remove Subject endpoints: nothing is sent");
  expect(!receiver.subject_error(), "and nothing is reported");
  receiver.stop();
}

void test_verify() {
  Transmitter tx;
  Stub tx_server([&](const Request& request) { return tx.serve(request); });
  tx.url = tx_server.url();
  iya::saml::SignalsReceiver receiver = iya::saml::SignalsReceiver::create(receiver_options(tx.url));
  std::string early;
  try {
    receiver.verify("x");
  } catch (const std::exception& ex) {
    early = ex.what();
  }
  expect(!early.empty(), "verify before start is refused");
  receiver.start();
  receiver.verify("state-1");
  {
    std::lock_guard<std::mutex> lock(tx.mu);
    expect(tx.verifications.size() == 1 && text_of_j(tx.verifications[0].find("stream_id")) == receiver.stream_id() &&
               text_of_j(tx.verifications[0].find("state")) == "state-1",
           "verify posts the stream id and the state");
  }
  receiver.stop();
  Transmitter none;
  none.verification = false;
  Stub none_server([&](const Request& request) { return none.serve(request); });
  none.url = none_server.url();
  iya::saml::SignalsReceiver quiet = iya::saml::SignalsReceiver::create(receiver_options(none.url));
  quiet.start();
  std::string error;
  try {
    quiet.verify();
  } catch (const std::exception& ex) {
    error = ex.what();
  }
  expect(has(error, "no verification_endpoint"), "no verification endpoint is an error: " + error);
  quiet.stop();
}

std::string name_entry(X509_NAME* name, int nid) {
  int at = X509_NAME_get_index_by_NID(name, nid, -1);
  if (at < 0) return "";
  ASN1_STRING* data = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, at));
  return std::string(reinterpret_cast<const char*>(ASN1_STRING_get0_data(data)), static_cast<size_t>(ASN1_STRING_length(data)));
}

void test_the_sp_certificate_names_the_demo_and_its_entity_id() {
  iya::saml::KeyPair pair = iya::saml::create_service_provider_key_pair("saml2-sp-c demo SP", "http://localhost:3000/saml/metadata", 1, 2048);
  BIO* bio = BIO_new_mem_buf(pair.certificate_pem.data(), static_cast<int>(pair.certificate_pem.size()));
  X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  expect(cert != nullptr, "a certificate");
  if (!cert) return;
  X509_NAME* subject = X509_get_subject_name(cert);
  expect(name_entry(subject, NID_commonName) == "saml2-sp-c demo SP", "CN is the demo's name");
  expect(name_entry(subject, NID_organizationName) == "saml2-sp", "O=saml2-sp");
  auto* names = static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
  bool uri = false;
  for (int i = 0; names && i < sk_GENERAL_NAME_num(names); i++) {
    GENERAL_NAME* name = sk_GENERAL_NAME_value(names, i);
    if (name->type != GEN_URI) continue;
    const ASN1_STRING* text = name->d.uniformResourceIdentifier;
    uri = std::string(reinterpret_cast<const char*>(ASN1_STRING_get0_data(text)), static_cast<size_t>(ASN1_STRING_length(text))) ==
          "http://localhost:3000/saml/metadata";
  }
  expect(uri && names && sk_GENERAL_NAME_num(names) == 1, "one URI subjectAltName, the entityID");
  if (names) GENERAL_NAMES_free(names);
  X509_free(cert);
  expect(iya::saml::service_provider_subject("saml2-sp-c demo SP") == "CN=saml2-sp-c demo SP, O=saml2-sp", "the subject as printed");

  iya::saml::KeyPair fallback = iya::saml::create_service_provider_key_pair(" ", "not a uri", 1, 2048);
  bio = BIO_new_mem_buf(fallback.certificate_pem.data(), static_cast<int>(fallback.certificate_pem.size()));
  cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (!cert) return;
  expect(name_entry(X509_get_subject_name(cert), NID_commonName) == "saml2-sp service provider", "a blank name is the generic one, never a host");
  expect(X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr) == nullptr, "no subjectAltName for a non-URI");
  X509_free(cert);
}

void test_the_c_api() {
  iya_saml_error err{};
  std::string plain = config_with(J::obj());
  iya_saml_sp* sp = iya_saml_create(plain.c_str(), g_dir.c_str(), &err);
  expect(sp != nullptr, std::string("iya_saml_create: ") + err.message);
  if (!sp) return;
  iya_saml_acs_result login{};
  char* name = const_cast<char*>("alice");
  login.name_id = name;
  iya_saml_access access{"read", "order", "42", nullptr, nullptr, nullptr};
  iya_saml_decision decision{};
  expect(iya_saml_decide(sp, &login, &access, &decision, &err) == 0, "iya_saml_decide returns 0 without a pep section");
  expect(std::string(decision.kind) == "unavailable" && decision.http_status == 403 && !decision.permit &&
             has(decision.why, "no pep section is configured"),
         std::string("no section is unavailable, 403: ") + decision.kind);
  iya_saml_decision_free(&decision);
  expect(iya_saml_decide(sp, nullptr, &access, &decision, &err) == 0 && std::string(decision.kind) == "deny", "no login is a Deny");
  iya_saml_decision_free(&decision);
  iya_saml_access bad{"read", "order", "42", "[1]", nullptr, nullptr};
  expect(iya_saml_decide(sp, &login, &bad, &decision, &err) != 0 && has(err.message, "must be a JSON object"), "a resource that is not an object is refused");
  char* status = nullptr;
  expect(iya_saml_pep_status(sp, &status, &err) == 0 && status && std::string(status) == "{}", "no section: an empty status");
  iya_saml_string_free(status);
  expect(iya_saml_add_subjects(sp) == 1 && std::string(iya_saml_ssf_client_key(sp)).empty(), "the ssf defaults");
  iya_saml_sp_free(sp);

  Pdp pdp;
  Stub server([&](const Request& request) { return pdp.serve(request); });
  std::string pem = ec_pkcs8();
  std::string key = write_file("c-api.pem", pem);
  std::string central = config_with(with_pep(pep_section(key, server.url(), "central")));
  sp = iya_saml_create(central.c_str(), g_dir.c_str(), &err);
  expect(sp != nullptr, std::string("a central SP from C: ") + err.message);
  if (!sp) return;
  expect(iya_saml_decide(sp, &login, &access, &decision, &err) == 0 && decision.permit && decision.http_status == 200 &&
             std::string(decision.kind) == "permit" && decision.obligations_json && std::string(decision.obligations_json) == "[]",
         "a Permit from C is 200");
  expect(decision.advice_json && std::string(decision.advice_json) == "[]", "a Permit without advice has advice_json []");
  iya_saml_decision_free(&decision);
  expect(decision.obligations_json == nullptr && decision.advice_json == nullptr, "iya_saml_decision_free clears both arrays");
  {
    std::lock_guard<std::mutex> lock(pdp.mu);
    pdp.eval_body =
        "{\"decision\":true,\"context\":{\"xacml_decision\":\"Permit\",\"advice\":[{\"id\":\"urn:example:advice:banner\","
        "\"attributes\":[{\"id\":\"urn:example:text\",\"value\":\"be careful\"}]}]}}";
    pdp.evaluation_bodies.clear();
  }
  iya_saml_access full{"read", "order", "42", "{\"owner\":\"alice\"}", "{\"method\":\"GET\"}", "{\"ip\":\"192.0.2.1\"}"};
  expect(iya_saml_decide(sp, &login, &full, &decision, &err) == 0 && decision.permit && decision.advice_json &&
             has(decision.advice_json, "\"id\":\"urn:example:advice:banner\"") && has(decision.advice_json, "\"type\":\"urn:example:advice:banner\"") &&
             has(decision.advice_json, "be careful") && std::string(decision.obligations_json) == "[]",
         std::string("the Permit's advice reaches C: ") + (decision.advice_json ? decision.advice_json : "(null)"));
  iya_saml_decision_free(&decision);
  {
    std::lock_guard<std::mutex> lock(pdp.mu);
    expect(pdp.evaluation_bodies.size() == 1, "one evaluation for the full access");
    if (!pdp.evaluation_bodies.empty()) {
      J sent = iya::pep::Parse(pdp.evaluation_bodies.back());
      const J* resource = sent.find("resource");
      const J* action = sent.find("action");
      const J* context = sent.find("context");
      expect(resource && resource->find("properties") && text_of(resource->find("properties")->find("owner")) == "alice",
             "the resource properties are sent");
      expect(action && action->find("properties") && text_of(action->find("properties")->find("method")) == "GET",
             "the action properties are sent");
      expect(context && text_of(context->find("ip")) == "192.0.2.1" && text_of(context->find("application")) == kSp,
             "the context is sent, with the application the PEP's");
    }
    pdp.eval_body = "{\"decision\":true}";
  }
  expect(iya_saml_pep_status(sp, &status, &err) == 0 && status && has(status, "\"mode\":\"central\"") && has(status, kSp), "the status from C");
  iya_saml_string_free(status);

  Transmitter tx;
  Stub tx_server([&](const Request& request) { return tx.serve(request); });
  tx.url = tx_server.url();
  iya_saml_receiver_options options;
  iya_saml_receiver_options_init(&options);
  expect(options.add_subjects == 1, "add_subjects defaults to on");
  options.transmitter = tx.url.c_str();
  options.poll_interval_ms = 60000;
  options.tls_key = pem.c_str();
  options.pep_of = sp;
  iya_saml_receiver* clash = iya_saml_receiver_create(&options, nullptr, nullptr, nullptr, nullptr, &err);
  expect(clash == nullptr && has(err.message, "pep.assertionKey"), "the C receiver refuses the PEP's key as its TLS key");
  options.tls_key = nullptr;
  iya_saml_receiver* receiver = iya_saml_receiver_create(&options, nullptr, nullptr, nullptr, nullptr, &err);
  expect(receiver != nullptr, std::string("a C receiver: ") + err.message);
  if (receiver) {
    expect(iya_saml_receiver_start(receiver, &err) == 0, "it starts");
    expect(iya_saml_decide_session(sp, receiver, "L-none", &login, &access, &decision, &err) == 0 && std::string(decision.kind) == "deny" &&
               has(decision.why, "no signed-in session"),
           "decide_session from C: an untracked session is a Deny");
    iya_saml_decision_free(&decision);
    iya_saml_receiver_track(receiver, "L-c", "urn:uuid:alice", "", "IDP-1");
    expect(iya_saml_decide_session(sp, receiver, "L-c", &login, &access, &decision, &err) == 0 && decision.permit, "a tracked one is asked");
    iya_saml_decision_free(&decision);
    expect(iya_saml_receiver_verify(receiver, "s", &err) == 0, "verify from C");
    char text[256];
    expect(iya_saml_receiver_subject_error(receiver, text, sizeof text) == 0, "no subject error");
    iya_saml_receiver_stop(receiver);
    iya_saml_receiver_free(receiver);
  }
  iya_saml_sp_free(sp);
}

// ---------------------------------------------------------------------------
// tests/authzen/cases.json, offline.
// ---------------------------------------------------------------------------

J g_table;

std::vector<std::string> strings_of(const J* value) {
  std::vector<std::string> out;
  if (!value || value->type != JType::Array) return out;
  for (const J& item : value->a) {
    if (item.type == JType::String) out.push_back(item.s);
  }
  return out;
}


iya::saml::SamlLogin case_login(const J& c) {
  std::string name = text_of(c.find("login"));
  const J* logins = g_table.find("logins");
  const J* base = logins ? logins->find(name) : nullptr;
  iya::saml::SamlLogin login;
  if (!base) return login;
  login.name_id = text_of(base->find("nameId"));
  login.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
  login.session_index = "IDP-AZN";
  login.authn_instant = at_seconds(1760000000);
  login.issuer = kIdp;
  login.binding = "post";
  for (const J* source : {base->find("attributes"), c.find("attributes")}) {
    if (!source || source->type != JType::Object) continue;
    for (const auto& member : source->o) {
      if (member.second.type == JType::Null) login.attributes.erase(member.first);
      else login.attributes[member.first] = strings_of(&member.second);
    }
  }
  for (const J* source : {base->find("friendlyNames"), c.find("friendlyNames")}) {
    if (!source || source->type != JType::Object) continue;
    for (const auto& member : source->o) login.attribute_friendly_names[member.first] = text_of(&member.second);
  }
  const J* acr = c.find("acr");
  if (!acr) acr = base->find("acr");
  login.authn_context_class_ref = text_of(acr);
  return login;
}

iya::pep::Access case_access(const J& c) {
  const J* a = c.find("access");
  iya::pep::Access access = iya::pep::Access::Of(text_of(a->find("action")), text_of(a->find("type")), text_of(a->find("id")));
  auto object = [&](const char* key) {
    const J* found = a->find(key);
    return found && found->type == JType::Object ? *found : J::obj();
  };
  access.resource_properties = object("resource");
  access.action_properties = object("actionProperties");
  access.context = object("context");
  return access;
}

iya::pep::Decision case_ask(const iya::saml::ServiceProvider& sp, const J& c) {
  iya::saml::SamlLogin login = case_login(c);
  iya::pep::Access access = case_access(c);
  const J* session = c.find("session");
  if (!session) return sp.decide(login, access);
  iya::saml::SessionIndex index;
  if (session->s == "tracked") {
    iya::saml::SessionRecord record;
    record.local_id = "L-authzen";
    record.person = "azn";
    record.idp_session = "IDP-AZN";
    index.add(record);
  }
  return sp.decide_session(index, "L-authzen", login, access);
}

// The answer as the host sees it, compared with the table's: the decision,
// and for a Permit each obligation's type and properties in order.
bool as_expected(const iya::pep::Decision& decision, const J& expect_json, std::string& shown) {
  const char* names[] = {"Permit", "Deny", "Unavailable"};
  std::string kind = names[static_cast<int>(decision.kind)];
  shown = kind;
  if (decision.IsPermit()) {
    J list = J::arr();
    for (const iya::pep::Obligation& o : decision.obligations) {
      J one = J::obj();
      one.set("type", J::str(o.kind));
      one.set("properties", o.properties);
      list.a.push_back(one);
    }
    shown += " " + iya::pep::Stringify(list);
  }
  if (kind != text_of(expect_json.find("decision"))) return false;
  if (!decision.IsPermit()) return true;
  const J* wanted = expect_json.find("obligations");
  size_t count = wanted && wanted->type == JType::Array ? wanted->a.size() : 0;
  if (decision.obligations.size() != count) return false;
  for (size_t i = 0; i < count; i++) {
    const J& want = wanted->a[i];
    if (decision.obligations[i].kind != text_of(want.find("type"))) return false;
    const J* props = want.find("properties");
    std::string want_props = props ? iya::pep::Stringify(*props) : "{}";
    if (iya::pep::Stringify(decision.obligations[i].properties) != want_props) return false;
  }
  return true;
}

std::string policy_document(const std::string& file) { return read_file("tests/authzen/" + file); }

J pulled(const std::string& phase) {
  const J* policies = g_table.find("policies");
  auto row = [&](const char* key, bool root) {
    const J* p = policies->find(key);
    std::string doc = policy_document(text_of(p->find("xacml")));
    expect(has(doc, text_of(p->find("policyId"))), std::string("tests/authzen/") + text_of(p->find("xacml")) + " holds its policy");
    J out = J::obj();
    std::string name = text_of(p->find("name"));
    out.set("name", J::str(name.empty() ? key : name));
    out.set("policyId", *p->find("policyId"));
    out.set("kind", *p->find("kind"));
    out.set("version", J::str("1.0"));
    out.set("isRoot", J::boolean(root));
    out.set("description", J::str(""));
    out.set("document", J::str(doc));
    return out;
  };
  J list = J::arr();
  if (phase == "root") {
    list.a.push_back(row("root", true));
  } else {
    list.a.push_back(row("application", true));
    list.a.push_back(row("shared", false));
  }
  J body = J::obj();
  body.set("syncToken", J::str("azn-" + phase));
  body.set("scope", J::str("bound-application"));
  body.set("source", J::str(phase == "root" ? "root" : "application"));
  body.set("policies", list);
  body.set("withheld", J::arr());
  body.set("note", J::str(""));
  return body;
}

// The value of a quoted XML attribute in `tag`, or empty.
std::string xml_attr(const std::string& tag, const std::string& name) {
  std::string needle = name + "=\"";
  size_t at = 0;
  while ((at = tag.find(needle, at)) != std::string::npos) {
    if (at == 0 || tag[at - 1] == ' ' || tag[at - 1] == '\n' || tag[at - 1] == '\t') {
      size_t start = at + needle.size();
      size_t end = tag.find('"', start);
      return end == std::string::npos ? "" : tag.substr(start, end - start);
    }
    at += needle.size();
  }
  return "";
}

// The PIP: the table's directory, for the bare names a designator asks.
std::string pip_answer(const std::string& query) {
  std::string id;
  size_t at = query.find("subject-id\"");
  if (at != std::string::npos) {
    size_t value = query.find("<AttributeValue", at);
    size_t open = value == std::string::npos ? std::string::npos : query.find('>', value);
    size_t close = open == std::string::npos ? std::string::npos : query.find('<', open);
    if (close != std::string::npos) id = query.substr(open + 1, close - open - 1);
  }
  const J* directory = g_table.find("directory");
  const J* person = directory ? directory->find(id) : nullptr;
  std::string out = "<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\">";
  size_t from = 0;
  while ((at = query.find("<AttributeDesignator", from)) != std::string::npos) {
    size_t end = query.find('>', at);
    if (end == std::string::npos) break;
    std::string tag = query.substr(at, end - at);
    from = end;
    std::string attribute = xml_attr(tag, "AttributeId");
    const J* value = person ? person->find(attribute) : nullptr;
    if (!value || value->type != JType::String) continue;
    out += "<Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"" + xml_attr(tag, "Category") +
           "\"><Attribute AttributeId=\"" + attribute + "\" IncludeInResult=\"false\"><AttributeValue DataType=\"" +
           xml_attr(tag, "DataType") + "\">" + value->s + "</AttributeValue></Attribute></Attributes>";
  }
  out += "</PIPResponse>";
  return out;
}

void test_authzen_table() {
  g_table = iya::pep::Parse(read_file("tests/authzen/cases.json"));
  const J* cases = g_table.find("cases");
  expect(cases && cases->type == JType::Array && !cases->a.empty(), "tests/authzen/cases.json has cases");
  if (!cases) return;
  std::set<std::string> subject_roots;
  for (const J& row : g_table.find("catalogue")->a) {
    if (text_of(row.find("object")) != "subject") continue;
    std::string property = text_of(row.find("property"));
    subject_roots.insert(property.substr(0, property.find('.')));
  }
  size_t run = 0;
  for (const std::string phase : {"root", "application"}) {
    Stub server([&](const Request& request) {
      std::string path = request.path;
      if (path.compare(0, 10, "/realm/azn") == 0) path = path.substr(10);
      if (path == "/oauth2/token") return json_text(200, "{\"access_token\":\"azn-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
      if (!dpop(request)) return json_text(401, "{\"error\":\"invalid_token\"}");
      if (path == "/xacml/pep/register") return json_text(201, "{\"registered\":true,\"identity\":\"uid=pep-azn,ou=users,dc=azn\"}");
      if (path == "/xacml/pep/heartbeat") return json_text(200, "{\"acknowledged\":true,\"current\":true}");
      if (path == "/xacml/pep/authzen-catalogue") {
        J body = J::obj();
        body.set("syncToken", J::str("azn-c"));
        body.set("realm", J::str("azn"));
        body.set("rows", *g_table.find("catalogue"));
        J fga = J::arr();
        if (phase == "application") fga.a.push_back(J::str(kSp));
        body.set("fgaApplications", fga);
        J settings = J::obj();
        settings.set("obligationsProfile", J::boolean(true));
        body.set("settings", settings);
        return json_reply(200, body);
      }
      if (path == "/xacml/pep/policies") return json_reply(200, pulled(phase));
      if (path == "/xacml/pip") {
        Reply reply;
        reply.type = "application/xml";
        reply.body = pip_answer(request.body);
        return reply;
      }
      if (path == "/admin-api/pep-audit") return json_text(200, "{\"acknowledged\":0}");
      return json_text(404, "{\"error\":\"not_found\"}");
    });
    std::string key = write_file("authzen-" + phase + ".pem", ec_pkcs8());
    J section = pep_section(key, server.url() + "/realm/azn");
    section.set("supportedObligations", *g_table.find("supportedObligations"));
    iya::saml::ServiceProvider sp = iya::saml::ServiceProvider::create(config_with(with_pep(section)), g_dir);
    bool held = wait_for([&] { return sp.pep()->GetStatus().holds_policy; }, 20);
    iya::pep::Status status = sp.pep()->GetStatus();
    expect(held, "the local PEP holds the " + phase + " policies: " + status.last_error);
    expect(status.catalogue_subject_properties == subject_roots.size(),
           "every subject row of the table was read (" + phase + "): " + std::to_string(status.catalogue_subject_properties));
    for (const J& c : cases->a) {
      std::string case_phase = text_of(c.find("phase"));
      if (case_phase.empty()) case_phase = "root";
      if (case_phase != phase) continue;
      run++;
      iya::pep::Decision decision = case_ask(sp, c);
      std::string shown;
      bool ok = as_expected(decision, *c.find("expect"), shown);
      expect(ok, text_of(c.find("name")) + " [" + phase + "]: " + shown + " (" + decision.why + "), the table says " +
                     iya::pep::Stringify(*c.find("expect")));
    }
    sp.pep()->Stop();
  }
  expect(run == cases->a.size(), "every case has a phase this runner knows");
  std::cout << "authzen table: " << run << " cases\n";
}

// The differential test: every case of one phase through a central and a
// local ServiceProvider against a provisioned iya-sts, requiring central ==
// local == the table's answer. It runs only when AUTHZEN_LIVE names a settings
// file of the saml2-sp ports' shape ({"phase", "saml": <a configuration>,
// "peps": {"central": {"name", "assertionKey"}, "local": {...}}, "out"}).
// docker build --target test has no iya-sts, so there it reports and returns.
void test_authzen_live() {
  const char* path = std::getenv("AUTHZEN_LIVE");
  if (!path || !path[0]) {
    std::cout << "authzen live: AUTHZEN_LIVE is not set; the central == local run needs a provisioned iya-sts\n";
    return;
  }
  if (g_table.type != JType::Object) g_table = iya::pep::Parse(read_file("tests/authzen/cases.json"));
  J settings = iya::pep::Parse(read_file(path));
  std::string phase = text_of(settings.find("phase"));
  auto build = [&](const std::string& mode) {
    const J* pep = settings.find("peps")->find(mode);
    J config = *settings.find("saml");
    J section = J::obj();
    section.set("name", *pep->find("name"));
    section.set("mode", J::str(mode));
    section.set("assertionKey", *pep->find("assertionKey"));
    section.set("pollIntervalMs", J::integer(1000));
    section.set("heartbeatIntervalMs", J::integer(5000));
    section.set("supportedObligations", *g_table.find("supportedObligations"));
    config.set("pep", section);
    return iya::saml::ServiceProvider::create(iya::pep::Stringify(config), "");
  };
  iya::saml::ServiceProvider central = build("central");
  iya::saml::ServiceProvider local = build("local");
  for (auto* sp : {&central, &local}) {
    bool is_local = sp == &local;
    bool ready = wait_for(
        [&] {
          iya::pep::Status status = sp->pep()->GetStatus();
          return status.registered && (!is_local || status.holds_policy);
        },
        60);
    expect(ready, std::string(is_local ? "local" : "central") + " PEP ready: " + sp->pep()->GetStatus().last_error);
  }
  J mismatches = J::arr();
  size_t run = 0;
  size_t equal = 0;
  size_t expected = 0;
  for (const J& c : g_table.find("cases")->a) {
    std::string case_phase = text_of(c.find("phase"));
    if ((case_phase.empty() ? "root" : case_phase) != phase) continue;
    run++;
    iya::pep::Decision a = case_ask(central, c);
    iya::pep::Decision b = case_ask(local, c);
    std::string shown_a;
    std::string shown_b;
    bool right = as_expected(a, *c.find("expect"), shown_a) && as_expected(b, *c.find("expect"), shown_b);
    bool same = shown_a == shown_b;
    equal += same ? 1 : 0;
    expected += right ? 1 : 0;
    std::cout << (same && right ? "ok   " : "FAIL ") << text_of(c.find("name")) << ": central " << shown_a << " local " << shown_b << "\n";
    if (!(same && right)) {
      J row = J::obj();
      row.set("phase", J::str(phase));
      row.set("case", *c.find("name"));
      row.set("central", J::str(shown_a));
      row.set("centralWhy", J::str(a.why));
      row.set("local", J::str(shown_b));
      row.set("localWhy", J::str(b.why));
      row.set("expected", *c.find("expect"));
      mismatches.a.push_back(row);
    }
  }
  J report = J::obj();
  report.set("phase", J::str(phase));
  report.set("casesRun", J::integer(static_cast<int64_t>(run)));
  report.set("centralEqualsLocal", J::integer(static_cast<int64_t>(equal)));
  report.set("equalExpected", J::integer(static_cast<int64_t>(expected)));
  report.set("mismatches", mismatches);
  std::string out = text_of(settings.find("out"));
  if (!out.empty()) std::ofstream(out) << iya::pep::Stringify(report);
  expect(mismatches.a.empty(), std::to_string(mismatches.a.size()) + " of " + std::to_string(run) + " cases differ");
  central.pep()->Stop();
  local.pep()->Stop();
}

}  // namespace

int main(int, char**) {
  char pattern[] = "/tmp/saml-pep-XXXXXX";
  if (!mkdtemp(pattern)) {
    std::cerr << "mkdtemp failed\n";
    return 1;
  }
  g_dir = pattern;
  g_sp = iya::saml::create_key_pair("saml2-sp-c test SP", 30, 2048);
  g_idp = iya::saml::create_key_pair("saml2-sp-c test IdP", 30, 2048);
  g_tx_key = load_key(g_idp.private_key_pem);
  g_other_key = load_key(iya::saml::create_key_pair("saml2-sp-c test other", 30, 2048).private_key_pem);
  struct Case {
    const char* name;
    void (*run)();
  } all[] = {
      {"subject and session gate", test_subject_and_session_gate},
      {"pep section refusals", test_section_refusals},
      {"key refusals", test_key_refusals},
      {"pdpUrl hint", test_pdp_url_hint},
      {"defaults", test_defaults},
      {"local mode", test_local_mode},
      {"central mode", test_central_mode},
      {"receiver refuses the pep key", test_receiver_refuses_the_pep_key},
      {"central without a cache", test_central_without_a_cache_asks_for_no_policy_events},
      {"stream patch", test_stream_patch_adds_the_policy_event_and_the_application},
      {"subject refusal", test_subject_refusal_does_not_fail_the_receiver},
      {"from_file keeps the pep section", test_from_file_keeps_the_pep_section},
      {"bad sections", test_bad_sections},
      {"declared claims only", test_decide_sends_the_declared_claims_only},
      {"policy event reaches the pep", test_the_receiver_hands_the_policy_event_to_the_pep},
      {"stream state follows the polls", test_the_peps_stream_state_follows_the_polls},
      {"receiver tls identity", test_the_receivers_own_tls_client_identity},
      {"sign-in adds, last sign-out removes", test_sign_in_adds_and_the_last_sign_out_removes},
      {"an ended session removes the subject", test_a_session_ended_by_an_event_removes_the_subject},
      {"no subject endpoints", test_nothing_is_sent_without_the_endpoints},
      {"verify", test_verify},
      {"sp certificate", test_the_sp_certificate_names_the_demo_and_its_entity_id},
      {"c api", test_the_c_api},
      {"authzen table", test_authzen_table},
      {"authzen live central equals local", test_authzen_live},
  };
  for (const Case& c : all) {
    int before = g_failed;
    try {
      c.run();
    } catch (const std::exception& ex) {
      expect(false, std::string(c.name) + " threw: " + ex.what());
    }
    std::cout << (g_failed == before ? "ok   " : "FAIL ") << c.name << "\n";
  }
  std::string cleanup = "rm -rf '" + g_dir + "'";
  if (std::system(cleanup.c_str()) != 0) std::cerr << "could not remove " << g_dir << "\n";
  if (g_failed) {
    std::cerr << g_failed << " of " << g_checks << " pep check(s) failed\n";
    return 1;
  }
  std::cout << "pep checks passed (" << g_checks << ")\n";
  return 0;
}
