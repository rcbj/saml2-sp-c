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

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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
      return json_text(200, "{\"syncToken\":\"c1\",\"rows\":[],\"settings\":{\"obligationsProfile\":false}}");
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

struct Transmitter {
  std::mutex mu;
  std::string url;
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
      if (subject_endpoints) {
        body.set("add_subject_endpoint", J::str(url + "/ssf/subjects/add"));
        body.set("remove_subject_endpoint", J::str(url + "/ssf/subjects/remove"));
      }
      return json_reply(200, body);
    }
    if (request.path == "/jwks") return json_text(200, "{\"keys\":[]}");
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
    if (request.path.compare(0, 10, "/ssf/poll/") == 0) return json_text(200, "{\"sets\":{},\"moreAvailable\":false}");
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

std::string text_of(const J* value) { return value && value->type == JType::String ? value->s : ""; }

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
      {"authzen table", test_authzen_table},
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
