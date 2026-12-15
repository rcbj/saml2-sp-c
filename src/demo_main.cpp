// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "internal.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <sstream>
#include <thread>
#include <vector>

#include <cstdlib>
#include <exception>

namespace fs = std::filesystem;

#ifdef IYA_SAML_DEMO_FLOW
namespace iya_demo_flow {
struct Answer {
  int status = 0;
  std::string location;
  std::string body;
};
void Prepare(const std::string& config_path);
std::string Seed(const std::string& username);
Answer Call(const std::string& method, const std::string& target, const std::string& cookie);
void Shutdown();
}  // namespace iya_demo_flow
#endif

namespace {

std::atomic<int> g_stop{0};

void on_signal(int) { g_stop = 1; }

int g_port = 3000;
bool g_public_given = false;
std::string g_public_url;
std::string g_config_path;
std::string g_secret;
bool g_secure_cookies = true;
bool g_signals_off = false;
bool g_file_has_pep = false;
std::string g_ssf_transmitter;
int g_ssf_poll_ms = 0;
std::string g_receiver_state = "not configured (no ssf block in the configuration file)";
std::mutex g_live_mu;  // g_receiver_state and g_events
std::vector<std::pair<std::string, std::string>> g_events;  // type and jti of each accepted event
std::mutex g_sessions_mu;

struct Held {
  iya::saml::SamlLogin login;
  std::chrono::system_clock::time_point expires;
};

// Declared before the service provider and the receiver, so it is destroyed
// after them: the receiver's callbacks write it. main() stops the receiver
// before it returns anyway; this order is the second line of defence.
std::map<std::string, Held> g_sessions;
std::unique_ptr<iya::saml::ServiceProvider> g_sp;
std::string g_sp_error;
std::once_flag g_sp_once;
// Set once inside provider()'s call_once. A request thread reads it only
// through receiver(), which goes through that call_once first.
std::unique_ptr<iya::saml::SignalsReceiver> g_receiver;
std::thread g_receiver_thread;

// Browsers do not separate cookies by port, so two demos on one host must not share a cookie
// name: each of this demo's is named after the repository.
constexpr const char* kSessionCookie = "saml2_sp_c_sid";
constexpr const char* kPendingCookie = "saml2_sp_c_pending";
constexpr auto kSession = std::chrono::hours(8);
constexpr const char* kSessionRevoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
constexpr const char* kSignedInCsp =
    "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

void set_state(const std::string& state) {
  std::lock_guard<std::mutex> lock(g_live_mu);
  g_receiver_state = state;
}

std::string receiver_state() {
  std::lock_guard<std::mutex> lock(g_live_mu);
  return g_receiver_state;
}

std::string read_text(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return "";
  std::ostringstream buffer;
  buffer << in.rdbuf();
  return buffer.str();
}

std::string b64url(const std::string& data) {
  std::string out = iya::saml::b64_encode(data);
  for (char& c : out) {
    if (c == '+') c = '-';
    else if (c == '/') c = '_';
  }
  while (!out.empty() && out.back() == '=') out.pop_back();
  return out;
}

std::string b64url_dec(const std::string& data) {
  std::string padded = data;
  for (char& c : padded) {
    if (c == '-') c = '+';
    else if (c == '_') c = '/';
  }
  while (padded.size() % 4) padded.push_back('=');
  return iya::saml::b64_decode(padded);
}

std::string random_bytes(int n) {
  std::string out(static_cast<size_t>(n), '\0');
  RAND_bytes(reinterpret_cast<unsigned char*>(out.data()), n);
  return out;
}

std::string html_escape(const std::string& value) {
  std::string out;
  for (char c : value) {
    if (c == '&') out += "&amp;";
    else if (c == '<') out += "&lt;";
    else if (c == '>') out += "&gt;";
    else if (c == '"') out += "&quot;";
    else out.push_back(c);
  }
  return out;
}

std::string seal(const std::string& json) {
  unsigned char mac[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  HMAC(EVP_sha256(), g_secret.data(), static_cast<int>(g_secret.size()), reinterpret_cast<const unsigned char*>(json.data()), json.size(), mac, &len);
  return b64url(json) + "." + b64url(std::string(reinterpret_cast<char*>(mac), len));
}

std::string unseal(const std::string& value) {
  auto dot = value.find('.');
  if (dot == std::string::npos) return "";
  std::string raw;
  std::string sig;
  try {
    raw = b64url_dec(value.substr(0, dot));
    sig = b64url_dec(value.substr(dot + 1));
  } catch (...) {
    return "";
  }
  unsigned char mac[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  HMAC(EVP_sha256(), g_secret.data(), static_cast<int>(g_secret.size()), reinterpret_cast<const unsigned char*>(raw.data()), raw.size(), mac, &len);
  if (sig.size() != len || CRYPTO_memcmp(sig.data(), mac, len) != 0) return "";
  return raw;
}

struct UrlParts {
  std::string scheme;
  std::string host;
  std::string path;
};

UrlParts parse_http_url(const std::string& raw) {
  UrlParts out;
  auto scheme = raw.find("://");
  if (scheme == std::string::npos) return out;
  out.scheme = raw.substr(0, scheme);
  std::string rest = raw.substr(scheme + 3);
  auto slash = rest.find('/');
  out.host = slash == std::string::npos ? rest : rest.substr(0, slash);
  out.path = slash == std::string::npos ? "" : rest.substr(slash);
  return out;
}

std::string host_name(const std::string& host) {
  if (!host.empty() && host.front() == '[') {
    auto end = host.find(']');
    if (end != std::string::npos) return host.substr(1, end - 1);
  }
  auto colon = host.rfind(':');
  if (colon != std::string::npos && host.find(':') == colon) return host.substr(0, colon);
  return host;
}

std::string replace_origin(const std::string& value, const std::string& pub) {
  UrlParts base = parse_http_url(pub);
  UrlParts parsed = parse_http_url(value);
  if (base.scheme.empty() || parsed.scheme.empty()) return value;
  return base.scheme + "://" + base.host + parsed.path;
}

std::string on_port(const std::string& raw, int number) {
  UrlParts parsed = parse_http_url(raw);
  if (parsed.scheme.empty()) return raw;
  std::string host = host_name(parsed.host);
  if (host != "localhost" && host != "127.0.0.1" && host != "::1") return raw;
  std::string next = host.find(':') != std::string::npos ? "[" + host + "]" : host;
  return parsed.scheme + "://" + next + ":" + std::to_string(number) + parsed.path;
}

std::pair<std::string, std::string> endpoints_of(const std::string& entity, const std::string& acs) {
  if (g_public_given && !g_public_url.empty()) return {replace_origin(entity, g_public_url), replace_origin(acs, g_public_url)};
  return {on_port(entity, g_port), on_port(acs, g_port)};
}

iya::saml::Json read_config_json() {
  std::string raw = read_text(g_config_path);
  if (raw.empty()) return {};
  try {
    iya::saml::Json parsed = iya::saml::parse_json(raw);
    if (parsed.type != iya::saml::Json::Type::Object) return {};
    return parsed;
  } catch (...) {
    return {};
  }
}

void configure(int argc, char** argv) {
  if (const char* raw = std::getenv("PORT")) {
    int n = std::atoi(raw);
    if (n < 1 || n > 65535 || std::to_string(n) != raw) throw std::runtime_error("PORT is not a port");
    g_port = n;
  }
  if (const char* pub = std::getenv("PUBLIC_URL")) {
    g_public_url = pub;
    while (!g_public_url.empty() && g_public_url.back() == '/') g_public_url.pop_back();
    g_public_given = true;
  }
  if (const char* path = std::getenv("SAML_CONFIG")) g_config_path = path;
  for (int i = 1; i < argc; i++) {
    std::string arg = argv[i];
    if (arg == "--public-url") {
      if (i + 1 >= argc) throw std::runtime_error("--public-url needs a value");
      g_public_url = argv[++i];
      while (!g_public_url.empty() && g_public_url.back() == '/') g_public_url.pop_back();
      g_public_given = true;
    } else if (arg == "--config") {
      if (i + 1 >= argc) throw std::runtime_error("--config needs a value");
      g_config_path = argv[++i];
    } else {
      throw std::runtime_error("Unknown argument " + arg);
    }
  }
  if (g_public_given && g_public_url.empty()) throw std::runtime_error("--public-url is empty");
  if (g_config_path.empty()) g_config_path = "demo/saml.json";
  g_config_path = fs::absolute(g_config_path).string();
  if (const char* secret = std::getenv("SESSION_SECRET")) g_secret = secret;
  else g_secret = random_bytes(32);
  iya::saml::Json file = read_config_json();
  if (const iya::saml::Json* signals = file.find("signals"); signals && signals->type == iya::saml::Json::Type::Bool && !signals->b) {
    g_signals_off = true;
    g_receiver_state = "not configured (signals are off)";
  }
  if (const iya::saml::Json* ssf = file.find("ssf"); ssf && ssf->type == iya::saml::Json::Type::Object && !g_signals_off) {
    g_ssf_transmitter = ssf->str_or("transmitter");
    if (const iya::saml::Json* n = ssf->find("pollIntervalMs"); n && n->type == iya::saml::Json::Type::Number) g_ssf_poll_ms = static_cast<int>(n->num);
  }
  if (const iya::saml::Json* pep = file.find("pep"); pep && pep->type == iya::saml::Json::Type::Object) g_file_has_pep = true;
  std::string acs = file.str_or("acsUrl");
  std::string entity = file.str_or("entityId");
  if (!entity.empty() && !acs.empty()) {
    auto replaced = endpoints_of(entity, acs);
    acs = replaced.second;
  } else {
    acs = "http://localhost:" + std::to_string(g_port) + "/";
  }
  UrlParts parsed = parse_http_url(acs);
  std::string host = host_name(parsed.host);
  g_secure_cookies = parsed.scheme == "https" || host == "localhost" || host == "127.0.0.1";
}

// The local sessions whose person or email is the event subject's.
std::vector<std::string> sessions_of_subject(const iya::saml::SessionIndex& index, const std::map<std::string, std::string>& subject) {
  std::vector<std::string> out;
  auto add = [&out](const std::vector<std::string>& ids) {
    for (const std::string& id : ids) {
      if (std::find(out.begin(), out.end(), id) == out.end()) out.push_back(id);
    }
  };
  auto person = subject.find("person");
  if (person != subject.end() && !person->second.empty()) add(index.by_person(person->second));
  auto email = subject.find("email");
  if (email != subject.end() && !email->second.empty()) add(index.by_email(email->second));
  return out;
}

void start_receiver(iya::saml::ServiceProvider& sp) {
  if (sp.has_signals() && sp.signals() && !*sp.signals()) {
    set_state("not configured (signals are off)");
    return;
  }
  if (g_ssf_transmitter.empty() || g_receiver) return;
  iya::saml::ReceiverOptions options;
  options.transmitter = g_ssf_transmitter;
  options.tls_cert = sp.ssf_client_certificate().empty() ? sp.certificate_pem() : sp.ssf_client_certificate();
  options.tls_key = sp.ssf_client_key().empty() ? sp.private_key_pem() : sp.ssf_client_key();
  if (!sp.idp_ca().empty()) options.tls_ca = sp.idp_ca();
  options.description = "saml2-sp demo (" + sp.entity_id() + ")";
  options.poll_interval_ms = g_ssf_poll_ms;
  options.add_subjects = sp.add_subjects();
#if IYA_SAML_PEP
  options.pep = sp.pep();
#endif
  options.on_end_sessions = [](const std::vector<std::string>& ids, iya::saml::SignalEvent&) {
    std::lock_guard<std::mutex> lock(g_sessions_mu);
    for (const std::string& id : ids) g_sessions.erase(id);
    std::printf("ssf: ended %zu local session(s)\n", ids.size());
    std::fflush(stdout);
  };
  try {
    g_receiver = std::make_unique<iya::saml::SignalsReceiver>(iya::saml::SignalsReceiver::create(std::move(options)));
  } catch (const std::exception& ex) {
    set_state(std::string("not running: ") + ex.what());
    return;
  }
  iya::saml::SignalsReceiver* built = g_receiver.get();
  built->on("*", [built](iya::saml::SignalEvent& event) {
    {
      std::lock_guard<std::mutex> lock(g_live_mu);
      g_events.emplace_back(event.type, event.jti);
    }
    // The assertion's SessionIndex may be the assertion id rather than the
    // sign-on session the CAEP event names, so nothing matched and nothing was
    // ended. This demo then ends the sessions of the person the event is about:
    // those whose person (iss_sub) or email matches the event's subject, and no
    // one else's. An event that names neither ends nothing. Demo code, not the
    // library.
    if (event.type != kSessionRevoked || event.ended) return;
    std::vector<std::string> ids = sessions_of_subject(built->sessions(), event.subject);
    if (ids.empty()) return;
    {
      std::lock_guard<std::mutex> lock(g_sessions_mu);
      for (const std::string& id : ids) g_sessions.erase(id);
    }
    for (const std::string& id : ids) built->untrack(id);
    std::printf("ssf: session-revoked did not name a tracked IdP session; ended %zu session(s) of the person it names\n", ids.size());
    std::fflush(stdout);
  });
  g_receiver_thread = std::thread([built] {
    try {
      built->start();
      set_state("polling stream " + built->stream_id() + " at " + g_ssf_transmitter);
    } catch (const std::exception& ex) {
      set_state(std::string("not running: ") + ex.what());
      std::printf("ssf: the receiver did not start: %s\n", ex.what());
      std::fflush(stdout);
    }
  });
}

void wait_for_ssf_client_files(const iya::saml::Json& file) {
  static std::chrono::steady_clock::time_point deadline;
  static bool deadline_set = false;
  if (const iya::saml::Json* signals = file.find("signals");
      signals && signals->type == iya::saml::Json::Type::Bool && !signals->b) {
    return;
  }
  const iya::saml::Json* ssf = file.find("ssf");
  if (!ssf || ssf->type != iya::saml::Json::Type::Object) return;
  fs::path base = fs::path(g_config_path).parent_path();
  const char* members[] = {"clientKey", "clientCertificate"};
  std::string paths[2];
  int count = 0;
  for (const char* member : members) {
    std::string text = ssf->str_or(member);
    if (text.rfind("file:", 0) == 0) text = text.substr(5);
    if (text.empty() || text.find("-----BEGIN") != std::string::npos || text.rfind("env:", 0) == 0) continue;
    fs::path path(text);
    if (!path.is_absolute()) path = base / path;
    paths[count++] = path.string();
  }
  if (count == 0) return;
  if (!deadline_set) {
    double seconds = 30;
    if (const char* env = std::getenv("SSF_CLIENT_WAIT_SECONDS")) {
      char* end = nullptr;
      double parsed = std::strtod(env, &end);
      if (end != env) seconds = parsed;
    }
    if (seconds < 0) seconds = 0;
    deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(static_cast<int>(seconds * 1000));
    deadline_set = true;
  }
  for (int i = 0; i < count; ++i) {
    for (;;) {
      std::error_code ec;
      auto size = fs::file_size(paths[i], ec);
      if (!ec && fs::is_regular_file(paths[i]) && size > 0) break;
      if (std::chrono::steady_clock::now() >= deadline) return;
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
  }
}

iya::saml::ServiceProvider* provider() {
  std::call_once(g_sp_once, [] {
    try {
      iya::saml::Json file = read_config_json();
      std::map<std::string, std::string> overrides;
      std::string entity = file.str_or("entityId");
      std::string acs = file.str_or("acsUrl");
      if (!entity.empty() && !acs.empty()) {
        auto replaced = endpoints_of(entity, acs);
        overrides["entityId"] = replaced.first;
        overrides["acsUrl"] = replaced.second;
      }
      wait_for_ssf_client_files(file);
      g_sp = std::make_unique<iya::saml::ServiceProvider>(iya::saml::ServiceProvider::from_file(g_config_path, overrides));
      start_receiver(*g_sp);
    } catch (const std::exception& ex) {
      g_sp_error = ex.what();
    }
  });
  return g_sp.get();
}

// The receiver, or nullptr. Through provider()'s call_once, so a request
// thread never reads g_receiver while another thread is setting it.
iya::saml::SignalsReceiver* receiver() {
  provider();
  return g_receiver.get();
}

struct Request {
  std::string method;
  std::string path;
  std::string query;
  std::map<std::string, std::string> headers;
  std::string body;
};

std::string header_get(const Request& request, const std::string& name) {
  for (const auto& item : request.headers) {
    if (iya::saml::lower_copy(item.first) == name) return item.second;
  }
  return "";
}

std::map<std::string, std::string> cookies_of(const Request& request) {
  std::map<std::string, std::string> out;
  std::string raw = header_get(request, "cookie");
  size_t i = 0;
  while (i < raw.size()) {
    auto semi = raw.find(';', i);
    if (semi == std::string::npos) semi = raw.size();
    std::string part = iya::saml::trim_copy(raw.substr(i, semi - i));
    auto eq = part.find('=');
    if (eq != std::string::npos) out[part.substr(0, eq)] = part.substr(eq + 1);
    i = semi + 1;
  }
  return out;
}

std::string query_get(const std::string& query, const std::string& key) {
  auto values = iya::saml::query_map(query);
  auto found = values.find(key);
  return found == values.end() ? "" : found->second;
}

std::string page_tab(const std::string& query) {
  std::string tab = query_get(query, "tab");
  if (tab == "events" || tab == "pep") return tab;
  return "identity";
}

std::string cookie_header(const std::string& name, const std::string& value, const std::string& path, int max_age, const std::string& same_site) {
  std::ostringstream out;
  out << name << "=" << value << "; Path=" << path << "; Max-Age=" << max_age << "; HttpOnly";
  if (g_secure_cookies) out << "; Secure";
  out << "; SameSite=" << same_site;
  return out.str();
}

void send_all(int fd, const std::string& data) {
  size_t sent = 0;
  while (sent < data.size()) {
    ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
    if (n <= 0) return;
    sent += static_cast<size_t>(n);
  }
}

void respond(int fd, int status, const std::string& reason, const std::vector<std::pair<std::string, std::string>>& headers, const std::string& body) {
  std::ostringstream out;
  out << "HTTP/1.1 " << status << " " << reason << "\r\n";
  out << "content-length: " << body.size() << "\r\n";
  out << "connection: close\r\n";
  for (const auto& header : headers) out << header.first << ": " << header.second << "\r\n";
  out << "\r\n";
  send_all(fd, out.str());
  send_all(fd, body);
}

void write_page(int fd, const std::string& title, const std::string& body, int status, bool signed_in_policy = false, const std::string& scripts = "") {
  std::string html = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>" + html_escape(title) +
                     "</title><link rel=\"stylesheet\" href=\"/styles.css\">" + scripts + "</head><body>" + body + "</body></html>";
  std::string reason = "Error";
  if (status == 200) reason = "OK";
  else if (status == 401) reason = "Unauthorized";
  else if (status == 403) reason = "Forbidden";
  std::vector<std::pair<std::string, std::string>> headers{{"content-type", "text/html; charset=utf-8"}};
  if (signed_in_policy) headers.emplace_back("content-security-policy", kSignedInCsp);
  respond(fd, status, reason, headers, html);
}

std::string site_nav() {
  return "<nav class=\"page-tabs\" aria-label=\"Demo pages\"><a href=\"/\">Demo home</a>"
         "<a href=\"/attribute-protected\">Attribute-protected</a><a href=\"/orders/42\">Order 42</a></nav>";
}

std::string section_tabs(const std::string& active, size_t count) {
  auto link = [&](const std::string& id, const std::string& label) {
    std::string selected = id == active ? "true" : "false";
    return "<a class=\"page-tab\" role=\"tab\" href=\"/?tab=" + id + "\" aria-selected=\"" + selected + "\">" + label + "</a>";
  };
  std::string shown = count == 0 ? std::string() : std::to_string(count);
  std::string events = "CAEP &amp; RISC events <span class=\"count\" id=\"signal-count\">" + shown + "</span>";
  return "<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">" + link("identity", "Identity") +
         link("events", events) + link("pep", "Policy enforcement") + "</nav>";
}

std::string dash() { return "\u2014"; }

std::string format_millis(uint64_t ms, bool ago) {
  uint64_t s = ms / 1000;
  if (s == 0) return ago ? "just now" : "now";
  std::string text;
  if (s < 120) text = std::to_string(s) + " s";
  else if (s < 7200) text = std::to_string(s / 60) + " min " + std::to_string(s % 60) + " s";
  else text = std::to_string(s / 3600) + " h " + std::to_string((s % 3600) / 60) + " min";
  return ago ? text + " ago" : "in " + text;
}

std::string format_micros(uint64_t micros) {
  if (micros >= 1000) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.1f ms", static_cast<double>(micros) / 1000.0);
    return buf;
  }
  return std::to_string(micros) + " \u00b5s";
}

bool as_u64(const iya::saml::Json* v, uint64_t& out) {
  if (v == nullptr || v->type != iya::saml::Json::Type::Number) return false;
  std::string text = v->text.empty() ? std::to_string(static_cast<long long>(v->num)) : v->text;
  if (text.empty() || text[0] == '-') return false;
  char* end = nullptr;
  errno = 0;
  unsigned long long n = std::strtoull(text.c_str(), &end, 10);
  if (end == text.c_str() || *end != '\0' || errno == ERANGE) return false;
  out = static_cast<uint64_t>(n);
  return true;
}

const iya::saml::Json* pick(const iya::saml::Json& status, const char* primary, const char* fallback = nullptr) {
  const iya::saml::Json* v = status.find(primary);
  if (v != nullptr && v->type != iya::saml::Json::Type::Null) return v;
  if (fallback == nullptr) return v;
  const iya::saml::Json* w = status.find(fallback);
  if (w != nullptr && w->type != iya::saml::Json::Type::Null) return w;
  return v != nullptr ? v : w;
}

std::string show(const iya::saml::Json* v) {
  if (v == nullptr || v->type == iya::saml::Json::Type::Null) return dash();
  if (v->type == iya::saml::Json::Type::Bool) return v->b ? "yes" : "no";
  if (v->type == iya::saml::Json::Type::String) return v->text.empty() ? dash() : v->text;
  if (v->type == iya::saml::Json::Type::Number) {
    if (!v->text.empty()) return v->text;
    return std::to_string(static_cast<long long>(v->num));
  }
  return dash();
}

std::string show_key(const iya::saml::Json& status, const char* key) { return show(pick(status, key)); }

std::string raw_string(const iya::saml::Json* v) {
  if (v == nullptr || v->type != iya::saml::Json::Type::String) return {};
  return v->text;
}

std::string ago(const iya::saml::Json& status, const char* ms_key, const char* plain, bool past) {
  uint64_t n = 0;
  if (!as_u64(pick(status, ms_key, plain), n)) return dash();
  return format_millis(n, past);
}

std::string micros_of(const iya::saml::Json& status, const char* key) {
  uint64_t n = 0;
  if (!as_u64(pick(status, key), n)) return dash();
  return format_micros(n);
}

std::string pep_row(const std::string& label, const std::string& value) {
  return "<tr><th>" + html_escape(label) + "</th><td>" + html_escape(value) + "</td></tr>";
}

std::string pep_pane(const char* id, const char* title, const std::string& rows) {
  return std::string("<details class=\"card pane\" id=\"") + id + "\" open><summary><h2>" + html_escape(title) +
         "</h2></summary><table class=\"facts\">" + rows + "</table></details>";
}

// Denied is the refused counter alone. Unavailable is its own row.
std::string policy_panes(const iya::saml::Json& status) {
  bool local = raw_string(pick(status, "mode")) == "local";
  std::string decisions;
  decisions += pep_row("Decisions", show_key(status, "decisions"));
  decisions += pep_row("Allowed", show_key(status, "allowed"));
  decisions += pep_row("Denied", show_key(status, "refused"));
  decisions += pep_row("Unavailable (no decision; refused)", show_key(status, "unavailable"));
  decisions += pep_row("Stopped by an obligation", show_key(status, "undischargeable"));
  decisions += pep_row("Mean time per decision", micros_of(status, "meanDecisionMicros"));
  decisions += pep_row("Slowest decision", micros_of(status, "maxDecisionMicros"));
  if (!local) {
    decisions += pep_row("Permit cache", show_key(status, "permitCacheEntries") + " held, " +
                                            show_key(status, "permitCacheHits") + " answered from it");
  }
  std::string policy;
  policy += pep_row("Policies held", local ? show_key(status, "policyCount") : "\u2014 (central mode: iya-sts decides)");
  policy += pep_row("Last policy update", ago(status, "sincePolicyUpdateMs", "sincePolicyUpdate", true));
  policy += pep_row("Last pull (changed or not)", ago(status, "sinceLastPullMs", "sinceLastPull", true));
  policy += pep_row("Next scheduled pull", ago(status, "untilNextPullMs", "untilNextPull", false));
  policy += pep_row("Pulls", show_key(status, "pulls") + " (" + show_key(status, "pullsChanged") + " brought changes, " +
                                 show_key(status, "pullFailures") + " failed)");
  policy += pep_row("Policy-change events",
                    show_key(status, "eventsReceived") + " acted on, " + show_key(status, "eventsIgnored") +
                        " for another PEP; last " + ago(status, "sinceLastEventMs", "sinceLastEvent", true));
  policy += pep_row("Catalogue claims sent", show_key(status, "catalogueSubjectProperties"));
  if (local) policy += pep_row("Policy set version", show_key(status, "syncToken"));
  policy += pep_row("Catalogue version", show_key(status, "catalogueToken"));
  std::string up = ago(status, "uptimeMs", "uptime", false);
  if (up.compare(0, 3, "in ") == 0) up.erase(0, 3);
  std::string pep;
  pep += pep_row("Name", show_key(status, "name"));
  pep += pep_row("Mode", show_key(status, "mode"));
  pep += pep_row("Application", show_key(status, "application"));
  pep += pep_row("iya-sts", show_key(status, "pdpUrl"));
  pep += pep_row("Registered", show_key(status, "registered"));
  pep += pep_row("Running", show_key(status, "running") + " (up " + up + ")");
  pep += pep_row("Policy-change events on the stream", show_key(status, "eventStream"));
  pep += pep_row("Protocol version", show_key(status, "protocolVersion"));
  pep += pep_row("Key thumbprint", show_key(status, "keyThumbprint"));
  std::string control;
  control += pep_row("Heartbeats", show_key(status, "heartbeats") + " (" + show_key(status, "heartbeatFailures") + " failed)");
  control += pep_row("Last heartbeat", ago(status, "sinceLastHeartbeatMs", "sinceLastHeartbeat", true));
  control += pep_row("Next heartbeat", ago(status, "untilNextHeartbeatMs", "untilNextHeartbeat", false));
  control += pep_row("Registrations", show_key(status, "registrations"));
  control += pep_row("Decision records", show_key(status, "recordsQueued") + " queued, " + show_key(status, "recordsShipped") +
                                            " sent, " + show_key(status, "recordsDropped") + " dropped");
  std::string out = "<h2>Policy enforcement</h2>";
  std::string err = raw_string(pick(status, "lastError"));
  if (!err.empty()) {
    out += "<details class=\"card pane\" id=\"pep-problems\" open><summary><h2>Problems</h2></summary><p class=\"problem\">" +
           html_escape(err) + "</p></details>";
  }
  out += pep_pane("pep-decisions", "Decisions", decisions);
  out += pep_pane("pep-cached-policy", "Cached policy", policy);
  out += pep_pane("pep-the-pep", "The PEP", pep);
  out += pep_pane("pep-control-plane", "Control plane", control);
  return out;
}

std::string pep_fragment() {
  std::string err = g_sp ? "" : g_sp_error;
  iya::saml::Json state = iya::saml::pep_status_of(g_sp.get(), true, err);
  if (state.type != iya::saml::Json::Type::Object)
    return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
  return policy_panes(state);
}

std::string events_panel(const std::string& verify) {
  std::vector<std::pair<std::string, std::string>> copy;
  std::string state;
  {
    std::lock_guard<std::mutex> lock(g_live_mu);
    copy = g_events;
    state = g_receiver_state;
  }
  std::string notice;
  if (verify == "sent") {
    notice = "<p class=\"notice\">A verification event was requested; it appears below when the transmitter sends it.</p>";
  } else if (verify == "refused") {
    notice = "<p class=\"problem\">The transmitter refused the verification request.</p>";
  }
  std::string items;
  for (auto it = copy.rbegin(); it != copy.rend(); ++it) {
    items += "<li class=\"log-item\"><p>" + html_escape(it->first) + "</p>";
    if (!it->second.empty()) items += "<p><small>jti " + html_escape(it->second) + "</small></p>";
    items += "</li>";
  }
  if (items.empty()) items = "<li class=\"empty\">No CAEP or RISC event yet.</li>";
  return notice + "<p><small>Shared Signals: " + html_escape(state) + "</small></p>" +
         "<form method=\"post\" action=\"/signals/verify\"><button type=\"submit\">Request verification event</button></form>" +
         "<ul class=\"log\" id=\"log\">" + items + "</ul>";
}

std::string acs_path(iya::saml::ServiceProvider& sp) {
  UrlParts parsed = parse_http_url(sp.acs_url());
  return parsed.path.empty() ? "/" : parsed.path;
}

bool current_session(const std::string& sid, Held* out) {
  if (sid.empty()) return false;
  std::lock_guard<std::mutex> lock(g_sessions_mu);
  auto found = g_sessions.find(sid);
  if (found == g_sessions.end() || std::chrono::system_clock::now() > found->second.expires) {
    if (found != g_sessions.end()) g_sessions.erase(found);
    return false;
  }
  *out = found->second;
  return true;
}

void handle(int fd, const Request& request) {
  if (request.path == "/healthz") {
    respond(fd, 200, "OK", {{"content-type", "text/plain"}}, "ok");
    return;
  }
  if (request.path == "/live-status" && request.method == "GET") {
    // signedIn, subject, receiver state and the accepted events. Never an assertion or a token.
    provider();
    auto cookies = cookies_of(request);
    Held current;
    bool signed_in = current_session(cookies[kSessionCookie], &current);
    iya::saml::Json out;
    out.type = iya::saml::Json::Type::Object;
    iya::saml::Json flag;
    flag.type = iya::saml::Json::Type::Bool;
    flag.b = signed_in;
    out.fields.emplace_back("signedIn", flag);
    iya::saml::Json subject;
    if (signed_in) {
      subject.type = iya::saml::Json::Type::String;
      subject.text = current.login.name_id;
    }
    out.fields.emplace_back("subject", subject);
    iya::saml::Json list;
    list.type = iya::saml::Json::Type::Array;
    {
      std::lock_guard<std::mutex> lock(g_live_mu);
      iya::saml::Json state;
      state.type = iya::saml::Json::Type::String;
      state.text = g_receiver_state;
      out.fields.emplace_back("receiver", state);
      for (const auto& item : g_events) {
        iya::saml::Json row;
        row.type = iya::saml::Json::Type::Object;
        iya::saml::Json type;
        type.type = iya::saml::Json::Type::String;
        type.text = item.first;
        iya::saml::Json jti;
        jti.type = iya::saml::Json::Type::String;
        jti.text = item.second;
        row.fields.emplace_back("type", type);
        row.fields.emplace_back("jti", jti);
        list.items.push_back(row);
      }
    }
    out.fields.emplace_back("events", list);
    if (g_file_has_pep) {
      std::string err = g_sp ? "" : g_sp_error;
      out.fields.emplace_back("pep", iya::saml::pep_status_of(g_sp.get(), true, err));
    }
    respond(fd, 200, "OK", {{"content-type", "application/json"}, {"cache-control", "no-store"}}, iya::saml::json_dump(out));
    return;
  }
  if (request.path == "/styles.css" || request.path == "/app.js" || request.path == "/pep.js") {
    std::string file = "demo/public/app.js";
    if (request.path == "/styles.css") file = "demo/public/styles.css";
    else if (request.path == "/pep.js") file = "demo/public/pep.js";
    std::string body = read_text(file);
    std::string type = request.path == "/styles.css" ? "text/css; charset=utf-8" : "text/javascript; charset=utf-8";
    respond(fd, body.empty() ? 404 : 200, body.empty() ? "Not Found" : "OK", {{"content-type", type}}, body);
    return;
  }
  if (request.path == "/saml/metadata") {
    iya::saml::ServiceProvider* sp = provider();
    if (!sp) {
      respond(fd, 500, "Internal Server Error", {{"content-type", "text/plain"}}, g_sp_error);
      return;
    }
    respond(fd, 200, "OK", {{"content-type", "application/samlmetadata+xml"}}, sp->metadata());
    return;
  }
  if (request.path == "/" && request.method == "GET") {
    std::string problem;
    iya::saml::ServiceProvider* sp = provider();
    if (!sp) problem = "The service provider is not configured yet: " + g_sp_error + ". Run the setup script (python scripts/configure_iya_sts.py).";
    auto cookies = cookies_of(request);
    Held current;
    bool signed_in = current_session(cookies[kSessionCookie], &current);
    std::string body = site_nav() + "<h1>SAML service provider</h1>";
    if (!problem.empty() && !signed_in) body += "<p class=\"problem\">" + html_escape(problem) + "</p>";
    std::string scripts;
    if (signed_in) {
      std::string tab = page_tab(request.query);
      size_t count = 0;
      {
        std::lock_guard<std::mutex> lock(g_live_mu);
        count = g_events.size();
      }
      std::string panel = "<p>Signed in as <strong>" + html_escape(iya::saml::display_name(current.login)) + "</strong> (" +
                          html_escape(current.login.binding) + ").</p>";
      if (tab == "events") panel = events_panel(query_get(request.query, "verify"));
      else if (tab == "pep") {
        if (g_file_has_pep) {
          panel = "<div id=\"pep-panel\">" + pep_fragment() + "</div>";
          scripts = "<script src=\"/pep.js\"></script>";
        } else {
          panel = "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
        }
      }
      body += section_tabs(tab, count) + "<div role=\"tabpanel\" id=\"panel\" data-tab=\"" + tab + "\">" + panel + "</div>";
      body += "<form method=\"post\" action=\"/logout\"><button type=\"submit\">Log out</button></form>";
    } else {
      body += "<p>Shared Signals: " + html_escape(receiver_state()) + "</p>";
      if (problem.empty()) body += "<p><a href=\"/login\">Sign in</a></p>";
    }
    write_page(fd, "saml2-sp", body, 200, signed_in, scripts);
    return;
  }
  if (request.path == "/login" && request.method == "GET") {
    iya::saml::ServiceProvider* sp = provider();
    if (!sp) {
      write_page(fd, "Sign-in", "<h1>Sign-in is not available</h1><p class=\"problem\">" + html_escape(g_sp_error) + "</p>", 500);
      return;
    }
    std::string asked = query_get(request.query, "binding");
    iya::saml::LoginOptions options;
    options.relay_state = "/";
    options.nonce = b64url(random_bytes(16));
    options.force_authn = query_get(request.query, "force") == "1";
    if (asked == "post" || asked == "redirect" || asked == "artifact") options.response_binding = asked;
    try {
      iya::saml::LoginRequest made = sp->login(options);
      std::string pending = std::string("{\"ids\":[\"") + made.id + "\"]}";
      std::vector<std::pair<std::string, std::string>> headers{{"set-cookie", cookie_header(kPendingCookie, seal(pending), acs_path(*sp), 600, "None")}};
      if (made.binding == "redirect") {
        headers.push_back({"referrer-policy", "no-referrer"});
        headers.push_back({"location", made.url});
        respond(fd, 302, "Found", headers, "");
        return;
      }
      UrlParts origin = parse_http_url(made.url);
      headers.push_back({"content-security-policy", "default-src 'none'; script-src 'nonce-" + options.nonce + "'; form-action " + origin.scheme + "://" + origin.host +
                                                         "; frame-ancestors 'none'; base-uri 'none'"});
      headers.push_back({"content-type", "text/html; charset=utf-8"});
      respond(fd, 200, "OK", headers, made.html);
    } catch (const std::exception& ex) {
      write_page(fd, "Sign-in", "<h1>Sign-in failed</h1><p class=\"problem\">" + html_escape(ex.what()) + "</p>", 400);
    }
    return;
  }
  if (request.path == "/saml/acs" && (request.method == "GET" || request.method == "POST")) {
    iya::saml::ServiceProvider* sp = provider();
    if (!sp) {
      write_page(fd, "Sign-in failed", "<h1>Sign-in failed</h1><p class=\"problem\">" + html_escape(g_sp_error) + "</p>", 400);
      return;
    }
    auto cookies = cookies_of(request);
    std::string pending = unseal(cookies.count(kPendingCookie) ? cookies[kPendingCookie] : "");
    std::vector<std::string> ids;
    try {
      if (!pending.empty()) {
        iya::saml::Json parsed = iya::saml::parse_json(pending);
        if (const iya::saml::Json* list = parsed.find("ids"); list && list->type == iya::saml::Json::Type::Array) {
          for (const iya::saml::Json& item : list->items) {
            if (item.type == iya::saml::Json::Type::String) ids.push_back(item.text);
          }
        }
      }
    } catch (...) {
    }
    std::string raw = request.path;
    if (!request.query.empty()) raw += "?" + request.query;
    try {
      iya::saml::SamlLogin login = sp->acs(request.method, raw, request.method == "POST" ? request.body : "", ids);
      std::string sid = b64url(random_bytes(32));
      auto until = std::chrono::system_clock::now() + kSession;
      if (login.session_not_on_or_after && *login.session_not_on_or_after < until) until = *login.session_not_on_or_after;
      iya::saml::SamlLogin tracked = login;
      {
        // Tracked under the same lock as the insert, as logout untracks under
        // it, so a sign-out racing the sign-in cannot leave a tracked session
        // the table no longer holds.
        std::lock_guard<std::mutex> lock(g_sessions_mu);
        g_sessions[sid] = Held{std::move(login), until};
        if (iya::saml::SignalsReceiver* signals = receiver()) signals->track(sid, tracked, until);
      }
      std::printf("signed in %s by %s (assertion %s)\n", tracked.name_id.c_str(), tracked.binding.c_str(), tracked.assertion_id.c_str());
      std::fflush(stdout);
      int max_age = static_cast<int>(std::chrono::duration_cast<std::chrono::seconds>(until - std::chrono::system_clock::now()).count());
      if (max_age < 0) max_age = 0;
      respond(fd, 303, "See Other",
              {{"set-cookie", cookie_header(kPendingCookie, "", acs_path(*sp), 0, "None")},
               {"set-cookie", cookie_header(kSessionCookie, sid, "/", max_age, "Lax")},
               {"location", "/"}},
              "");
    } catch (const std::exception& ex) {
      respond(fd, 400, "Bad Request",
              {{"set-cookie", cookie_header(kPendingCookie, "", acs_path(*sp), 0, "None")}, {"content-type", "text/html; charset=utf-8"}},
              "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign-in failed</title><link rel=\"stylesheet\" href=\"/styles.css\"></head><body><h1>Sign-in failed</h1><p class=\"problem\">" +
                  html_escape(ex.what()) + "</p><p><a href=\"/\">Start again</a></p></body></html>");
    }
    return;
  }
  if (request.path == "/signals/verify" && request.method == "POST") {
    auto cookies = cookies_of(request);
    Held current;
    if (!current_session(cookies.count(kSessionCookie) ? cookies[kSessionCookie] : "", &current)) {
      respond(fd, 303, "See Other", {{"location", "/"}, {"cache-control", "no-store"}}, "");
      return;
    }
    std::string outcome = "refused";
    if (iya::saml::SignalsReceiver* signals = receiver()) {
      try {
        signals->verify(b64url(random_bytes(8)));
        try {
          signals->poll_once();
        } catch (const std::exception&) {
        }
        outcome = "sent";
      } catch (const std::exception& ex) {
        std::printf("ssf: verification request refused: %s\n", ex.what());
        std::fflush(stdout);
      }
    }
    respond(fd, 303, "See Other", {{"location", "/?tab=events&verify=" + outcome}, {"cache-control", "no-store"}}, "");
    return;
  }
  if (request.path == "/logout" && request.method == "POST") {
    auto cookies = cookies_of(request);
    std::string sid = cookies.count(kSessionCookie) ? cookies[kSessionCookie] : "";
    if (!sid.empty()) {
      iya::saml::SignalsReceiver* signals = receiver();
      std::lock_guard<std::mutex> lock(g_sessions_mu);
      g_sessions.erase(sid);
      if (signals) signals->untrack(sid);
    }
    respond(fd, 303, "See Other", {{"set-cookie", cookie_header(kSessionCookie, "", "/", 0, "Lax")}, {"location", "/"}}, "");
    return;
  }
  std::string protected_type;
  std::string protected_id;
  bool is_protected = false;
  if (request.path == "/attribute-protected") {
    is_protected = true;
    protected_type = "attribute-protected";
    protected_id = "attr1";
  } else if (request.path.size() > 8 && request.path.compare(0, 8, "/orders/") == 0) {
    std::string rest = request.path.substr(8);
    if (!rest.empty() && rest.find('/') == std::string::npos) {
      is_protected = true;
      protected_type = "order";
      protected_id = rest;
    }
  }
  if (is_protected) {
    auto cookies = cookies_of(request);
    std::string sid = cookies.count(kSessionCookie) ? cookies[kSessionCookie] : "";
    Held current;
    // A missing session is 401 before the service provider is loaded, so an empty configuration still says sign in.
    if (!current_session(sid, &current)) {
      write_page(fd, "Sign in first", site_nav() + "<h1>Sign in first</h1><p><a href=\"/login\">Sign in</a></p>", 401);
      return;
    }
    iya::saml::ServiceProvider* sp = provider();
    if (!sp) {
      write_page(fd, "Not allowed",
                 site_nav() + "<h1>Not allowed</h1><p class=\"problem\">No decision could be asked for: the service provider is not configured</p>", 403, true);
      return;
    }
    std::string action = request.method == "GET" ? "read" : "write";
    bool permitted = false;
    bool denied = false;
    std::string why = "no pep section is configured";
#if IYA_SAML_PEP
    iya::pep::Access access = iya::pep::Access::Of(action, protected_type, protected_id);
    iya::pep::Decision decision = iya::pep::Decision::Unavailable(why);
    if (iya::saml::SignalsReceiver* signals = receiver()) decision = sp->decide_session(signals->sessions(), sid, current.login, access);
    else if (sp->pep()) decision = sp->decide(current.login, access);
    permitted = decision.IsPermit();
    denied = decision.kind == iya::pep::DecisionKind::Deny;
    why = decision.why;
#endif
    std::string title;
    std::string inner;
    std::string note =
        "<p><small>The policy permits read on attribute-protected when attr1 is abc123. The PEP asked the PIP; the value is not in the assertion.</small></p>";
    if (protected_type == "attribute-protected") {
      if (permitted) {
        title = "Attribute-protected";
        inner = "<h1>Allowed</h1><p class=\"notice\">The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>" + note;
      } else if (denied) {
        title = "Forbidden";
        inner = "<h1>Not allowed</h1><p class=\"problem\">The PEP denied it: " + html_escape(why) + "</p>" + note;
      } else {
        title = "Forbidden";
        inner = "<h1>No decision</h1><p class=\"problem\">The PEP could not decide: " + html_escape(why) + "</p>";
      }
    } else if (permitted) {
      title = "Order " + protected_id;
      inner = "<h1>Order " + html_escape(protected_id) + "</h1><p>The PEP permitted <code>" + html_escape(action) + "</code>.</p>";
    } else if (denied) {
      title = "Forbidden";
      inner = "<h1>Not allowed</h1><p class=\"problem\">The PEP denied <code>" + html_escape(action) + "</code> on order " + html_escape(protected_id) +
              ": " + html_escape(why) + "</p>";
    } else {
      title = "Forbidden";
      inner = "<h1>No decision</h1><p class=\"problem\">The PEP could not decide: " + html_escape(why) + "</p>";
    }
    std::string who = "<p>Signed in as <strong>" + html_escape(iya::saml::display_name(current.login)) + "</strong>.</p>";
    write_page(fd, title, site_nav() + who + inner, (permitted ? 200 : 403), true);
    return;
  }
  if (request.path == "/pep-status" && request.method == "GET") {
    auto cookies = cookies_of(request);
    Held current;
    if (!current_session(cookies.count(kSessionCookie) ? cookies[kSessionCookie] : "", &current)) {
      respond(fd, 401, "Unauthorized", {{"content-type", "application/json"}, {"cache-control", "no-store"}}, "{\"signedIn\": false}");
      return;
    }
    provider();
    iya::saml::Json body;
    body.type = iya::saml::Json::Type::Object;
    std::string err = g_sp ? "" : g_sp_error;
    body.fields.emplace_back("pep", iya::saml::pep_status_of(g_sp.get(), g_file_has_pep, g_file_has_pep ? err : ""));
    respond(fd, 200, "OK", {{"content-type", "application/json"}, {"cache-control", "no-store"}}, iya::saml::json_dump(body));
    return;
  }
  if (request.path == "/pep-status.html" && request.method == "GET") {
    auto cookies = cookies_of(request);
    Held current;
    if (!current_session(cookies.count(kSessionCookie) ? cookies[kSessionCookie] : "", &current)) {
      respond(fd, 401, "Unauthorized", {{"content-type", "text/plain; charset=utf-8"}}, "Sign in first");
      return;
    }
    provider();
    respond(fd, 200, "OK", {{"content-type", "text/html; charset=utf-8"}, {"cache-control", "no-store"}}, pep_fragment());
    return;
  }
  respond(fd, 404, "Not Found", {{"content-type", "text/plain"}}, "not found");
}

// Each connection gets this long, in all, to send its request. Every recv and
// send also times out (kIoTimeout, set on the socket), so a client that stops
// sending, or stops reading, holds one worker for at most that long and the
// others keep serving.
constexpr auto kRequestDeadline = std::chrono::seconds(30);
constexpr int kIoTimeoutSeconds = 10;
constexpr int kWorkers = 8;
constexpr size_t kMaxWaiting = 64;

bool past(std::chrono::steady_clock::time_point deadline) { return std::chrono::steady_clock::now() > deadline; }

std::string read_headers(int fd, std::chrono::steady_clock::time_point deadline) {
  std::string data;
  char buf[1024];
  while (data.find("\r\n\r\n") == std::string::npos && data.size() < 65536 && !past(deadline)) {
    ssize_t n = ::recv(fd, buf, sizeof buf, 0);
    if (n <= 0) break;
    data.append(buf, static_cast<size_t>(n));
  }
  return data;
}

void serve(int fd) {
  auto deadline = std::chrono::steady_clock::now() + kRequestDeadline;
  std::string incoming = read_headers(fd, deadline);
  auto split = incoming.find("\r\n\r\n");
  if (split == std::string::npos) return;
  std::string head = incoming.substr(0, split);
  std::string rest = incoming.substr(split + 4);
  std::istringstream lines(head);
  std::string start;
  std::getline(lines, start);
  if (!start.empty() && start.back() == '\r') start.pop_back();
  Request request;
  {
    std::istringstream parts(start);
    std::string target;
    parts >> request.method >> target;
    auto q = target.find('?');
    request.path = q == std::string::npos ? target : target.substr(0, q);
    request.query = q == std::string::npos ? "" : target.substr(q + 1);
  }
  std::string line;
  while (std::getline(lines, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    auto colon = line.find(':');
    if (colon == std::string::npos) continue;
    request.headers[iya::saml::trim_copy(line.substr(0, colon))] = iya::saml::trim_copy(line.substr(colon + 1));
  }
  size_t length = 0;
  try {
    length = static_cast<size_t>(std::stoul(header_get(request, "content-length")));
  } catch (...) {
    length = 0;
  }
  if (length > 512 * 1024) length = 512 * 1024;
  request.body = rest.substr(0, std::min(rest.size(), length));
  while (request.body.size() < length && !past(deadline)) {
    char buf[4096];
    ssize_t n = ::recv(fd, buf, sizeof buf, 0);
    if (n <= 0) break;
    request.body.append(buf, static_cast<size_t>(n));
  }
  if (request.body.size() > length) request.body.resize(length);
  handle(fd, request);
}

#ifdef IYA_SAML_DEMO_FLOW
void FlowPrepare(const std::string& config_path) {
  ::setenv("SAML_CONFIG", config_path.c_str(), 1);
  ::unsetenv("PUBLIC_URL");
  ::unsetenv("PORT");
  configure(0, nullptr);
  if (provider() == nullptr) throw std::runtime_error(g_sp_error.empty() ? "the service provider did not start" : g_sp_error);
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  std::string state;
  while (std::chrono::steady_clock::now() < deadline) {
    {
      std::lock_guard<std::mutex> lock(g_live_mu);
      state = g_receiver_state;
    }
    if (state.find("polling stream") != std::string::npos) {
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
      return;
    }
    if (state.find("not running") != std::string::npos) throw std::runtime_error(state);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  throw std::runtime_error("the receiver did not poll: " + state);
}

std::string FlowSeed(const std::string& username) {
  if (g_receiver == nullptr) throw std::runtime_error("the receiver is not running");
  iya::saml::SamlLogin login;
  login.name_id = username;
  login.binding = "post";
  login.issuer = "https://idp.saml-sp.test";
  login.authn_context_class_ref = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
  login.attributes["username"] = {username};
  login.authn_instant = std::chrono::system_clock::now();
  std::string sid = b64url(random_bytes(18));
  auto until = std::chrono::system_clock::now() + std::chrono::hours(1);
  {
    std::lock_guard<std::mutex> lock(g_sessions_mu);
    g_sessions[sid] = Held{login, until};
  }
  g_receiver->track(sid, login, until);
  return std::string(kSessionCookie) + "=" + sid;
}

iya_demo_flow::Answer FlowCall(const std::string& method, const std::string& target, const std::string& cookie) {
  int sv[2] = {-1, -1};
  if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) throw std::runtime_error("socketpair");
  std::string raw;
  std::thread reader([&] {
    char buf[4096];
    std::string got;
    while (true) {
      ssize_t n = ::recv(sv[1], buf, sizeof buf, 0);
      if (n <= 0) break;
      got.append(buf, buf + n);
    }
    raw = std::move(got);
  });
  Request request;
  request.method = method;
  auto q = target.find('?');
  request.path = q == std::string::npos ? target : target.substr(0, q);
  request.query = q == std::string::npos ? std::string() : target.substr(q + 1);
  if (!cookie.empty()) request.headers["cookie"] = cookie;
  std::exception_ptr failed;
  try {
    handle(sv[0], request);
  } catch (...) {
    failed = std::current_exception();
  }
  ::shutdown(sv[0], SHUT_WR);
  reader.join();
  ::close(sv[0]);
  ::close(sv[1]);
  if (failed) std::rethrow_exception(failed);
  iya_demo_flow::Answer answer;
  auto head_end = raw.find("\r\n\r\n");
  std::string head = head_end == std::string::npos ? raw : raw.substr(0, head_end);
  answer.body = head_end == std::string::npos ? std::string() : raw.substr(head_end + 4);
  auto line_end = head.find("\r\n");
  std::string start = line_end == std::string::npos ? head : head.substr(0, line_end);
  auto sp1 = start.find(' ');
  auto sp2 = sp1 == std::string::npos ? std::string::npos : start.find(' ', sp1 + 1);
  if (sp1 != std::string::npos) {
    std::string code = sp2 == std::string::npos ? start.substr(sp1 + 1) : start.substr(sp1 + 1, sp2 - sp1 - 1);
    answer.status = std::atoi(code.c_str());
  }
  size_t at = line_end == std::string::npos ? head.size() : line_end + 2;
  while (at < head.size()) {
    auto nl = head.find("\r\n", at);
    std::string line = head.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
    auto colon = line.find(':');
    if (colon != std::string::npos) {
      std::string name = iya::saml::lower_copy(iya::saml::trim_copy(line.substr(0, colon)));
      if (name == "location") answer.location = iya::saml::trim_copy(line.substr(colon + 1));
    }
    if (nl == std::string::npos) break;
    at = nl + 2;
  }
  return answer;
}

void FlowShutdown() {
  if (g_receiver) g_receiver->stop();
  if (g_receiver_thread.joinable()) g_receiver_thread.join();
  g_receiver.reset();
  g_sp.reset();
}
#endif

}  // namespace

#ifdef IYA_SAML_DEMO_FLOW
namespace iya_demo_flow {
void Prepare(const std::string& config_path) { FlowPrepare(config_path); }
std::string Seed(const std::string& username) { return FlowSeed(username); }
Answer Call(const std::string& method, const std::string& target, const std::string& cookie) {
  return FlowCall(method, target, cookie);
}
void Shutdown() { FlowShutdown(); }
}  // namespace iya_demo_flow
#endif

#ifndef IYA_SAML_DEMO_NO_MAIN
int main(int argc, char** argv) {
  try {
    configure(argc, argv);
  } catch (const std::exception& ex) {
    std::cerr << ex.what() << "\n";
    return 1;
  }
  int server = ::socket(AF_INET, SOCK_STREAM, 0);
  if (server < 0) {
    std::cerr << std::strerror(errno) << "\n";
    return 1;
  }
  int yes = 1;
  setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
  sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(static_cast<uint16_t>(g_port));
  if (bind(server, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || listen(server, 64) != 0) {
    std::cerr << std::strerror(errno) << "\n";
    return 1;
  }
  ::signal(SIGINT, on_signal);
  ::signal(SIGTERM, on_signal);
  std::printf("saml2-sp demo on port %d, configuration %s\n", g_port, g_config_path.c_str());
  std::fflush(stdout);
  // A bounded pool serves the connections: kWorkers at once, kMaxWaiting
  // more queued, and a 503 beyond that. One slow client no longer stops
  // everybody, as it did when this loop served one connection at a time.
  std::mutex queue_mu;
  std::condition_variable queue_cv;
  std::deque<int> waiting;
  bool closing = false;
  std::vector<std::thread> workers;
  for (int i = 0; i < kWorkers; i++) {
    workers.emplace_back([&] {
      for (;;) {
        int client = -1;
        {
          std::unique_lock<std::mutex> lock(queue_mu);
          queue_cv.wait(lock, [&] { return closing || !waiting.empty(); });
          if (waiting.empty()) return;
          client = waiting.front();
          waiting.pop_front();
        }
        try {
          serve(client);
        } catch (const std::exception& ex) {
          std::printf("request failed: %s\n", ex.what());
          std::fflush(stdout);
        }
        ::close(client);
      }
    });
  }
  while (!g_stop) {
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(server, &fds);
    timeval tv {};
    tv.tv_sec = 1;
    int ready = select(server + 1, &fds, nullptr, nullptr, &tv);
    if (ready <= 0) continue;
    int client = accept(server, nullptr, nullptr);
    if (client < 0) continue;
    timeval io {};
    io.tv_sec = kIoTimeoutSeconds;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &io, sizeof io);
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &io, sizeof io);
    bool queued = false;
    {
      std::lock_guard<std::mutex> lock(queue_mu);
      if (waiting.size() < kMaxWaiting) {
        waiting.push_back(client);
        queued = true;
      }
    }
    if (queued) {
      queue_cv.notify_one();
    } else {
      respond(client, 503, "Service Unavailable", {{"content-type", "text/plain"}, {"retry-after", "1"}}, "busy");
      ::close(client);
    }
  }
  ::close(server);
  // Shutdown, in order: finish the requests (they read the receiver and the
  // sessions), then stop the receiver and wait for its start thread, so no
  // receiver callback runs once the session table is gone, then drop it.
  {
    std::lock_guard<std::mutex> lock(queue_mu);
    closing = true;
  }
  queue_cv.notify_all();
  for (std::thread& worker : workers) worker.join();
  if (g_receiver) g_receiver->stop();
  if (g_receiver_thread.joinable()) g_receiver_thread.join();
  g_receiver.reset();
  return 0;
}
#endif
