// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "internal.hpp"
#include "token_cache.hpp"
#include "json_names.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <limits>
#include <utility>

namespace iya::saml {
namespace {

const char* kCaep = "https://schemas.openid.net/secevent/caep/event-type/";
const char* kRisc = "https://schemas.openid.net/secevent/risc/event-type/";
const char* kSsf = "https://schemas.openid.net/secevent/ssf/event-type/";

const std::vector<std::pair<const char*, const char*>>& table() {
  static const std::vector<std::pair<const char*, const char*>> rows = {
      {"session_revoked", "https://schemas.openid.net/secevent/caep/event-type/session-revoked"},
      {"token_claims_change", "https://schemas.openid.net/secevent/caep/event-type/token-claims-change"},
      {"credential_change", "https://schemas.openid.net/secevent/caep/event-type/credential-change"},
      {"assurance_level_change", "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change"},
      {"device_compliance_change", "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change"},
      {"session_established", "https://schemas.openid.net/secevent/caep/event-type/session-established"},
      {"session_presented", "https://schemas.openid.net/secevent/caep/event-type/session-presented"},
      {"risk_level_change", "https://schemas.openid.net/secevent/caep/event-type/risk-level-change"},
      {"account_credential_change_required", "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required"},
      {"account_purged", "https://schemas.openid.net/secevent/risc/event-type/account-purged"},
      {"account_disabled", "https://schemas.openid.net/secevent/risc/event-type/account-disabled"},
      {"account_enabled", "https://schemas.openid.net/secevent/risc/event-type/account-enabled"},
      {"identifier_changed", "https://schemas.openid.net/secevent/risc/event-type/identifier-changed"},
      {"identifier_recycled", "https://schemas.openid.net/secevent/risc/event-type/identifier-recycled"},
      {"credential_compromise", "https://schemas.openid.net/secevent/risc/event-type/credential-compromise"},
      {"opt_in", "https://schemas.openid.net/secevent/risc/event-type/opt-in"},
      {"opt_out_initiated", "https://schemas.openid.net/secevent/risc/event-type/opt-out-initiated"},
      {"opt_out_cancelled", "https://schemas.openid.net/secevent/risc/event-type/opt-out-cancelled"},
      {"opt_out_effective", "https://schemas.openid.net/secevent/risc/event-type/opt-out-effective"},
      {"recovery_activated", "https://schemas.openid.net/secevent/risc/event-type/recovery-activated"},
      {"recovery_information_changed", "https://schemas.openid.net/secevent/risc/event-type/recovery-information-changed"},
      {"sessions_revoked", "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked"},
      {"verification", "https://schemas.openid.net/secevent/ssf/event-type/verification"},
      {"stream_updated", "https://schemas.openid.net/secevent/ssf/event-type/stream-updated"},
  };
  return rows;
}

std::string string_of(const Json* value) {
  if (!value || value->type != Json::Type::String) return "";
  return value->text;
}

Json jstr(const std::string& text) {
  Json out;
  out.type = Json::Type::String;
  out.text = text;
  return out;
}

Json jbool(bool value) {
  Json out;
  out.type = Json::Type::Bool;
  out.b = value;
  return out;
}

Json jnum(long long value) {
  Json out;
  out.type = Json::Type::Number;
  out.num = static_cast<double>(value);
  out.text = std::to_string(value);
  return out;
}

Json jarr(std::vector<Json> items) {
  Json out;
  out.type = Json::Type::Array;
  out.items = std::move(items);
  return out;
}

Json jobj(std::vector<std::pair<std::string, Json>> fields) {
  Json out;
  out.type = Json::Type::Object;
  out.fields = std::move(fields);
  return out;
}

std::string clip(const std::string& text) { return text.size() > 300 ? text.substr(0, 300) : text; }

// unique_names: a member named twice is refused, as in a JOSE header. Every
// answer from the transmitter (discovery, the JWKS, polls) is read that way.
// parsed says whether body was JSON at all; when it was not, the answer is
// its text as a string.
Json parse_body(const std::string& body, bool unique_names, bool* parsed = nullptr) {
  if (parsed) *parsed = false;
  if (body.empty()) return Json();
  try {
    Json out = unique_names ? parse_jose_json(body) : parse_json(body);
    if (parsed) *parsed = true;
    return out;
  } catch (const Failure&) {
    return jstr(body);
  }
}

std::map<std::string, std::string> simple_subject(const Json* identifier, const std::string& issuer) {
  std::map<std::string, std::string> out;
  if (!identifier || identifier->type != Json::Type::Object) return out;
  std::string form = string_of(identifier->find("format"));
  if (form.empty()) form = string_of(identifier->find("subject_type"));
  if (form == "iss_sub") {
    std::string sub = string_of(identifier->find("sub"));
    const Json* iss = identifier->find("iss");
    bool iss_ok = iss == nullptr || iss->type == Json::Type::Null || string_of(iss) == issuer;
    if (!sub.empty() && iss_ok) out["sub"] = sub;
  } else if (form == "email") {
    std::string email = string_of(identifier->find("email"));
    if (!email.empty()) out["email"] = email;
  } else if (form == "opaque") {
    std::string id = string_of(identifier->find("id"));
    if (!id.empty()) out["opaque"] = id;
  } else if (form == "aliases") {
    const Json* items = identifier->find("identifiers");
    if (items && items->type == Json::Type::Array) {
      for (const Json& item : items->items) {
        for (const auto& pair : simple_subject(&item, issuer)) out[pair.first] = pair.second;
      }
    }
  }
  return out;
}

std::vector<std::string> audience_of(const Json* value) {
  std::vector<std::string> out;
  if (!value || value->type == Json::Type::Null) return out;
  if (value->type == Json::Type::String) {
    if (!value->text.empty()) out.push_back(value->text);
    return out;
  }
  if (value->type == Json::Type::Array) {
    for (const Json& item : value->items) out.push_back(string_of(&item));
    return out;
  }
  if (value->type == Json::Type::Number) out.push_back(value->text.empty() ? std::to_string(value->num) : value->text);
  else if (value->type == Json::Type::Bool) out.push_back(value->b ? "true" : "false");
  return out;
}

}  // namespace

const std::vector<std::pair<const char*, const char*>>& event_table() { return table(); }

std::vector<std::string> events_with_prefix(const char* prefix) {
  std::vector<std::string> out;
  std::string want = prefix ? prefix : "";
  for (const auto& row : table()) {
    std::string value = row.second;
    if (value.size() >= want.size() && value.compare(0, want.size(), want) == 0) out.push_back(value);
  }
  return out;
}

std::vector<std::string> default_events_requested() {
  return {event_uri("session_revoked"),
          event_uri("credential_change"),
          event_uri("assurance_level_change"),
          event_uri("token_claims_change"),
          event_uri("account_disabled"),
          event_uri("account_enabled"),
          event_uri("account_purged"),
          event_uri("credential_compromise"),
          event_uri("sessions_revoked"),
          event_uri("account_credential_change_required")};
}

std::vector<std::string> default_ending_events() {
  return {event_uri("session_revoked"), event_uri("account_disabled"), event_uri("account_purged"), event_uri("credential_compromise"),
          event_uri("sessions_revoked")};
}

std::vector<std::string> caep_events() { return events_with_prefix(kCaep); }
std::vector<std::string> risc_events() { return events_with_prefix(kRisc); }

const char* event_uri(const char* name) {
  if (!name) return "";
  for (const auto& row : table()) {
    if (std::strcmp(row.first, name) == 0) return row.second;
  }
  return "";
}

std::map<std::string, std::string> subject_of(const Json& sub_id, const std::string& issuer) {
  std::map<std::string, std::string> out;
  if (sub_id.type != Json::Type::Object) return out;
  std::string form = string_of(sub_id.find("format"));
  if (form.empty()) form = string_of(sub_id.find("subject_type"));
  bool complex = form == "complex" || (form.empty() && (sub_id.find("user") || sub_id.find("session")));
  if (complex) {
    auto user = simple_subject(sub_id.find("user"), issuer);
    auto session = simple_subject(sub_id.find("session"), issuer);
    if (!user["sub"].empty()) out["person"] = user["sub"];
    if (!user["email"].empty()) out["email"] = user["email"];
    std::string session_id = session["opaque"];
    if (session_id.empty()) session_id = session["sub"];
    if (!session_id.empty()) out["idp_session"] = session_id;
    return out;
  }
  auto one = simple_subject(&sub_id, issuer);
  if (!one["sub"].empty()) out["person"] = one["sub"];
  if (!one["email"].empty()) out["email"] = one["email"];
  return out;
}

namespace {

const char* const kSessionNs = "saml-session";

std::string record_plain(const SessionRecord& r) {
  std::string out;
  for (const std::string* part : {&r.local_id, &r.person, &r.email}) {
    out += *part;
    out.push_back('\0');
  }
  out += r.idp_session;
  return out;
}

bool record_from_plain(const std::string& text, SessionRecord& r) {
  std::vector<std::string> parts;
  size_t start = 0;
  for (size_t i = 0; i <= text.size(); i++) {
    if (i == text.size() || text[i] == '\0') {
      parts.push_back(text.substr(start, i - start));
      start = i + 1;
    }
  }
  if (parts.size() != 4) return false;
  r.local_id = parts[0];
  r.person = parts[1];
  r.email = parts[2];
  r.idp_session = parts[3];
  return true;
}

}  // namespace

struct SessionIndex::Impl {
  struct Held {
    std::string person;
    std::string email;
    std::string idp_session;
    std::optional<std::chrono::system_clock::time_point> expires;
    std::int64_t created_ms = 0;
    std::int64_t last_used_ms = 0;
    std::string sealed;
  };
  mutable std::mutex mu;
  tokencache::SecretKey key = tokencache::SecretKey::Random();
  tokencache::SecretKey index_key = tokencache::SecretKey::Random();
  std::map<std::string, Held> sessions;
  std::vector<std::string> order;
  int max = 100000;
  std::int64_t idle_ms = 0;
  std::int64_t absolute_ms = 2592000LL * 1000;

  std::string hash(const char* what, const std::string& value) const {
    return tokencache::SlotKey(&index_key, what, value);
  }
  bool live(const Held& h, std::int64_t now) const {
    if (h.expires && unix_ms(*h.expires) <= now) return false;
    if (absolute_ms > 0 && now - h.created_ms >= absolute_ms) return false;
    if (idle_ms > 0 && now - h.last_used_ms >= idle_ms) return false;
    return true;
  }
  bool open(const std::string& slot, const Held& h, SessionRecord& out) const {
    std::string plain;
    bool ok = tokencache::Open(key, kSessionNs, slot, h.sealed, plain) && record_from_plain(plain, out);
    tokencache::Wipe(plain);
    if (ok) out.expires = h.expires;
    return ok;
  }
  void drop(const std::string& slot) {
    sessions.erase(slot);
    std::vector<std::string> next;
    for (const std::string& id : order) {
      if (id != slot) next.push_back(id);
    }
    order = std::move(next);
  }
  // Every live row a predicate on its hashes takes, as local ids; dead rows go.
  std::vector<std::string> find(const std::function<bool(const Held&)>& match) {
    auto now = unix_ms(std::chrono::system_clock::now());
    std::vector<std::string> out;
    std::vector<std::string> keep;
    for (const std::string& slot : order) {
      auto found = sessions.find(slot);
      if (found == sessions.end()) continue;
      if (!live(found->second, now)) {
        sessions.erase(found);
        continue;
      }
      keep.push_back(slot);
      SessionRecord record;
      if (match(found->second) && open(slot, found->second, record)) out.push_back(record.local_id);
    }
    order = std::move(keep);
    return out;
  }
};

SessionIndex::SessionIndex(int max_entries) : impl_(std::make_unique<Impl>()) {
  impl_->max = max_entries > 0 ? max_entries : 100000;
}

SessionIndex::~SessionIndex() = default;

void SessionIndex::set_lifetimes(std::chrono::seconds idle_timeout, std::chrono::seconds absolute_lifetime) {
  if (idle_timeout.count() < 0 || absolute_lifetime.count() < 0)
    throw Failure("config", "a session lifetime must not be negative (0 turns it off)");
  std::lock_guard<std::mutex> lock(impl_->mu);
  // Seconds to milliseconds, clamped so a huge value cannot overflow: past
  // the clamp (about 292 million years) it is as good as off.
  constexpr std::int64_t kMaxSec = std::numeric_limits<std::int64_t>::max() / 1000;
  auto ms = [&](std::int64_t sec) -> std::int64_t { return sec <= 0 ? 0 : (sec > kMaxSec ? kMaxSec : sec) * 1000; };
  impl_->idle_ms = ms(static_cast<std::int64_t>(idle_timeout.count()));
  impl_->absolute_ms = ms(static_cast<std::int64_t>(absolute_lifetime.count()));
}

void SessionIndex::add(SessionRecord record) {
  if (!record.email.empty()) record.email = lower_copy(record.email);
  Impl& in = *impl_;
  std::string slot = in.hash("saml-session-id", record.local_id);
  Impl::Held held;
  held.person = record.person.empty() ? std::string() : in.hash("saml-person", record.person);
  held.email = record.email.empty() ? std::string() : in.hash("saml-email", record.email);
  held.idp_session = record.idp_session.empty() ? std::string() : in.hash("saml-idp-session", record.idp_session);
  held.expires = record.expires;
  held.created_ms = unix_ms(std::chrono::system_clock::now());
  held.last_used_ms = held.created_ms;
  std::string plain = record_plain(record);
  held.sealed = tokencache::Seal(in.key, "memory", kSessionNs, slot, plain);
  tokencache::Wipe(plain);
  std::lock_guard<std::mutex> lock(in.mu);
  if (!in.sessions.count(slot) && static_cast<int>(in.sessions.size()) >= in.max) {
    auto now = held.created_ms;
    std::vector<std::string> dead;
    for (const std::string& key : in.order) {
      auto found = in.sessions.find(key);
      if (found != in.sessions.end() && !in.live(found->second, now)) dead.push_back(key);
    }
    for (const std::string& key : dead) in.drop(key);
    while (static_cast<int>(in.sessions.size()) >= in.max && !in.order.empty()) in.drop(in.order.front());
  }
  if (!in.sessions.count(slot)) in.order.push_back(slot);
  in.sessions[slot] = std::move(held);
}

void SessionIndex::remove(const std::string& local_id) {
  std::string slot = impl_->hash("saml-session-id", local_id);
  std::lock_guard<std::mutex> lock(impl_->mu);
  impl_->drop(slot);
}

std::vector<std::string> SessionIndex::by_person(const std::string& person) const {
  std::string want = impl_->hash("saml-person", person);
  std::lock_guard<std::mutex> lock(impl_->mu);
  return impl_->find([&](const Impl::Held& h) { return !h.person.empty() && tokencache::Same(h.person, want); });
}

std::vector<std::string> SessionIndex::by_email(const std::string& email) const {
  std::string want = impl_->hash("saml-email", lower_copy(email));
  std::lock_guard<std::mutex> lock(impl_->mu);
  return impl_->find([&](const Impl::Held& h) { return !h.email.empty() && tokencache::Same(h.email, want); });
}

std::vector<std::string> SessionIndex::by_idp_session(const std::string& idp_session) const {
  std::string want = impl_->hash("saml-idp-session", idp_session);
  std::lock_guard<std::mutex> lock(impl_->mu);
  return impl_->find(
      [&](const Impl::Held& h) { return !h.idp_session.empty() && tokencache::Same(h.idp_session, want); });
}

std::vector<std::string> SessionIndex::by_account_of_idp_session(const std::string& idp_session) const {
  std::string want = impl_->hash("saml-idp-session", idp_session);
  std::lock_guard<std::mutex> lock(impl_->mu);
  auto of_session = [&](const Impl::Held& h) { return !h.idp_session.empty() && tokencache::Same(h.idp_session, want); };
  std::vector<std::string> people;
  std::vector<std::string> mails;
  auto now = unix_ms(std::chrono::system_clock::now());
  for (const auto& row : impl_->sessions) {
    // A row past its lifetime names nobody, so it adds no one's sessions.
    if (!impl_->live(row.second, now) || !of_session(row.second)) continue;
    if (!row.second.person.empty()) people.push_back(row.second.person);
    else if (!row.second.email.empty()) mails.push_back(row.second.email);
  }
  auto among = [](const std::vector<std::string>& hashes, const std::string& h) {
    bool hit = false;
    for (const auto& one : hashes) hit = tokencache::Same(one, h) || hit;
    return hit;
  };
  return impl_->find([&](const Impl::Held& h) {
    return of_session(h) || (!h.person.empty() && among(people, h.person)) ||
           (h.person.empty() && !h.email.empty() && among(mails, h.email));
  });
}

std::vector<std::string> SessionIndex::created_at_or_before(const std::vector<std::string>& local_ids,
                                                         std::int64_t cut_ms) const {
  std::vector<std::string> out;
  std::lock_guard<std::mutex> lock(impl_->mu);
  for (const std::string& id : local_ids) {
    auto found = impl_->sessions.find(impl_->hash("saml-session-id", id));
    // A row with no known start time counts as covered.
    if (found == impl_->sessions.end() || found->second.created_ms <= 0 || found->second.created_ms <= cut_ms)
      out.push_back(id);
  }
  return out;
}

bool SessionIndex::contains(const std::string& local_id) const {
  std::string slot = impl_->hash("saml-session-id", local_id);
  std::lock_guard<std::mutex> lock(impl_->mu);
  auto found = impl_->sessions.find(slot);
  if (found == impl_->sessions.end()) return false;
  auto now = unix_ms(std::chrono::system_clock::now());
  if (!impl_->live(found->second, now)) return false;
  if (now - found->second.last_used_ms >= 60000) found->second.last_used_ms = now;
  return true;
}

std::optional<SessionRecord> SessionIndex::take(const std::string& local_id) {
  std::string slot = impl_->hash("saml-session-id", local_id);
  std::lock_guard<std::mutex> lock(impl_->mu);
  auto found = impl_->sessions.find(slot);
  if (found == impl_->sessions.end()) return std::nullopt;
  SessionRecord record;
  bool opened = impl_->open(slot, found->second, record);
  impl_->drop(slot);
  if (!opened) return std::nullopt;
  return record;
}

SessionRecord tracked_from(const std::string& local_id, const SamlLogin& login, const std::string& subject_attribute,
                           std::optional<std::chrono::system_clock::time_point> expires) {
  std::string attribute = subject_attribute.empty() ? kDefaultSubject : subject_attribute;
  SessionRecord record;
  record.local_id = local_id;
  auto person = login.attributes.find(attribute);
  if (person != login.attributes.end() && !person->second.empty()) record.person = person->second.front();
  static const char* mail_names[] = {"urn:oid:0.9.2342.19200300.100.1.3", "mail", "email",
                                     "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"};
  for (const char* name : mail_names) {
    auto found = login.attributes.find(name);
    if (found != login.attributes.end() && !found->second.empty() && !found->second.front().empty()) {
      record.email = found->second.front();
      break;
    }
  }
  if (record.email.empty() && login.name_id_format == kEmailNameId) record.email = login.name_id;
  record.idp_session = login.session_index;
  record.expires = expires ? expires : login.session_not_on_or_after;
  return record;
}

std::string verify_compact_jws(const std::string& token, const std::vector<Json>& keys, Json& header_out, Json& payload_out) {
  // A token over 1 MiB is refused before anything in it is decoded or parsed.
  if (token.size() > (static_cast<size_t>(1) << 20)) throw Failure("signature", "the SET is longer than 1 MiB");
  std::vector<std::string> parts;
  size_t start = 0;
  for (size_t i = 0; i <= token.size(); i++) {
    if (i == token.size() || token[i] == '.') {
      parts.push_back(token.substr(start, i - start));
      start = i + 1;
    }
  }
  if (parts.size() != 3) throw Failure("signature", "the SET is not a compact JWS");
  std::string header_raw = b64url_decode(parts[0], "header");
  std::string payload_raw = b64url_decode(parts[1], "payload");
  try {
    header_out = parse_jose_json(header_raw);
    payload_out = parse_jose_json(payload_raw);
  } catch (const Failure& failure) {
    throw Failure("signature", std::string("the SET's header or payload is not JSON: ") + failure.what());
  }
  if (header_out.type != Json::Type::Object || payload_out.type != Json::Type::Object) {
    throw Failure("signature", "the SET's header or payload is not a JSON object");
  }
  if (json_names::has_duplicate(header_raw) || json_names::has_duplicate(payload_raw)) {
    throw Failure("signature", "the SET's header or payload names a member twice");
  }
  std::string alg = string_of(header_out.find("alg"));
  std::string kty = sigalg::jws_kty(alg);
  if (kty.empty()) {
    std::string shown = alg.empty() ? "(no alg)" : alg;
    throw Failure("signature", "the SET is signed with " + shown + ", which this receiver does not verify (" +
                                   sigalg::jws_algorithm_list() + ")");
  }
  if (header_out.has("crit")) throw Failure("signature", "the SET's header has a crit member this receiver does not understand");
  std::string kid = string_of(header_out.find("kid"));
  std::vector<sigalg::Jwk> candidates;
  for (const Json& key : keys) {
    sigalg::Jwk jwk;
    jwk.kid = key.str_or("kid");
    jwk.kty = key.str_or("kty");
    jwk.crv = key.str_or("crv");
    jwk.alg = key.str_or("alg");
    jwk.use = key.str_or("use");
    jwk.x = key.str_or("x");
    jwk.y = key.str_or("y");
    jwk.n = key.str_or("n");
    jwk.e = key.str_or("e");
    jwk.pub = key.str_or("pub");
    if (sigalg::jwk_applies(alg, kid, jwk)) candidates.push_back(std::move(jwk));
  }
  if (candidates.empty()) {
    std::string which = kid.empty() ? "" : " with kid " + kid;
    throw Failure("signature", "the transmitter publishes no " + kty + " signing key" + which);
  }
  std::string signature = b64url_decode(parts[2], "signature");
  std::string data = parts[0] + "." + parts[1];
  for (const auto& jwk : candidates) {
    try {
      if (sigalg::verify_jws(alg, jwk, data, reinterpret_cast<const unsigned char*>(signature.data()), signature.size()))
        return payload_raw;
    } catch (const sigalg::Unavailable& unavailable) {
      throw Failure("signature", std::string("the SET cannot be verified: ") + unavailable.what());
    }
  }
  throw Failure("signature", "the SET's signature does not verify against the transmitter's keys");
}

namespace {

void log_line(const ReceiverImpl& receiver, const std::string& level, const std::string& message) {
  if (receiver.log) receiver.log(level, message);
  else {
    std::printf("%s\n", message.c_str());
    std::fflush(stdout);
  }
}

struct CallAnswer {
  int status = 0;
  Json body;
  bool parsed = false;  // the body was JSON
  size_t bytes = 0;     // the body's length as received
};

CallAnswer call_transmitter(ReceiverImpl& receiver, const std::string& method, const std::string& url, const Json* body) {
  std::vector<std::pair<std::string, std::string>> headers{{"accept", "application/json"}};
  std::string payload;
  if (body) {
    headers.emplace_back("content-type", "application/json");
    payload = json_dump(*body);
  }
  const TlsOpt* tls = receiver.has_tls ? &receiver.tls : nullptr;
  HttpResult answer = http_send(url, method, headers, payload, tls, "ssf");
  CallAnswer out;
  out.status = answer.status;
  out.body = parse_body(answer.body, true, &out.parsed);
  out.bytes = answer.body.size();
  return out;
}

Json discover_transmitter(ReceiverImpl& receiver) {
  std::string url = receiver.transmitter + "/.well-known/ssf-configuration";
  CallAnswer answer = call_transmitter(receiver, "GET", url, nullptr);
  if (answer.status != 200 || answer.body.type != Json::Type::Object || answer.body.str_or("configuration_endpoint").empty() ||
      answer.body.str_or("jwks_uri").empty()) {
    throw Failure("ssf", url + " answered " + std::to_string(answer.status) + " without a usable transmitter configuration");
  }
  const Json* supported = answer.body.find("delivery_methods_supported");
  if (supported && supported->type == Json::Type::Array && !supported->items.empty()) {
    bool found = false;
    for (const Json& item : supported->items) {
      if (string_of(&item) == kPollMethod) found = true;
    }
    if (!found) throw Failure("ssf", "the transmitter does not offer poll delivery (RFC 8936)");
  }
  return answer.body;
}

std::vector<Json> load_jwks(ReceiverImpl& receiver, bool force) {
  std::string uri;
  {
    std::lock_guard<std::mutex> lock(receiver.mu);
    if (!force && !receiver.keys.empty() && std::chrono::steady_clock::now() - receiver.keys_at < std::chrono::hours(1)) return receiver.keys;
    uri = receiver.config.str_or("jwks_uri");
  }
  CallAnswer answer = call_transmitter(receiver, "GET", uri, nullptr);
  const Json* raw = answer.body.type == Json::Type::Object ? answer.body.find("keys") : nullptr;
  if (answer.status != 200 || !raw || raw->type != Json::Type::Array) {
    throw Failure("ssf", "the transmitter's JWKS answered " + std::to_string(answer.status));
  }
  std::vector<Json> keys;
  for (const Json& item : raw->items) {
    if (item.type == Json::Type::Object) keys.push_back(item);
  }
  std::lock_guard<std::mutex> lock(receiver.mu);
  receiver.keys = keys;
  receiver.keys_at = std::chrono::steady_clock::now();
  return keys;
}

const int kMaxSubjectCalls = 1000;

std::vector<std::pair<std::string, std::string>> identifiers_of(const SessionRecord& record) {
  std::vector<std::pair<std::string, std::string>> out;
  if (!record.person.empty()) out.emplace_back("iss_sub", record.person);
  if (!record.email.empty()) out.emplace_back("email", record.email);
  return out;
}

// Queues one Add/Remove Subject call. True when the queue was full and the
// oldest waiting call was dropped; the caller logs that once it holds no lock.
bool queue_subject(ReceiverImpl& receiver, SubjectCall call) {
  bool dropped = false;
  std::lock_guard<std::mutex> lock(receiver.mu);
  if (receiver.subject_calls.size() >= static_cast<size_t>(kMaxSubjectCalls)) {
    receiver.subject_calls.erase(receiver.subject_calls.begin());
    dropped = true;
  }
  receiver.subject_calls.push_back(std::move(call));
  return dropped;
}

void note_dropped(ReceiverImpl& receiver, bool dropped) {
  if (dropped) {
    log_line(receiver, "warn", "ssf: too many Add/Remove Subject calls waiting for the transmitter; dropped the oldest");
  }
}

// Adds the session and queues Add Subject for each of its identifiers, as one
// step under subjects_mu (see ReceiverImpl::subjects_mu).
void remember(ReceiverImpl& receiver, SessionRecord record) {
  bool dropped = false;
  {
    std::lock_guard<std::mutex> subjects(receiver.subjects_mu);
    std::vector<std::pair<std::string, std::string>> ids = identifiers_of(record);
    receiver.index.add(std::move(record));
    if (receiver.add_subjects) {
      for (const auto& id : ids) {
        SubjectCall call;
        call.add = true;
        call.format = id.first;
        call.value = id.second;
        dropped = queue_subject(receiver, std::move(call)) || dropped;
      }
    }
  }
  note_dropped(receiver, dropped);
}

// Drops the session and, when it was the person's last, queues Remove Subject,
// as one step under subjects_mu, so a track of the same person on another
// thread is either before this (and this sees its session and removes nothing)
// or after it (and its Add is queued after this Remove).
void forget(ReceiverImpl& receiver, const std::string& local_id) {
  bool dropped = false;
  {
    std::lock_guard<std::mutex> subjects(receiver.subjects_mu);
    std::optional<SessionRecord> record = receiver.index.take(local_id);
    if (!record || !receiver.add_subjects) return;
    for (const auto& id : identifiers_of(*record)) {
      std::vector<std::string> others = id.first == "email" ? receiver.index.by_email(id.second) : receiver.index.by_person(id.second);
      if (!others.empty()) continue;
      SubjectCall call;
      call.add = false;
      call.format = id.first;
      call.value = id.second;
      dropped = queue_subject(receiver, std::move(call)) || dropped;
    }
  }
  note_dropped(receiver, dropped);
}

void note_subject_problem(ReceiverImpl& receiver, bool unexpected, const std::string& line) {
  log_line(receiver, unexpected ? "error" : "warn", line);
  std::lock_guard<std::mutex> lock(receiver.mu);
  receiver.subject_error = line;
}

void send_subject_calls(ReceiverImpl& receiver) {
  std::string add_endpoint;
  std::string remove_endpoint;
  std::string issuer;
  std::string stream_id;
  std::vector<SubjectCall> calls;
  {
    std::lock_guard<std::mutex> lock(receiver.mu);
    add_endpoint = receiver.config.str_or("add_subject_endpoint");
    remove_endpoint = receiver.config.str_or("remove_subject_endpoint");
    issuer = receiver.config.str_or("issuer");
    stream_id = receiver.stream.str_or("stream_id");
    if (stream_id.empty()) return;
    calls.swap(receiver.subject_calls);
  }
  for (const SubjectCall& call : calls) {
    const std::string& endpoint = call.add ? add_endpoint : remove_endpoint;
    const char* what = call.add ? "adding" : "removing";
    if (endpoint.empty()) continue;
    Json subject;
    if (call.format == "email") {
      subject = jobj({{"format", jstr("email")}, {"email", jstr(call.value)}});
    } else if (call.format == "opaque") {
      subject = jobj({{"format", jstr("opaque")}, {"id", jstr(call.value)}});
    } else {
      subject = jobj({{"format", jstr("iss_sub")}, {"iss", jstr(issuer)}, {"sub", jstr(call.value)}});
    }
    std::vector<std::pair<std::string, Json>> fields;
    fields.emplace_back("stream_id", jstr(stream_id));
    fields.emplace_back("subject", std::move(subject));
    if (call.add) fields.emplace_back("verified", jbool(true));
    Json body = jobj(std::move(fields));
    try {
      CallAnswer answer = call_transmitter(receiver, "POST", endpoint, &body);
      if (answer.status == 200 || answer.status == 204) continue;
      if (answer.status == 403) {
        note_subject_problem(receiver, false,
                             "ssf: " + std::string(what) + " an " + call.format + " subject on stream " + stream_id +
                                 " was refused (403; the transmitter may know no active session for it yet); not retried");
      } else {
        note_subject_problem(receiver, true, "ssf: " + std::string(what) + " an " + call.format + " subject on stream " + stream_id +
                                                 " answered " + std::to_string(answer.status) + ": " + clip(json_dump(answer.body)));
      }
    } catch (const std::exception& ex) {
      note_subject_problem(receiver, true, "ssf: " + std::string(what) + " an " + call.format + " subject on stream " + stream_id + " failed: " +
                                               ex.what());
    }
  }
}

// A reused stream can predate pep-policies-changed. PATCH merges the missing
// types. A refusal leaves the stream as it was; the receiver still starts.
Json with_requested_events(ReceiverImpl& receiver, Json stream, const std::string& endpoint) {
  auto listed = [&](const char* name) -> std::optional<std::vector<std::string>> {
    const Json* list = stream.find(name);
    if (!list || list->type != Json::Type::Array) return std::nullopt;
    std::vector<std::string> out;
    for (const Json& item : list->items) out.push_back(string_of(&item));
    return out;
  };
  std::optional<std::vector<std::string>> requested = listed("events_requested");
  if (!requested) requested = listed("events_delivered");
  if (!requested) return stream;
  std::vector<std::string> missing;
  for (const std::string& event : receiver.events_requested) {
    bool have = false;
    for (const std::string& item : *requested) {
      if (item == event) have = true;
    }
    if (!have) missing.push_back(event);
  }
  if (missing.empty()) return stream;
  std::string stream_id = stream.str_or("stream_id");
  std::vector<Json> events;
  for (const std::string& item : *requested) events.push_back(jstr(item));
  for (const std::string& item : missing) events.push_back(jstr(item));
  Json body = jobj({{"stream_id", jstr(stream_id)}, {"events_requested", jarr(std::move(events))}});
  std::string joined;
  for (size_t i = 0; i < missing.size(); ++i) {
    if (i) joined += ", ";
    joined += missing[i];
  }
  try {
    CallAnswer answer = call_transmitter(receiver, "PATCH", endpoint, &body);
    if (answer.status == 200 && answer.body.type == Json::Type::Object && answer.body.str_or("stream_id") == stream_id) {
      if (!answer.body.find("delivery")) {
        if (const Json* delivery = stream.find("delivery")) answer.body.fields.emplace_back("delivery", *delivery);
      }
      return answer.body;
    }
    log_line(receiver, "error", "ssf: adding " + joined + " to stream " + stream_id + " answered " + std::to_string(answer.status) + ": " +
                                    clip(json_dump(answer.body)));
  } catch (const std::exception& ex) {
    log_line(receiver, "error", "ssf: adding " + joined + " to stream " + stream_id + " failed: " + ex.what());
  }
  return stream;
}

void report_pep_stream(ReceiverImpl& receiver, bool ok) {
#if !IYA_SAML_PEP
  (void)receiver;
  (void)ok;
#else
  if (!receiver.pep) return;
  iya::pep::EventStream state = iya::pep::EventStream::Down;
  if (ok) {
    std::lock_guard<std::mutex> lock(receiver.mu);
    if (!receiver.pep_carried) return;
    state = *receiver.pep_carried;
  }
  receiver.pep->SetEventStream(state);
#endif
}

Json ensure_stream(ReceiverImpl& receiver) {
  std::string endpoint;
  {
    std::lock_guard<std::mutex> lock(receiver.mu);
    endpoint = receiver.config.str_or("configuration_endpoint");
  }
  CallAnswer listed = call_transmitter(receiver, "GET", endpoint, nullptr);
  if (listed.status == 200) {
    std::vector<const Json*> all;
    if (listed.body.type == Json::Type::Array) {
      for (const Json& item : listed.body.items) all.push_back(&item);
    } else if (listed.body.type == Json::Type::Object) {
      all.push_back(&listed.body);
    }
    for (const Json* item : all) {
      if (item->type != Json::Type::Object || item->str_or("stream_id").empty()) continue;
      const Json* delivery = item->find("delivery");
      if (delivery && string_of(delivery->find("method")) == kPollMethod) return with_requested_events(receiver, *item, endpoint);
    }
  } else if (listed.status != 404) {
    throw Failure("ssf", "listing the streams at " + endpoint + " answered " + std::to_string(listed.status) + ": " + clip(json_dump(listed.body)));
  }
  std::vector<Json> requested;
  for (const std::string& item : receiver.events_requested) requested.push_back(jstr(item));
  std::vector<std::pair<std::string, Json>> fields;
  fields.emplace_back("delivery", jobj({{"method", jstr(kPollMethod)}}));
  fields.emplace_back("events_requested", jarr(std::move(requested)));
  if (!receiver.description.empty()) fields.emplace_back("description", jstr(receiver.description));
  Json body = jobj(std::move(fields));
  CallAnswer created = call_transmitter(receiver, "POST", endpoint, &body);
  if ((created.status != 200 && created.status != 201) || created.body.type != Json::Type::Object || created.body.str_or("stream_id").empty()) {
    throw Failure("ssf", "creating a stream at " + endpoint + " answered " + std::to_string(created.status) + ": " + clip(json_dump(created.body)));
  }
  return created.body;
}

std::vector<std::string> sessions_for(ReceiverImpl& receiver, const std::string& event_type, const std::map<std::string, std::string>& subject) {
  if (event_type == event_uri("verification") || event_type == event_uri("stream_updated")) return {};
  // Only CAEP session-revoked narrows to the session a complex subject
  // names. Every other event is about the account: every session of its
  // person (or email), and, when the subject names only a session, every
  // session of the people that session belongs to.
  auto idp_session = subject.find("idp_session");
  bool has_session = idp_session != subject.end() && !idp_session->second.empty();
  if (has_session && event_type == event_uri("session_revoked")) return receiver.index.by_idp_session(idp_session->second);
  auto person = subject.find("person");
  if (person != subject.end() && !person->second.empty()) return receiver.index.by_person(person->second);
  auto email = subject.find("email");
  if (email != subject.end() && !email->second.empty()) return receiver.index.by_email(email->second);
  if (has_session) return receiver.index.by_account_of_idp_session(idp_session->second);
  return {};
}

// The clock tolerance a SET's time is given against a session's start.
constexpr std::int64_t kSignalClockToleranceMs = 60000;

void handle_set(ReceiverImpl& receiver, const std::string& jti, const std::string& token) {
  const std::int64_t arrived_ms = unix_ms(std::chrono::system_clock::now());
  std::vector<Json> keys = load_jwks(receiver, false);
  Json header;
  Json payload;
  std::string raw_payload;
  try {
    raw_payload = verify_compact_jws(token, keys, header, payload);
  } catch (const Failure& failure) {
    if (failure.what() && (std::string(failure.what()).find("publishes no") != std::string::npos ||
                           std::string(failure.what()).find("does not verify") != std::string::npos)) {
      try {
        keys = load_jwks(receiver, true);
        raw_payload = verify_compact_jws(token, keys, header, payload);
      } catch (const Failure&) {
        throw failure;
      }
    } else {
      throw;
    }
  }
  (void)raw_payload;
  if (header.find("typ") && lower_copy(string_of(header.find("typ"))) != "secevent+jwt") {
    throw Failure("validation", "the SET's typ is " + string_of(header.find("typ")));
  }
  std::string issuer;
  Json want;
  {
    std::lock_guard<std::mutex> lock(receiver.mu);
    issuer = receiver.config.str_or("issuer");
    if (const Json* aud = receiver.stream.find("aud")) want = *aud;
  }
  if (string_of(payload.find("iss")) != issuer) {
    throw Failure("validation", "the SET was issued by " + string_of(payload.find("iss")) + ", not " + issuer);
  }
  std::vector<std::string> wanted = audience_of(&want);
  std::vector<std::string> audience = audience_of(payload.find("aud"));
  if (!wanted.empty()) {
    bool match = false;
    for (const std::string& item : audience) {
      for (const std::string& allowed : wanted) {
        if (item == allowed) match = true;
      }
    }
    if (!match) throw Failure("validation", "the SET is for " + join_strings(audience, ", ") + ", not this stream");
  }
  if (payload.find("jti") && string_of(payload.find("jti")) != jti) {
    throw Failure("validation", "the SET's jti is not the one it was delivered under");
  }
  const Json* events = payload.find("events");
  if (!events || events->type != Json::Type::Object || events->fields.empty()) throw Failure("validation", "the SET carries no events");
  for (const auto& field : events->fields) {
    const Json* body = field.second.type == Json::Type::Object ? &field.second : nullptr;
    Json subject_source;
    bool have_subject = false;
    if (payload.find("sub_id")) {
      subject_source = *payload.find("sub_id");
      have_subject = true;
    } else if (body && body->find("subject")) {
      subject_source = *body->find("subject");
      have_subject = true;
    }
    auto subject = have_subject ? subject_of(subject_source, issuer) : std::map<std::string, std::string>{};
    // Only sessions that began at or before the event (the earlier of its
    // iat and its arrival, plus the clock tolerance) are ended: a SET that
    // arrives late does not end a sign-in made after it.
    std::int64_t since_ms = arrived_ms;
    const Json* iat = payload.find("iat");
    if (iat && iat->type == Json::Type::Number && iat->num > 0 && iat->num * 1000 < static_cast<double>(since_ms))
      since_ms = static_cast<std::int64_t>(iat->num * 1000);
    auto sessions = receiver.index.created_at_or_before(sessions_for(receiver, field.first, subject),
                                                        since_ms + kSignalClockToleranceMs);
    bool ends = false;
    {
      std::lock_guard<std::mutex> lock(receiver.mu);
      auto listed = receiver.end_on.find(field.first);
      ends = listed != receiver.end_on.end() && listed->second && !sessions.empty();
    }
    SignalEvent event;
    event.type = field.first;
    event.jti = jti;
    event.sessions = sessions;
    event.ended = ends;
    event.subject = subject;
    event.payload_json = json_dump(body ? *body : Json());
    if (ends) {
      // The library's own removals first, then the application's: a
      // callback that throws cannot keep a row this receiver tracks.
      // Each on its own: one that fails is logged and the rest still go, so
      // on_end hears of every session already forgotten.
      for (const std::string& local_id : sessions) {
        try {
          forget(receiver, local_id);
        } catch (const std::exception& ex) {
          log_line(receiver, "error", std::string("ssf: forgetting a tracked session failed: ") + ex.what());
        } catch (...) {
          log_line(receiver, "error", "ssf: forgetting a tracked session failed");
        }
      }
      try {
        if (receiver.on_end) receiver.on_end(sessions, event);
      } catch (const std::exception& ex) {
        log_line(receiver, "error", "ssf: onEndSessions threw for " + field.first + " (SET " + jti + " is still acknowledged): " + ex.what());
      } catch (...) {
        log_line(receiver, "error", "ssf: onEndSessions threw for " + field.first + " (SET " + jti + " is still acknowledged)");
      }
    }
    std::vector<std::function<void(SignalEvent&)>> handlers;
    {
      std::lock_guard<std::mutex> lock(receiver.mu);
      auto typed = receiver.handlers.find(field.first);
      if (typed != receiver.handlers.end()) handlers.insert(handlers.end(), typed->second.begin(), typed->second.end());
      auto star = receiver.handlers.find("*");
      if (star != receiver.handlers.end()) handlers.insert(handlers.end(), star->second.begin(), star->second.end());
    }
    for (auto& handler : handlers) {
      try {
        handler(event);
      } catch (const std::exception& ex) {
        log_line(receiver, "error", "ssf: a handler for " + field.first + " threw (SET " + jti + " is still acknowledged): " + ex.what());
      } catch (...) {
        log_line(receiver, "error", "ssf: a handler for " + field.first + " threw (SET " + jti + " is still acknowledged)");
      }
    }
  }
}

bool poll_now(ReceiverImpl& receiver) {
  send_subject_calls(receiver);
  std::string url;
  std::vector<std::string> ack;
  std::map<std::string, Json> set_errs;
  {
    std::lock_guard<std::mutex> lock(receiver.mu);
    const Json* delivery = receiver.stream.find("delivery");
    if (delivery) url = delivery->str_or("endpoint_url");
    ack = receiver.ack;
    receiver.ack.clear();
    set_errs = receiver.errs;
    receiver.errs.clear();
  }
  std::vector<std::pair<std::string, Json>> fields;
  fields.emplace_back("maxEvents", jnum(receiver.max_events));
  fields.emplace_back("returnImmediately", jbool(true));
  if (!ack.empty()) {
    std::vector<Json> items;
    for (const std::string& item : ack) items.push_back(jstr(item));
    fields.emplace_back("ack", jarr(std::move(items)));
  }
  if (!set_errs.empty()) {
    std::vector<std::pair<std::string, Json>> err_fields;
    for (const auto& item : set_errs) err_fields.push_back(item);
    fields.emplace_back("setErrs", jobj(std::move(err_fields)));
  }
  Json body = jobj(std::move(fields));
  CallAnswer answer;
  bool failed = false;
  Failure cause("ssf", "");
  try {
    answer = call_transmitter(receiver, "POST", url, &body);
  } catch (const Failure& failure) {
    failed = true;
    cause = failure;
  }
  if (failed || answer.status != 200) {
    std::lock_guard<std::mutex> lock(receiver.mu);
    ack.insert(ack.end(), receiver.ack.begin(), receiver.ack.end());
    receiver.ack = std::move(ack);
    for (const auto& item : receiver.errs) set_errs[item.first] = item.second;
    receiver.errs = std::move(set_errs);
    if (failed) throw cause;
    throw Failure("ssf", "the poll answered " + std::to_string(answer.status) + ": " + clip(json_dump(answer.body)));
  }
  if (answer.body.type != Json::Type::Object) {
    // A 200 answer that is not a JSON object (or names a member twice) carries
    // no SETs this receiver reads: say so rather than poll on in silence. The
    // line names only what kind of body it was and its length: a poll answer
    // holds the SETs themselves, and none of their content is logged.
    static const char* const kTypes[] = {"null", "a boolean", "a number", "a string", "an array", "an object"};
    std::string kind = answer.parsed ? std::string("JSON ") + kTypes[static_cast<int>(answer.body.type)] : "not JSON";
    log_line(receiver, "warn", "ssf: the poll answered 200 with a body that is not a usable JSON object (" + kind + ", " +
                                   std::to_string(answer.bytes) + " bytes)");
    return false;
  }
  const Json* sets = answer.body.type == Json::Type::Object ? answer.body.find("sets") : nullptr;
  if (sets && sets->type == Json::Type::Object) {
    for (const auto& field : sets->fields) {
      try {
        handle_set(receiver, field.first, string_of(&field.second));
        std::lock_guard<std::mutex> lock(receiver.mu);
        receiver.ack.push_back(field.first);
      } catch (const std::exception& ex) {
        log_line(receiver, "warn", std::string("ssf: SET ") + field.first + " refused: " + ex.what());
        std::string kind = "invalid_request";
        if (const auto* failure = dynamic_cast<const Failure*>(&ex); failure && failure->kind == "signature") kind = "invalid_key";
        Json err = jobj({{"err", jstr(kind)}, {"description", jstr(ex.what())}});
        std::lock_guard<std::mutex> lock(receiver.mu);
        receiver.errs[field.first] = std::move(err);
      } catch (...) {
        log_line(receiver, "warn", std::string("ssf: SET ") + field.first + " refused: an unexpected error");
        Json err = jobj({{"err", jstr("invalid_request")}, {"description", jstr("the receiver could not handle the SET")}});
        std::lock_guard<std::mutex> lock(receiver.mu);
        receiver.errs[field.first] = std::move(err);
      }
    }
  }
  const Json* more = answer.body.type == Json::Type::Object ? answer.body.find("moreAvailable") : nullptr;
  return more && more->type == Json::Type::Bool && more->b;
}

}  // namespace

bool ReceiverImpl::poll_once() {
  std::shared_ptr<Flight> mine;
  {
    std::unique_lock<std::mutex> lock(sched);
    if (flight) {
      std::shared_ptr<Flight> current = flight;
      lock.unlock();
      std::unique_lock<std::mutex> wait(current->mu);
      current->cv.wait(wait, [&] { return current->done; });
      if (current->err) std::rethrow_exception(current->err);
      return current->result;
    }
    mine = std::make_shared<Flight>();
    flight = mine;
  }
  bool result = false;
  std::exception_ptr error;
  try {
    result = poll_now(*this);
    report_pep_stream(*this, true);
  } catch (...) {
    report_pep_stream(*this, false);
    error = std::current_exception();
  }
  {
    std::lock_guard<std::mutex> lock(sched);
    if (flight == mine) flight.reset();
    std::lock_guard<std::mutex> done(mine->mu);
    mine->done = true;
    mine->result = result;
    mine->err = error;
    mine->cv.notify_all();
  }
  if (error) std::rethrow_exception(error);
  return result;
}

void ReceiverImpl::cycle() {
  int delay = poll_interval_ms;
  {
    std::lock_guard<std::mutex> lock(sched);
    if (!running) return;
    inflight++;
  }
  try {
    if (poll_once()) delay = 0;
  } catch (const std::exception& ex) {
    log_line(*this, "warn", std::string("ssf: poll failed: ") + ex.what());
    delay = poll_interval_ms * 4;
    if (delay > 60000) delay = 60000;
  }
  {
    std::lock_guard<std::mutex> lock(sched);
    inflight--;
    next_delay_ms = delay;
    if (running && !worker_started) {
      worker_started = true;
      worker = std::thread([this] {
        for (;;) {
          int wait_ms = 0;
          {
            std::unique_lock<std::mutex> worker_lock(sched);
            if (!running) return;
            wait_ms = next_delay_ms;
          }
          if (wait_ms > 0) {
            std::unique_lock<std::mutex> worker_lock(sched);
            cv.wait_for(worker_lock, std::chrono::milliseconds(wait_ms), [this] { return !running; });
            if (!running) return;
          }
          cycle();
        }
      });
    }
    cv.notify_all();
  }
}

void ReceiverImpl::start() {
  std::uint64_t mine = 0;
  {
    std::unique_lock<std::mutex> lock(sched);
    // One start at a time. A second waits for the first and returns when it
    // left the receiver running.
    cv.wait(lock, [this] { return !starting; });
    if (running) return;
    starting = true;
    mine = epoch;
  }
  // Clears starting however this start ends, and wakes a stop waiting for it.
  struct Starting {
    ReceiverImpl& receiver;
    ~Starting() {
      std::lock_guard<std::mutex> lock(receiver.sched);
      receiver.starting = false;
      receiver.cv.notify_all();
    }
  } starting_guard{*this};
  auto stopped = [this, mine] {
    std::lock_guard<std::mutex> lock(sched);
    return epoch != mine;
  };
  Json discovered = discover_transmitter(*this);
  {
    std::lock_guard<std::mutex> lock(mu);
    config = std::move(discovered);
  }
  load_jwks(*this, true);
  Json created = ensure_stream(*this);
  const Json* delivery = created.find("delivery");
  if (!delivery || delivery->str_or("endpoint_url").empty()) throw Failure("ssf", "the stream has no poll endpoint_url");
  std::string stream_id = created.str_or("stream_id");
  std::string endpoint = delivery->str_or("endpoint_url");
  int delivered = 0;
  if (const Json* list = created.find("events_delivered"); list && list->type == Json::Type::Array) delivered = static_cast<int>(list->items.size());
  if (stopped()) throw Failure("ssf", "stop() was called while the receiver was starting; it is not running");
#if IYA_SAML_PEP
  bool have_carried = false;
  iya::pep::EventStream carried_state = iya::pep::EventStream::None;
  if (pep) {
    auto has_event = [&](const char* name) -> std::optional<bool> {
      const Json* list = created.find(name);
      if (!list || list->type != Json::Type::Array) return std::nullopt;
      bool found = false;
      for (const Json& item : list->items) {
        if (string_of(&item) == iya::pep::kPoliciesChangedEvent) found = true;
      }
      return found;
    };
    std::optional<bool> from_delivered = has_event("events_delivered");
    std::optional<bool> from_requested = has_event("events_requested");
    bool carries = from_delivered ? *from_delivered : from_requested ? *from_requested : true;
    carried_state = carries ? iya::pep::EventStream::Requested : iya::pep::EventStream::Excluded;
    have_carried = true;
    pep->SetEventStream(carried_state);
  }
#endif
  {
    std::lock_guard<std::mutex> data(mu);
    stream = std::move(created);
#if IYA_SAML_PEP
    if (have_carried) pep_carried = carried_state;
#endif
  }
  {
    std::lock_guard<std::mutex> lock(sched);
    // stop() bumps the epoch and then waits for this start to end, so a stop
    // that came while this start was talking to the transmitter wins here.
    if (epoch != mine) throw Failure("ssf", "stop() was called while the receiver was starting; it is not running");
    if (running) return;
    running = true;
  }
  // The policies-changed event is about this application. Name it first, and never remove it,
  // or a later person subject would narrow the stream away from it.
#if IYA_SAML_PEP
  if (add_subjects && pep) {
    std::string application = pep->Config().application;
    if (!application.empty()) {
      SubjectCall call;
      call.add = true;
      call.format = "opaque";
      call.value = std::move(application);
      std::lock_guard<std::mutex> lock(mu);
      subject_calls.insert(subject_calls.begin(), std::move(call));
    }
  }
#endif
  log_line(*this, "info", "ssf: polling stream " + stream_id + " at " + endpoint + ", delivering " + std::to_string(delivered) + " event type(s)");
  cycle();
}

void ReceiverImpl::stop() {
  std::thread joined;
  {
    std::unique_lock<std::mutex> lock(sched);
    running = false;
    epoch++;
    cv.notify_all();
    // A start in progress finishes its calls, sees the epoch moved and does not
    // run; a cycle in progress finishes its poll and does not schedule another.
    // After this, nothing of the receiver's runs a callback until start() again.
    cv.wait(lock, [this] { return inflight == 0 && !starting; });
    if (worker_started) {
      joined = std::move(worker);
      worker_started = false;
    }
  }
  if (joined.joinable()) joined.join();
#if IYA_SAML_PEP
  if (pep) pep->SetEventStream(iya::pep::EventStream::Down);
#endif
}

std::string ReceiverImpl::stream_id() const {
  std::lock_guard<std::mutex> lock(mu);
  return stream.str_or("stream_id");
}

struct SignalsReceiver::Impl {
  ReceiverImpl core;
};

SignalsReceiver::SignalsReceiver(std::unique_ptr<Impl> impl_in) : impl(std::move(impl_in)) {}
SignalsReceiver::SignalsReceiver(SignalsReceiver&&) noexcept = default;
SignalsReceiver& SignalsReceiver::operator=(SignalsReceiver&&) noexcept = default;
SignalsReceiver::~SignalsReceiver() {
  if (impl) impl->core.stop();
}

SignalsReceiver SignalsReceiver::create(ReceiverOptions options) {
  if (!options.on_end_sessions) throw Failure("config", "onEndSessions is required");
  if (!starts_with(options.transmitter, "http://") && !starts_with(options.transmitter, "https://")) {
    throw Failure("config", "transmitter must be an http(s) URL");
  }
#if IYA_SAML_PEP
  if (options.pep && !options.tls_key.empty()) {
    std::optional<std::string> thumb = iya::pep::PemThumbprint(options.tls_key);
    if (thumb && *thumb == options.pep->KeyThumbprint()) {
      throw Failure("config",
                    "the receiver's TLS client key (ssf.clientKey, or the SP's privateKey it falls back to) is pep.assertionKey; the PEP needs a key of its own");
    }
  }
#endif
  auto impl = std::make_unique<Impl>();
  ReceiverImpl& core = impl->core;
  core.transmitter = options.transmitter;
  while (!core.transmitter.empty() && core.transmitter.back() == '/') core.transmitter.pop_back();
  core.on_end = std::move(options.on_end_sessions);
  core.tls.ca = options.tls_ca;
  core.tls.cert = options.tls_cert;
  core.tls.key = options.tls_key;
  core.has_tls = !options.tls_cert.empty() || !options.tls_key.empty() || !options.tls_ca.empty();
  core.events_requested = default_events_requested();
  core.add_subjects = options.add_subjects;
#if IYA_SAML_PEP
  if (options.pep) {
    const iya::pep::PepConfig& cfg = options.pep->Config();
    bool wants = cfg.mode == iya::pep::Mode::Local || cfg.permit_cache_ms > 0;
    if (wants) {
      core.pep = std::move(options.pep);
      bool listed = false;
      for (const std::string& event : core.events_requested) {
        if (event == iya::pep::kPoliciesChangedEvent) listed = true;
      }
      if (!listed) core.events_requested.push_back(iya::pep::kPoliciesChangedEvent);
      std::shared_ptr<iya::pep::Pep> held = core.pep;
      core.handlers[iya::pep::kPoliciesChangedEvent].push_back([held](SignalEvent& event) {
        Json body;
        try {
          if (!event.payload_json.empty()) body = parse_json(event.payload_json);
        } catch (const Failure&) {
          body = Json();
        }
        held->OnPolicyEvent(to_pep_j(body));
      });
    }
  }
#endif
  for (const std::string& item : default_ending_events()) core.end_on[item] = true;
  for (const std::string& item : options.also_end_on) core.end_on[item] = true;
  core.subject_attribute = kDefaultSubject;
  core.description = options.description;
  core.poll_interval_ms = options.poll_interval_ms > 0 ? options.poll_interval_ms : 5000;
  core.max_events = options.max_events > 0 ? options.max_events : 50;
  core.next_delay_ms = core.poll_interval_ms;
  core.log = std::move(options.log);
  return SignalsReceiver(std::move(impl));
}

void SignalsReceiver::track(const std::string& local_id, const SamlLogin& login, std::optional<std::chrono::system_clock::time_point> expires) {
  remember(impl->core, tracked_from(local_id, login, impl->core.subject_attribute, expires));
}

void SignalsReceiver::untrack(const std::string& local_id) { forget(impl->core, local_id); }

void SignalsReceiver::on(const std::string& event_type, std::function<void(SignalEvent&)> handler) {
  std::lock_guard<std::mutex> lock(impl->core.mu);
  impl->core.handlers[event_type].push_back(std::move(handler));
}

void SignalsReceiver::start() { impl->core.start(); }
void SignalsReceiver::stop() { impl->core.stop(); }
bool SignalsReceiver::poll_once() { return impl->core.poll_once(); }
std::string SignalsReceiver::stream_id() const { return impl->core.stream_id(); }

std::vector<std::string> SignalsReceiver::sessions_for_person(const std::string& person) const { return impl->core.index.by_person(person); }

SessionIndex& SignalsReceiver::sessions() { return impl->core.index; }

void SignalsReceiver::end_on(const std::string& event_type, bool ends) {
  std::lock_guard<std::mutex> lock(impl->core.mu);
  impl->core.end_on[event_type] = ends;
}

std::optional<std::string> SignalsReceiver::subject_error() const {
  std::lock_guard<std::mutex> lock(impl->core.mu);
  return impl->core.subject_error;
}

const std::vector<std::string>& SignalsReceiver::events_requested() const { return impl->core.events_requested; }

void SignalsReceiver::verify(const std::string& state) {
  ReceiverImpl& core = impl->core;
  std::string endpoint;
  std::string stream_id;
  {
    std::lock_guard<std::mutex> lock(core.mu);
    endpoint = core.config.str_or("verification_endpoint");
    stream_id = core.stream.str_or("stream_id");
  }
  if (endpoint.empty()) throw Failure("ssf", "the transmitter publishes no verification_endpoint");
  if (stream_id.empty()) throw Failure("ssf", "the receiver has no stream yet; start() it first");
  std::vector<std::pair<std::string, Json>> fields;
  fields.emplace_back("stream_id", jstr(stream_id));
  if (!state.empty()) fields.emplace_back("state", jstr(state));
  Json body = jobj(std::move(fields));
  CallAnswer answer = call_transmitter(core, "POST", endpoint, &body);
  if (answer.status != 200 && answer.status != 204) {
    throw Failure("ssf", "verification at " + endpoint + " answered " + std::to_string(answer.status));
  }
}

}  // namespace iya::saml
