// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "internal.hpp"

#include <openssl/evp.h>

#include <cmath>
#include <filesystem>
#include <limits>

namespace iya::saml {
namespace {

namespace fs = std::filesystem;

bool looks_like_pem(const std::string& value) { return value.find("-----BEGIN ") != std::string::npos; }

void set_field(Json& object, const std::string& key, Json value) {
  for (auto& field : object.fields) {
    if (field.first == key) {
      field.second = std::move(value);
      return;
    }
  }
  object.fields.emplace_back(key, std::move(value));
}

bool has_field(const Json& object, const std::string& key) {
  const Json* found = object.find(key);
  return found && found->type != Json::Type::Null;
}

Json json_bool(bool value) {
  Json out;
  out.type = Json::Type::Bool;
  out.b = value;
  return out;
}

Json json_string(const std::string& value) {
  Json out;
  out.type = Json::Type::String;
  out.text = value;
  return out;
}

[[maybe_unused]] Json json_number(std::int64_t value) {
  Json out;
  out.type = Json::Type::Number;
  out.num = static_cast<double>(value);
  out.text = std::to_string(value);
  return out;
}

[[maybe_unused]] bool text_is_integer(const std::string& text, std::int64_t& out) {
  if (text.empty()) return false;
  for (char c : text) {
    if (c == '.' || c == 'e' || c == 'E') return false;
  }
  try {
    std::size_t used = 0;
    long long parsed = std::stoll(text, &used, 10);
    if (used != text.size()) return false;
    out = static_cast<std::int64_t>(parsed);
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

// A SAML string field that is empty after trimming is absent.
struct TextField {
  bool present = false;
  std::string text;
};

TextField ssf_text(const Json* ssf, const char* name) {
  const Json* raw = ssf ? ssf->find(name) : nullptr;
  if (!raw || raw->type == Json::Type::Null) return {};
  if (raw->type != Json::Type::String) {
    throw Failure("config", std::string("ssf.") + name + " must be a PEM, a file path or a placeholder");
  }
  std::string trimmed = trim_copy(raw->text);
  if (trimmed.empty()) return {};
  TextField out;
  out.present = true;
  out.text = trimmed;
  return out;
}

std::string absolute_key_path(const std::string& raw, const std::string& base) {
  std::string value = expand_placeholder(trim_copy(raw));
  if (looks_like_pem(value)) return value;
  fs::path path(value);
  if (path.is_relative()) {
    fs::path root = base.empty() ? fs::current_path() : fs::path(base);
    path = root / path;
  }
  return path.lexically_normal().string();
}

const char* kMailNames[] = {"urn:oid:0.9.2342.19200300.100.1.3", "mail", "email",
                            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"};

std::string first_mail(const SamlLogin& login) {
  for (const char* name : kMailNames) {
    auto found = login.attributes.find(name);
    if (found != login.attributes.end()) {
      for (const std::string& value : found->second) {
        if (!value.empty()) return value;
      }
    }
  }
  if (login.name_id_format == kEmailNameId && !login.name_id.empty()) return login.name_id;
  return "";
}

#if IYA_SAML_PEP
iya::pep::J values_as_j(const std::vector<std::string>& values) {
  if (values.empty()) return iya::pep::J::arr();
  if (values.size() == 1) return iya::pep::J::str(values.front());
  iya::pep::J list = iya::pep::J::arr();
  for (const std::string& value : values) list.a.push_back(iya::pep::J::str(value));
  return list;
}
#endif

void put_bool(Json& object, const char* key, bool value) { object.fields.emplace_back(key, json_bool(value)); }

void put_string(Json& object, const char* key, const std::string& value) { object.fields.emplace_back(key, json_string(value)); }

[[maybe_unused]] void put_u64(Json& object, const char* key, std::uint64_t value) {
  if (value > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) value = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
  object.fields.emplace_back(key, json_number(static_cast<std::int64_t>(value)));
}

[[maybe_unused]] void put_ms(Json& object, const char* key, const std::optional<std::chrono::milliseconds>& value) {
  if (!value) return;
  put_u64(object, key, static_cast<std::uint64_t>(value->count() < 0 ? 0 : value->count()));
}

}  // namespace

const char* const kNoPepBuild = "pep is configured, and this build has no embedded PEP (build with -DIYA_SAML_PEP=ON)";

#if IYA_SAML_PEP
iya::pep::J to_pep_j(const Json& value) {
  switch (value.type) {
    case Json::Type::Null:
      return iya::pep::J::nul();
    case Json::Type::Bool:
      return iya::pep::J::boolean(value.b);
    case Json::Type::Number: {
      std::int64_t whole = 0;
      if (text_is_integer(value.text, whole)) return iya::pep::J::integer(whole);
      if (std::isfinite(value.num) && value.num == std::floor(value.num) &&
          value.num >= static_cast<double>(std::numeric_limits<std::int64_t>::min()) &&
          value.num <= static_cast<double>(std::numeric_limits<std::int64_t>::max())) {
        return iya::pep::J::integer(static_cast<std::int64_t>(value.num));
      }
      return iya::pep::J::floating(value.num);
    }
    case Json::Type::String:
      return iya::pep::J::str(value.text);
    case Json::Type::Array: {
      iya::pep::J list = iya::pep::J::arr();
      for (const Json& item : value.items) list.a.push_back(to_pep_j(item));
      return list;
    }
    case Json::Type::Object: {
      iya::pep::J object = iya::pep::J::obj();
      for (const auto& field : value.fields) object.set(field.first, to_pep_j(field.second));
      return object;
    }
  }
  return iya::pep::J::nul();
}
#endif

void fill_pep_and_ssf(ResolvedConfig& out, const Json& config, const std::string& base) {
  const Json* ssf = config.find("ssf");
  bool ssf_object = ssf && ssf->type == Json::Type::Object;
  if (ssf_object) {
    const Json* add = ssf->find("addSubjects");
    if (add && add->type != Json::Type::Null) {
      if (add->type != Json::Type::Bool) throw Failure("config", "ssf.addSubjects must be true or false");
      out.add_subjects = add->b;
    }
    TextField certificate = ssf_text(ssf, "clientCertificate");
    TextField key = ssf_text(ssf, "clientKey");
    if (certificate.present != key.present) {
      throw Failure("config", "ssf.clientCertificate and ssf.clientKey go together: give both, or neither to use the SP key pair");
    }
    if (certificate.present) {
      std::string cert_pem;
      std::string key_pem;
      try {
        cert_pem = material_text(certificate.text, base, "ssf.clientCertificate");
        key_pem = material_text(key.text, base, "ssf.clientKey");
        load_certificate(cert_pem);
        OwnedKey loaded = load_private_key(key_pem);
        int kind = EVP_PKEY_base_id(loaded.key);
        if (kind != EVP_PKEY_RSA && kind != EVP_PKEY_EC) throw Failure("config", "the private key is not RSA or EC");
      } catch (const Failure& failure) {
        std::string message = failure.what();
        if (message.find("not a usable TLS client identity") == std::string::npos) {
          throw Failure("config", "ssf.clientCertificate and ssf.clientKey are not a usable TLS client identity: " + message);
        }
        throw;
      } catch (const std::exception& failure) {
        throw Failure("config", std::string("ssf.clientCertificate and ssf.clientKey are not a usable TLS client identity: ") + failure.what());
      }
      out.ssf_client_certificate = cert_pem;
      out.ssf_client_key = key_pem;
    }
  }
  const Json* pep = config.find("pep");
  if (!pep || pep->type == Json::Type::Null) return;
#if !IYA_SAML_PEP
  // As Rust's library without its `pep` feature: a section this build cannot
  // enforce is refused, never ignored, so nothing is left unprotected unseen.
  throw Failure("config", kNoPepBuild);
#endif
  if (pep->type != Json::Type::Object) throw Failure("config", "pep must be an object");
  out.has_pep = true;
  out.pep_section = *pep;
  if (const Json* key = out.pep_section.find("assertionKey"); key && key->type == Json::Type::String && !trim_copy(key->text).empty()) {
    set_field(out.pep_section, "assertionKey", json_string(absolute_key_path(key->text, base)));
  }
  bool signals_off = false;
  if (const Json* signals = config.find("signals"); signals && signals->type == Json::Type::Bool && !signals->b) signals_off = true;
  if (ssf_object && !signals_off && !has_field(out.pep_section, "signals")) set_field(out.pep_section, "signals", json_bool(true));
  if (!has_field(out.pep_section, "tlsCa") && !out.idp_ca.empty()) set_field(out.pep_section, "tlsCa", json_string(out.idp_ca));
}

void attach_pep(SpImpl& sp) {
  if (!sp.config.has_pep) return;
#if !IYA_SAML_PEP
  throw Failure("config", kNoPepBuild);
#else
  try {
    iya::pep::PepConfig parsed = iya::pep::PepConfig::FromJson(to_pep_j(sp.config.pep_section), sp.idp.entity_id, sp.config.entity_id);
    auto pep = std::make_shared<iya::pep::Pep>(iya::pep::Pep::Create(std::move(parsed)));
    std::optional<std::string> sp_thumb = iya::pep::PemThumbprint(sp.config.private_key_pem);
    if (sp_thumb && *sp_thumb == pep->KeyThumbprint()) {
      throw Failure("config", "pep.assertionKey is the service provider's privateKey (its signing, decryption and TLS client key); the PEP needs a key of its own");
    }
    if (!sp.config.ssf_client_key.empty()) {
      std::optional<std::string> ssf_thumb = iya::pep::PemThumbprint(sp.config.ssf_client_key);
      if (ssf_thumb && *ssf_thumb == pep->KeyThumbprint()) {
        throw Failure("config", "pep.assertionKey is ssf.clientKey (the Shared Signals receiver's TLS client key); the PEP needs a key of its own");
      }
    }
    pep->Start();
    sp.config.pep = std::move(pep);
  } catch (const iya::pep::PepError& error) {
    std::string message = error.message;
    bool named = false;
    if (const Json* url = sp.config.pep_section.find("pdpUrl"); url && url->type == Json::Type::String && !trim_copy(url->text).empty()) named = true;
    if (!named && message.compare(0, std::string("pep.pdpUrl").size(), "pep.pdpUrl") == 0) {
      message += ": the identity provider's entityID is not iya-sts's URL, so name the service in pep.pdpUrl";
    }
    throw Failure("config", message);
  }
#endif
}

std::string SamlLogin::username() const {
  static const char* names[] = {"username", "preferred_username", "urn:oid:0.9.2342.19200300.100.1.1", "uid",
                                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"};
  for (const char* name : names) {
    auto found = attributes.find(name);
    if (found == attributes.end()) continue;
    for (const std::string& value : found->second) {
      if (!value.empty()) return value;
    }
  }
  return "";
}

std::string display_name(const SamlLogin& login) {
  std::string name = login.username();
  if (!name.empty()) return name;
  std::string mail = first_mail(login);
  if (!mail.empty()) return mail;
  return login.name_id;
}

#if IYA_SAML_PEP
iya::pep::Subject subject_of(const SamlLogin& login) {
  iya::pep::J properties = iya::pep::J::obj();
  for (const auto& item : login.attributes) properties.set(item.first, values_as_j(item.second));
  for (const auto& friendly : login.attribute_friendly_names) {
    if (friendly.second.empty() || properties.has(friendly.second)) continue;
    auto found = login.attributes.find(friendly.first);
    if (found == login.attributes.end()) continue;
    properties.set(friendly.second, values_as_j(found->second));
  }
  static const char* amr_names[] = {"amr", "http://schemas.microsoft.com/claims/authnmethodsreferences"};
  for (const char* name : amr_names) {
    auto found = login.attributes.find(name);
    if (found == login.attributes.end() || found->second.empty()) continue;
    iya::pep::J list = iya::pep::J::arr();
    for (const std::string& value : found->second) list.a.push_back(iya::pep::J::str(value));
    properties.set("amr", std::move(list));
    break;
  }
  if (!login.authn_context_class_ref.empty()) properties.set("acr", iya::pep::J::str(login.authn_context_class_ref));
  std::int64_t instant = unix_ms(login.authn_instant);
  if (instant > 0) properties.set("auth_time", iya::pep::J::integer(instant / 1000));
  std::string id = login.username();
  if (id.empty()) id = login.name_id;
  return iya::pep::Subject::User(id, std::move(properties));
}

#endif

#if !IYA_SAML_PEP
namespace {

Json load_failure(bool configured, const std::string& load_error, const std::string& missing) {
  Json out;
  out.type = Json::Type::Object;
  if (!configured) return out;
  put_bool(out, "running", false);
  put_string(out, "lastError", load_error.empty() ? missing : load_error);
  return out;
}

}  // namespace

Json pep_status_of(const ServiceProvider*, bool configured, const std::string& load_error) {
  // A section is refused at load in this build, so only a load failure can be shown.
  return load_failure(configured, load_error, kNoPepBuild);
}
#else
Json pep_status_of(const ServiceProvider* sp, bool configured, const std::string& load_error) {
  std::shared_ptr<iya::pep::Pep> pep = sp ? sp->pep() : nullptr;
  return pep_status_json(pep.get(), configured, load_error);
}

Json pep_status_json(const iya::pep::Pep* pep, bool configured, const std::string& load_error) {
  Json out;
  out.type = Json::Type::Object;
  if (!configured) return out;
  if (!load_error.empty()) {
    put_bool(out, "running", false);
    put_string(out, "lastError", load_error);
    return out;
  }
  if (!pep) {
    put_bool(out, "running", false);
    put_string(out, "lastError", "no pep section is configured");
    return out;
  }
  iya::pep::Status status;
  try {
    status = pep->GetStatus();
  } catch (const std::exception&) {
    put_string(out, "error", "status could not be read");
    return out;
  }
  put_string(out, "name", status.name);
  put_string(out, "mode", iya::pep::ModeName(status.mode));
  put_string(out, "application", status.application);
  put_bool(out, "registered", status.registered);
  put_bool(out, "running", status.running);
  put_bool(out, "holdsPolicy", status.holds_policy);
  put_u64(out, "policyCount", status.policy_count);
  put_string(out, "syncToken", status.sync_token);
  put_string(out, "eventStream", iya::pep::EventStreamName(status.event_stream));
  put_u64(out, "eventsReceived", status.events_received);
  put_u64(out, "decisions", status.decisions);
  put_u64(out, "allowed", status.allowed);
  put_u64(out, "refused", status.refused);
  put_u64(out, "unavailable", status.unavailable);
  put_u64(out, "undischargeable", status.undischargeable);
  put_string(out, "lastError", status.last_error);
  put_string(out, "keyThumbprint", status.key_thumbprint);
  put_string(out, "pdpUrl", status.pdp_url);
  put_u64(out, "protocolVersion", status.protocol_version);
  put_u64(out, "permitCacheEntries", status.permit_cache_entries);
  put_u64(out, "permitCacheHits", status.permit_cache_hits);
  put_u64(out, "recordsQueued", status.records_queued);
  put_string(out, "catalogueToken", status.catalogue_token);
  put_u64(out, "catalogueSubjectProperties", status.catalogue_subject_properties);
  put_ms(out, "sincePolicyUpdate", status.since_policy_update);
  put_ms(out, "sinceLastPull", status.since_last_pull);
  put_ms(out, "untilNextPull", status.until_next_pull);
  put_ms(out, "sinceLastHeartbeat", status.since_last_heartbeat);
  put_ms(out, "untilNextHeartbeat", status.until_next_heartbeat);
  put_ms(out, "sinceLastEvent", status.since_last_event);
  put_u64(out, "pullsChanged", status.pulls_changed);
  put_u64(out, "pullFailures", status.pull_failures);
  put_u64(out, "pulls", status.pulls);
  put_u64(out, "heartbeatFailures", status.heartbeat_failures);
  put_u64(out, "heartbeats", status.heartbeats);
  put_u64(out, "registrations", status.registrations);
  put_u64(out, "recordsShipped", status.records_shipped);
  put_u64(out, "recordsDropped", status.records_dropped);
  put_u64(out, "eventsIgnored", status.events_ignored);
  put_ms(out, "uptime", status.uptime);
  put_u64(out, "meanDecisionMicros", status.mean_decision_micros);
  put_u64(out, "maxDecisionMicros", status.max_decision_micros);
  return out;
}

#endif

}  // namespace iya::saml
