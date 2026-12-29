// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "token_cache.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>

#include <atomic>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace iya {
namespace saml {
namespace tokencache {

const char *const kLabel = "iya-token-cache/v1";

namespace {

std::atomic<bool> g_lock_keys{false};

constexpr size_t kTagBytes = 16;

const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

void Prefixed(std::string &out, const std::string &item) {
  uint32_t n = static_cast<uint32_t>(item.size());
  out.push_back(static_cast<char>((n >> 24) & 0xff));
  out.push_back(static_cast<char>((n >> 16) & 0xff));
  out.push_back(static_cast<char>((n >> 8) & 0xff));
  out.push_back(static_cast<char>(n & 0xff));
  out += item;
}

std::string Aad(const std::string &ns, const std::string &slot, const std::string &kid) {
  std::string out;
  Prefixed(out, kLabel);
  Prefixed(out, ns);
  Prefixed(out, slot);
  Prefixed(out, kid);
  return out;
}

// The value of "name":"…" in an envelope this file wrote, from pos on.
bool Member(const std::string &text, size_t &pos, const char *name, std::string &value) {
  std::string want = std::string("\"") + name + "\":\"";
  if (text.compare(pos, want.size(), want) != 0) return false;
  pos += want.size();
  size_t end = text.find('"', pos);
  if (end == std::string::npos) return false;
  value = text.substr(pos, end - pos);
  pos = end + 1;
  return true;
}

struct Envelope {
  std::string kid;
  std::string nonce;
  std::string ct;
};

bool Parse(const std::string &text, Envelope &out) {
  const std::string head = "{\"v\":1,";
  if (text.compare(0, head.size(), head) != 0) return false;
  size_t pos = head.size();
  std::string nonce_text;
  std::string ct_text;
  if (!Member(text, pos, "kid", out.kid) || !ValidKid(out.kid)) return false;
  if (pos >= text.size() || text[pos++] != ',') return false;
  if (!Member(text, pos, "nonce", nonce_text)) return false;
  if (pos >= text.size() || text[pos++] != ',') return false;
  if (!Member(text, pos, "ct", ct_text)) return false;
  if (pos + 1 != text.size() || text[pos] != '}') return false;
  if (!UnB64Url(nonce_text, out.nonce) || out.nonce.size() != kNonceBytes) return false;
  if (!UnB64Url(ct_text, out.ct) || out.ct.size() < kTagBytes) return false;
  return true;
}

}  // namespace

void Wipe(void *p, size_t n) {
  if (p && n) OPENSSL_cleanse(p, n);
}

void Wipe(std::string &s) {
  if (!s.empty()) OPENSSL_cleanse(&s[0], s.size());
  s.clear();
}

bool Same(const std::string &a, const std::string &b) {
  return a.size() == b.size() && (a.empty() || CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0);
}

std::string Harden(unsigned flags) {
  std::string failed;
  if (flags & kNoDumps) {
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) failed += std::string("prctl(PR_SET_DUMPABLE): ") + std::strerror(errno) + "; ";
  }
  if (flags & kNoCoreFiles) {
    struct rlimit none = {0, 0};
    if (setrlimit(RLIMIT_CORE, &none) != 0) failed += std::string("setrlimit(RLIMIT_CORE): ") + std::strerror(errno) + "; ";
  }
  if (flags & kLockKeys) g_lock_keys.store(true);
  if (!failed.empty()) failed.resize(failed.size() - 2);
  return failed;
}

bool LockingKeys() { return g_lock_keys.load(); }

SecretKey::SecretKey(const std::string &bytes) {
  Assign(reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size());
}

SecretKey::SecretKey(const SecretKey &other) { Assign(other.p_, other.n_); }

SecretKey &SecretKey::operator=(const SecretKey &other) {
  if (this != &other) Assign(other.p_, other.n_);
  return *this;
}

SecretKey::SecretKey(SecretKey &&other) noexcept : p_(other.p_), n_(other.n_), locked_(other.locked_) {
  other.p_ = nullptr;
  other.n_ = 0;
  other.locked_ = false;
}

SecretKey &SecretKey::operator=(SecretKey &&other) noexcept {
  if (this != &other) {
    Clear();
    p_ = other.p_;
    n_ = other.n_;
    locked_ = other.locked_;
    other.p_ = nullptr;
    other.n_ = 0;
    other.locked_ = false;
  }
  return *this;
}

SecretKey::~SecretKey() { Clear(); }

void SecretKey::Assign(const unsigned char *p, size_t n) {
  Clear();
  if (!p || !n) return;
  p_ = new unsigned char[n];
  n_ = n;
  std::memcpy(p_, p, n);
  if (LockingKeys()) locked_ = mlock(p_, n_) == 0;
}

void SecretKey::Clear() {
  if (!p_) return;
  OPENSSL_cleanse(p_, n_);
  if (locked_) munlock(p_, n_);
  delete[] p_;
  p_ = nullptr;
  n_ = 0;
  locked_ = false;
}

SecretKey SecretKey::Random() {
  std::string bytes = tokencache::Random(kKeyBytes);
  SecretKey key(bytes);
  Wipe(bytes);
  return key;
}

std::string Random(size_t n) {
  std::string out(n, '\0');
  if (n && RAND_bytes(reinterpret_cast<unsigned char *>(&out[0]), static_cast<int>(n)) != 1)
    throw std::runtime_error("the token cache could not get random bytes");
  return out;
}

namespace {

// The algorithms are fetched once, when first used, and kept for the life of
// the process: a fetch per call goes through OpenSSL's method store every
// time, and a fetched algorithm (and an HMAC context holding its digest,
// duplicated per call) is safe to use from every thread at once.
struct Algorithms {
  EVP_MD *sha256 = nullptr;
  EVP_CIPHER *aes_gcm = nullptr;
  EVP_MAC *hmac = nullptr;
  EVP_MAC_CTX *hmac_sha256 = nullptr;
  Algorithms() {
    sha256 = EVP_MD_fetch(nullptr, "SHA256", nullptr);
    aes_gcm = EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr);
    hmac = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
    hmac_sha256 = hmac ? EVP_MAC_CTX_new(hmac) : nullptr;
    char digest[] = "SHA256";
    OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
                           OSSL_PARAM_construct_end()};
    if (hmac_sha256 && EVP_MAC_CTX_set_params(hmac_sha256, params) != 1) {
      EVP_MAC_CTX_free(hmac_sha256);
      hmac_sha256 = nullptr;
    }
  }
  Algorithms(const Algorithms &) = delete;
  Algorithms &operator=(const Algorithms &) = delete;
};

const Algorithms &Algs() {
  // Never freed: OpenSSL may already be cleaning up at exit.
  static const Algorithms *const algorithms = new Algorithms();
  return *algorithms;
}

}  // namespace

std::string Sha256(const std::string &message) {
  unsigned char sum[EVP_MAX_MD_SIZE];
  unsigned int n = 0;
  if (!Algs().sha256 || EVP_Digest(message.data(), message.size(), sum, &n, Algs().sha256, nullptr) != 1)
    throw std::runtime_error("the token cache could not hash a slot key");
  return std::string(reinterpret_cast<char *>(sum), n);
}

std::string HmacSha256(const SecretKey &key, const std::string &message) {
  EVP_MAC_CTX *ctx = Algs().hmac_sha256 ? EVP_MAC_CTX_dup(Algs().hmac_sha256) : nullptr;
  unsigned char out[EVP_MAX_MD_SIZE];
  size_t n = 0;
  bool ok = ctx && EVP_MAC_init(ctx, key.data(), key.size(), nullptr) == 1 &&
            EVP_MAC_update(ctx, reinterpret_cast<const unsigned char *>(message.data()), message.size()) == 1 &&
            EVP_MAC_final(ctx, out, &n, sizeof out) == 1;
  EVP_MAC_CTX_free(ctx);
  if (!ok) throw std::runtime_error("the token cache could not compute a slot key");
  std::string sum(reinterpret_cast<char *>(out), n);
  OPENSSL_cleanse(out, sizeof out);
  return sum;
}

std::string B64Url(const std::string &bytes) {
  std::string out;
  const auto *p = reinterpret_cast<const unsigned char *>(bytes.data());
  size_t n = bytes.size();
  size_t i = 0;
  for (; i + 3 <= n; i += 3) {
    uint32_t v = (uint32_t(p[i]) << 16) | (uint32_t(p[i + 1]) << 8) | p[i + 2];
    out.push_back(kB64[(v >> 18) & 63]);
    out.push_back(kB64[(v >> 12) & 63]);
    out.push_back(kB64[(v >> 6) & 63]);
    out.push_back(kB64[v & 63]);
  }
  if (n - i == 1) {
    uint32_t v = uint32_t(p[i]) << 16;
    out.push_back(kB64[(v >> 18) & 63]);
    out.push_back(kB64[(v >> 12) & 63]);
  } else if (n - i == 2) {
    uint32_t v = (uint32_t(p[i]) << 16) | (uint32_t(p[i + 1]) << 8);
    out.push_back(kB64[(v >> 18) & 63]);
    out.push_back(kB64[(v >> 12) & 63]);
    out.push_back(kB64[(v >> 6) & 63]);
  }
  return out;
}

bool UnB64Url(const std::string &text, std::string &out) {
  out.clear();
  if (text.size() % 4 == 1) return false;
  uint32_t acc = 0;
  int bits = 0;
  for (char c : text) {
    const char *at = std::strchr(kB64, c);
    if (!c || !at) {
      out.clear();
      return false;
    }
    acc = (acc << 6) | static_cast<uint32_t>(at - kB64);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((acc >> bits) & 0xff));
    }
  }
  return true;
}

std::string SlotKey(const SecretKey *index_key, const std::string &ns, const std::string &id) {
  std::string message = ns;
  message.push_back('\0');
  message += id;
  std::string sum = index_key && !index_key->empty() ? HmacSha256(*index_key, message) : Sha256(message);
  Wipe(message);
  return B64Url(sum);
}

bool ValidKid(const std::string &kid) {
  if (kid.empty() || kid.size() > 64) return false;
  for (char c : kid)
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
          c == '-'))
      return false;
  return true;
}

std::string Seal(const SecretKey &key, const std::string &kid, const std::string &ns, const std::string &slot,
                 const std::string &plaintext) {
  if (key.size() != kKeyBytes) throw std::runtime_error("a token cache key must be 32 bytes");
  if (!ValidKid(kid)) throw std::runtime_error("a token cache key id must be 1 to 64 of A-Z a-z 0-9 . _ -");
  std::string nonce = Random(kNonceBytes);
  std::string aad = Aad(ns, slot, kid);
  std::vector<unsigned char> ct(plaintext.size() + kTagBytes);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  int total = 0;
  bool ok = ctx && Algs().aes_gcm && EVP_EncryptInit_ex(ctx, Algs().aes_gcm, nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kNonceBytes), nullptr) == 1 &&
            EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(),
                               reinterpret_cast<const unsigned char *>(nonce.data())) == 1 &&
            EVP_EncryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(aad.data()),
                              static_cast<int>(aad.size())) == 1;
  if (ok && !plaintext.empty()) {
    ok = EVP_EncryptUpdate(ctx, ct.data(), &len, reinterpret_cast<const unsigned char *>(plaintext.data()),
                           static_cast<int>(plaintext.size())) == 1;
    total = len;
  }
  ok = ok && EVP_EncryptFinal_ex(ctx, ct.data() + total, &len) == 1;
  total += ok ? len : 0;
  ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(kTagBytes), ct.data() + total) == 1;
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) throw std::runtime_error("the token cache could not encrypt an entry");
  std::string ct_bytes(reinterpret_cast<char *>(ct.data()), static_cast<size_t>(total) + kTagBytes);
  return "{\"v\":1,\"kid\":\"" + kid + "\",\"nonce\":\"" + B64Url(nonce) + "\",\"ct\":\"" + B64Url(ct_bytes) + "\"}";
}

bool EnvelopeKid(const std::string &text, std::string &kid) {
  Envelope env;
  if (!Parse(text, env)) return false;
  kid = env.kid;
  return true;
}

bool Open(const SecretKey &key, const std::string &ns, const std::string &slot, const std::string &text,
          std::string &plaintext) {
  plaintext.clear();
  Envelope env;
  if (key.size() != kKeyBytes || !Parse(text, env)) return false;
  std::string aad = Aad(ns, slot, env.kid);
  size_t body = env.ct.size() - kTagBytes;
  std::vector<unsigned char> out(body + 1);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  int total = 0;
  bool ok = ctx && Algs().aes_gcm && EVP_DecryptInit_ex(ctx, Algs().aes_gcm, nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kNonceBytes), nullptr) == 1 &&
            EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(),
                               reinterpret_cast<const unsigned char *>(env.nonce.data())) == 1 &&
            EVP_DecryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(aad.data()),
                              static_cast<int>(aad.size())) == 1;
  if (ok && body) {
    ok = EVP_DecryptUpdate(ctx, out.data(), &len, reinterpret_cast<const unsigned char *>(env.ct.data()),
                           static_cast<int>(body)) == 1;
    total = len;
  }
  ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(kTagBytes),
                                 const_cast<char *>(env.ct.data() + body)) == 1;
  ok = ok && EVP_DecryptFinal_ex(ctx, out.data() + total, &len) == 1;
  EVP_CIPHER_CTX_free(ctx);
  if (ok) plaintext.assign(reinterpret_cast<char *>(out.data()), static_cast<size_t>(total));
  OPENSSL_cleanse(out.data(), out.size());
  return ok;
}

}  // namespace tokencache
}  // namespace saml
}  // namespace iya
