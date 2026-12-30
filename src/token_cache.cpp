// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "token_cache.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <sys/resource.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace iya {
namespace saml {
namespace tokencache {

const char *const kLabel = "iya-token-cache/v1";

namespace {

std::atomic<bool> g_lock_keys{false};

// The secure heap kLockKeys sets up (a power of two; each key is 32 bytes).
constexpr size_t kSecureHeapBytes = 64 * 1024;
constexpr int kSecureHeapMin = 32;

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
#ifdef __linux__
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) failed += std::string("prctl(PR_SET_DUMPABLE): ") + std::strerror(errno) + "; ";
#else
    failed += "prctl(PR_SET_DUMPABLE): not supported on this platform; ";
#endif
  }
  if (flags & kNoCoreFiles) {
    struct rlimit none = {0, 0};
    if (setrlimit(RLIMIT_CORE, &none) != 0) failed += std::string("setrlimit(RLIMIT_CORE): ") + std::strerror(errno) + "; ";
  }
  if (flags & kLockKeys) {
    // OpenSSL's secure heap: one mmapped arena with guard pages, mlocked and
    // (on Linux) MADV_DONTDUMP, so a key never shares a page whose unlock
    // another free could cause, and nothing is locked per key. Keys made
    // before this call stay where they are.
    int done = CRYPTO_secure_malloc_initialized() ? 1 : CRYPTO_secure_malloc_init(kSecureHeapBytes, kSecureHeapMin);
    if (done == 0) failed += "the OpenSSL secure heap: not supported on this platform, or it could not be made; ";
    else if (done == 2) failed += "the OpenSSL secure heap: made, but it could not be fully protected (locked into memory, or guarded); ";
    if (done != 0) g_lock_keys.store(true);
  }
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

SecretKey::SecretKey(SecretKey &&other) noexcept : p_(other.p_), n_(other.n_) {
  other.p_ = nullptr;
  other.n_ = 0;
}

SecretKey &SecretKey::operator=(SecretKey &&other) noexcept {
  if (this != &other) {
    Clear();
    p_ = other.p_;
    n_ = other.n_;
    other.p_ = nullptr;
    other.n_ = 0;
  }
  return *this;
}

SecretKey::~SecretKey() { Clear(); }

void SecretKey::Assign(const unsigned char *p, size_t n) {
  Clear();
  if (!p || !n) return;
  // The secure heap when there is one; otherwise (or when it is full) the
  // ordinary heap, which OPENSSL_secure_clear_free also frees.
  void *at = OPENSSL_secure_malloc(n);
  if (!at) at = OPENSSL_malloc(n);
  if (!at) throw std::bad_alloc();
  // kLockKeys was asked for, and this key did not fit in the arena: said
  // once, so an operator knows keys are no longer all locked.
  static std::atomic<bool> warned{false};
  if (CRYPTO_secure_malloc_initialized() && !CRYPTO_secure_allocated(at) && !warned.exchange(true))
    std::fprintf(stderr, "token cache: warning: the OpenSSL secure heap is full; cache keys made from now on are "
                         "in ordinary memory\n");
  p_ = static_cast<unsigned char *>(at);
  n_ = n;
  std::memcpy(p_, p, n);
}

void SecretKey::Clear() {
  if (!p_) return;
  OPENSSL_secure_clear_free(p_, n_);
  p_ = nullptr;
  n_ = 0;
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
// time, and a fetched algorithm is safe to use from every thread at once.
// Every call makes its own context from them.
struct Algorithms {
  EVP_MD *sha256 = nullptr;
  EVP_CIPHER *aes_gcm = nullptr;
  EVP_MAC *hmac = nullptr;
  Algorithms() {
    sha256 = EVP_MD_fetch(nullptr, "SHA256", nullptr);
    aes_gcm = EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr);
    hmac = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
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

std::string HmacSha256(KeyRef key, const std::string &message) {
  EVP_MAC_CTX *ctx = Algs().hmac ? EVP_MAC_CTX_new(Algs().hmac) : nullptr;
  char digest[] = "SHA256";
  OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
                         OSSL_PARAM_construct_end()};
  unsigned char out[EVP_MAX_MD_SIZE];
  size_t n = 0;
  bool ok = ctx && key.n && EVP_MAC_init(ctx, key.p, key.n, params) == 1 &&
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
    acc = ((acc << 6) | static_cast<uint32_t>(at - kB64)) & 0xffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((acc >> bits) & 0xff));
    }
  }
  // The bits the last character carries beyond the last byte must be zero.
  if (bits > 0 && (acc & ((1u << bits) - 1)) != 0) {
    out.clear();
    return false;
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

std::string SlotKey(KeyRef index_key, const std::string &ns, const std::string &id) {
  std::string message = ns;
  message.push_back('\0');
  message += id;
  std::string sum = index_key.n ? HmacSha256(index_key, message) : Sha256(message);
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

std::string Seal(KeyRef key, const std::string &kid, const std::string &ns, const std::string &slot,
                 const std::string &plaintext) {
  if (key.n != kKeyBytes) throw std::runtime_error("a token cache key must be 32 bytes");
  if (!ValidKid(kid)) throw std::runtime_error("a token cache key id must be 1 to 64 of A-Z a-z 0-9 . _ -");
  std::string nonce = Random(kNonceBytes);
  std::string aad = Aad(ns, slot, kid);
  std::vector<unsigned char> ct(plaintext.size() + kTagBytes);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  int total = 0;
  bool ok = ctx && Algs().aes_gcm && EVP_EncryptInit_ex(ctx, Algs().aes_gcm, nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kNonceBytes), nullptr) == 1 &&
            EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.p,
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

bool Open(KeyRef key, const std::string &ns, const std::string &slot, const std::string &text,
          std::string &plaintext) {
  plaintext.clear();
  if (key.n != kKeyBytes) throw std::runtime_error("a token cache key must be 32 bytes");
  Envelope env;
  if (!Parse(text, env)) return false;
  std::string aad = Aad(ns, slot, env.kid);
  size_t body = env.ct.size() - kTagBytes;
  std::vector<unsigned char> out(body + 1);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  int total = 0;
  // Everything up to the tag check is OpenSSL working or not, and says
  // nothing about the entry: a failure there throws.
  bool ready = ctx && Algs().aes_gcm && EVP_DecryptInit_ex(ctx, Algs().aes_gcm, nullptr, nullptr, nullptr) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kNonceBytes), nullptr) == 1 &&
               EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.p,
                                  reinterpret_cast<const unsigned char *>(env.nonce.data())) == 1 &&
               EVP_DecryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(aad.data()),
                                 static_cast<int>(aad.size())) == 1;
  if (ready && body) {
    ready = EVP_DecryptUpdate(ctx, out.data(), &len, reinterpret_cast<const unsigned char *>(env.ct.data()),
                              static_cast<int>(body)) == 1;
    total = len;
  }
  ready = ready && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(kTagBytes),
                                       const_cast<char *>(env.ct.data() + body)) == 1;
  if (!ready) {
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(out.data(), out.size());
    throw std::runtime_error("the token cache could not decrypt an entry (OpenSSL failed)");
  }
  // The tag: the one failure that means the entry is not what was written.
  bool ok = EVP_DecryptFinal_ex(ctx, out.data() + total, &len) == 1;
  EVP_CIPHER_CTX_free(ctx);
  if (ok) plaintext.assign(reinterpret_cast<char *>(out.data()), static_cast<size_t>(total));
  OPENSSL_cleanse(out.data(), out.size());
  return ok;
}

}  // namespace tokencache
}  // namespace saml
}  // namespace iya
