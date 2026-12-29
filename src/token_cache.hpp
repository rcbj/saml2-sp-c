// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The primitives of the token cache (docs/token-cache.md): the AES-256-GCM
// envelope every cache entry is kept in, the hashed slot keys, keys held in
// memory, wiping, and the opt-in process hardening. Everything here is OpenSSL
// (EVP AES-256-GCM, EVP_MAC HMAC-SHA-256, SHA-256, RAND_bytes, OPENSSL_cleanse,
// CRYPTO_memcmp, the secure heap); nothing is written by hand. This file names
// nothing of the protocol, so the same file serves every C++ library of this
// family (each in its own namespace, so two of them link into one program).

#ifndef IYA_SAML_TOKEN_CACHE_HPP
#define IYA_SAML_TOKEN_CACHE_HPP

#include <cstddef>
#include <string>

namespace iya {
namespace saml {
namespace tokencache {

constexpr size_t kKeyBytes = 32;
constexpr size_t kNonceBytes = 12;
// The first item of every entry's additional authenticated data.
extern const char *const kLabel;

void Wipe(std::string &s);
void Wipe(void *p, size_t n);
// Equal in constant time (CRYPTO_memcmp) when the lengths are equal.
bool Same(const std::string &a, const std::string &b);

// Opt-in process hardening. Never called by the library itself.
enum : unsigned {
  kNoDumps = 1,      // prctl(PR_SET_DUMPABLE, 0); Linux only
  kNoCoreFiles = 2,  // setrlimit(RLIMIT_CORE, 0)
  kLockKeys = 4,     // keys made from now on go in OpenSSL's secure heap
                     // (mlocked, and on Linux MADV_DONTDUMP)
};
// "" when every step asked for took effect, otherwise what failed (a step
// this platform has not got says "not supported on this platform").
// kLockKeys sets up OpenSSL's secure heap, which is not safe to do while
// other threads use OpenSSL: call Harden before starting any thread.
std::string Harden(unsigned flags);
bool LockingKeys();

// A key in memory: in OpenSSL's secure heap when it is initialised (kLockKeys,
// or the application's own CRYPTO_secure_malloc_init), and cleansed when it is
// destroyed. Never printed.
class SecretKey {
 public:
  SecretKey() = default;
  explicit SecretKey(const std::string &bytes);
  SecretKey(const SecretKey &other);
  SecretKey &operator=(const SecretKey &other);
  SecretKey(SecretKey &&other) noexcept;
  SecretKey &operator=(SecretKey &&other) noexcept;
  ~SecretKey();
  static SecretKey Random();
  const unsigned char *data() const { return p_; }
  size_t size() const { return n_; }
  bool empty() const { return n_ == 0; }

 private:
  void Assign(const unsigned char *p, size_t n);
  void Clear();
  unsigned char *p_ = nullptr;
  size_t n_ = 0;
};

// The bytes of a key, borrowed for one call: a SecretKey, or the bytes a key
// provider handed back (the caller wipes them), so a key is not copied again
// for every operation.
struct KeyRef {
  KeyRef(const SecretKey &key) : p(key.data()), n(key.size()) {}
  KeyRef(const std::string &bytes) : p(reinterpret_cast<const unsigned char *>(bytes.data())), n(bytes.size()) {}
  const unsigned char *p;
  size_t n;
};

std::string Random(size_t n);
std::string Sha256(const std::string &message);
std::string HmacSha256(KeyRef key, const std::string &message);
std::string B64Url(const std::string &bytes);
// Strict: only the alphabet, no padding, and the unused bits of the last
// character zero, so every byte string has exactly one encoding.
bool UnB64Url(const std::string &text, std::string &out);

// The key a store holds an identifier under: base64url of HMAC-SHA-256(index
// key, namespace NUL id), or of SHA-256 of the same when there is no index key.
std::string SlotKey(const SecretKey *index_key, const std::string &ns, const std::string &id);
std::string SlotKey(KeyRef index_key, const std::string &ns, const std::string &id);

// A key id that can go into an envelope: 1 to 64 of [A-Za-z0-9._-].
bool ValidKid(const std::string &kid);

// {"v":1,"kid":"…","nonce":"…","ct":"…"}: AES-256-GCM of plaintext under key,
// a fresh random nonce, the 16-byte tag at the end of ct, and as additional
// data the length-prefixed (4-byte big-endian) label, namespace, slot and kid.
// Throws std::runtime_error when OpenSSL fails.
std::string Seal(KeyRef key, const std::string &kid, const std::string &ns, const std::string &slot,
                 const std::string &plaintext);
// The kid of an envelope; false when text is not one.
bool EnvelopeKid(const std::string &text, std::string &kid);
// false when text is not an envelope, or does not authenticate under key for
// this namespace and slot: only then may a caller treat the entry as bad.
// Throws std::runtime_error when OpenSSL itself fails (no algorithm, no
// memory, a key of the wrong size), which says nothing about the entry.
bool Open(KeyRef key, const std::string &ns, const std::string &slot, const std::string &text,
          std::string &plaintext);

}  // namespace tokencache
}  // namespace saml
}  // namespace iya

#endif
