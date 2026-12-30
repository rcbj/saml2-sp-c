// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The standard XML provider: xmlsec1 (1.3.14 or later, OpenSSL backend) for
// the XML Signature and XML Encryption rows src/crypto_table.cpp gives it.
//
// It is called after the caller's own checks, never instead of them: the
// caller has refused every algorithm outside its list, found exactly one
// Reference and checked that it names the element being consumed, refused
// duplicate IDs, and chosen the key (the identity provider's metadata
// certificate, never a KeyInfo). This layer then narrows xmlsec1 to exactly
// those choices: same-document references only, the one key it is given (no
// KeyInfo is read for a signature), and only the transforms, digest, signature
// and encryption methods the caller named.
//
// xmlsec1 is initialised once per process (std::call_once) before the first
// use; every call after that builds its own context, so calls on different
// documents may run in parallel.

#pragma once

#include <openssl/evp.h>

#include <libxml/tree.h>

#include <string>
#include <vector>

namespace iya::saml::xmlsec_std {

// Initialises xmlsec1 and its OpenSSL backend once. Throws std::runtime_error
// when the library cannot start (a version mismatch, an OpenSSL failure).
void init();

// The algorithms of one enveloped signature, as the caller validated them.
struct SignatureProfile {
  std::string id;                       // the signed element's ID, without '#'
  std::string canonicalization;         // SignedInfo's CanonicalizationMethod
  std::string signature_method;         // SignatureMethod
  std::string digest_method;            // the Reference's DigestMethod
  std::vector<std::string> transforms;  // the Reference's Transforms, in order
};

// True when `signature` (a ds:Signature child of `element`, which carries
// profile.id as its ID attribute) verifies under `key` with exactly that
// profile: one Reference, to #id, resolved to `element` itself. With
// `verified`, the octets xmlsec1 digested for that Reference (after its
// transforms) are copied there: what was verified, and nothing else.
bool verify(xmlNodePtr element, xmlNodePtr signature, EVP_PKEY* key, const SignatureProfile& profile,
            std::string* verified = nullptr);

// Fills in the DigestValue and SignatureValue of `signature`, an enveloped
// signature template (SignedInfo with its CanonicalizationMethod,
// SignatureMethod and one Reference to #id; empty DigestValue and
// SignatureValue; no KeyInfo) inside `element`, with the private `key`.
// Throws std::runtime_error on failure.
void sign(xmlNodePtr element, xmlNodePtr signature, EVP_PKEY* key, const SignatureProfile& profile);

// The content key an xenc:EncryptedKey carries, decrypted with the private
// `key`: RSA-OAEP (method_uri rsa-oaep or rsa-oaep-mgf1p) or kw-aes256 under
// an ECDH-ES AgreementMethod with ConcatKDF. Returns false on every failure,
// without saying which.
bool decrypt_key(xmlNodePtr encrypted_key, EVP_PKEY* key, const std::string& method_uri, std::string& cek);

// The plaintext of an xenc:EncryptedData under the content key `cek`, with
// cipher_uri (AES-GCM or AES-CBC) as the only content cipher allowed. Returns
// false on every failure, without saying which.
bool decrypt_content(xmlNodePtr encrypted_data, const std::string& cek, const std::string& cipher_uri, std::string& plain);

}  // namespace iya::saml::xmlsec_std
