// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The one place a cryptographic provider is chosen. Every JWS algorithm, XML
// SignatureMethod, XML Encryption key-transport method and content cipher this
// library handles has one row here, naming who does the cryptography:
//
//   Standard  a maintained standard library: libjwt (JWS) or xmlsec1 with its
//             OpenSSL backend (XML Signature, XML Encryption);
//   Iya       this library's own OpenSSL code, kept for what no released
//             version of those libraries does in the form iya-sts uses.
//
// The policy (which algorithms are accepted at all, key sizes, key selection,
// the single-Reference rule, the one decryption error) is the caller's and is
// the same whichever provider a row names. Moving an algorithm to the standard
// library is a change of one row, once the interoperability vectors pass
// through it; `until` says what that waits for, and tests/crypto_table.cpp
// lists every Iya row with it.

#pragma once

#include <string>
#include <vector>

namespace iya::saml::crypto {

enum class Provider { Standard, Iya };

enum class Family {
  JwsVerify,        // JWS alg, Security Event Tokens
  XmlVerify,        // XML Signature SignatureMethod URI, received
  XmlSign,          // XML Signature SignatureMethod URI, sent
  XmlKeyTransport,  // XML Encryption EncryptedKey EncryptionMethod URI
  XmlContent,       // XML Encryption EncryptedData EncryptionMethod URI
};

struct Row {
  Family family;
  const char* id;        // the alg or URI
  Provider provider;
  const char* library;   // "libjwt 3.8.0", "xmlsec1 1.3.14", or "OpenSSL" for Iya
  const char* until;     // Iya rows: what a switch waits for; "" for Standard rows
};

const std::vector<Row>& table();
// The row's provider. An id with no row is never handled: the callers refuse
// it before asking, and this answers Iya so nothing new reaches a library.
Provider provider_for(Family family, const std::string& id);
bool is_standard(Family family, const std::string& id);
const char* family_name(Family family);

}  // namespace iya::saml::crypto
