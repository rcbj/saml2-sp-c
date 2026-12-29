// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "crypto_table.hpp"

namespace iya::saml::crypto {
namespace {

constexpr Provider S = Provider::Standard;
constexpr Provider I = Provider::Iya;
constexpr const char* kJwt = "libjwt 3.8.0";
constexpr const char* kXmlsec = "xmlsec1 1.3.14";
constexpr const char* kOwn = "OpenSSL";

// What the Iya rows wait for. No released libjwt verifies these: 3.8.0 has
// ML-DSA only as an experimental build option (WITH_ML_DSA), and no SLH-DSA,
// composite or RFC 9864 fully-specified EdDSA name.
constexpr const char* kJwtMlDsa = "a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA";
constexpr const char* kJwtSlhDsa = "a libjwt release with SLH-DSA in JOSE (draft-ietf-cose-sphincs-plus)";
constexpr const char* kJwtComposite = "a libjwt release with draft-ietf-jose-pq-composite-sigs";
constexpr const char* kJwtPss = "a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5)";
constexpr const char* kJwtEd25519 = "a libjwt release with the RFC 9864 fully-specified name Ed25519";
constexpr const char* kXmlsecShake = "an xmlsec1 release with the SLH-DSA-SHAKE methods of draft-eastlake-rfc9231bis-xmlsec-uris";
constexpr const char* kXmlsecMlKem =
    "an xmlsec1 release with ML-KEM followed by the HKDF KeyDerivationMethod (xmlsec1 1.3.14 uses the ML-KEM shared secret as the "
    "content key; iya-sts derives the content key from it with HKDF)";

const std::vector<Row> kTable = {
    // JWS, verified (Security Event Tokens)
    {Family::JwsVerify, "RS256", S, kJwt, ""},
    {Family::JwsVerify, "RS384", S, kJwt, ""},
    {Family::JwsVerify, "RS512", S, kJwt, ""},
    {Family::JwsVerify, "PS256", I, kOwn, kJwtPss},
    {Family::JwsVerify, "PS384", I, kOwn, kJwtPss},
    {Family::JwsVerify, "PS512", I, kOwn, kJwtPss},
    {Family::JwsVerify, "ES256", S, kJwt, ""},
    {Family::JwsVerify, "ES384", S, kJwt, ""},
    {Family::JwsVerify, "ES512", S, kJwt, ""},
    {Family::JwsVerify, "ES256K", S, kJwt, ""},
    {Family::JwsVerify, "EdDSA", S, kJwt, ""},
    {Family::JwsVerify, "Ed25519", I, kOwn, kJwtEd25519},
    {Family::JwsVerify, "ML-DSA-44", I, kOwn, kJwtMlDsa},
    {Family::JwsVerify, "ML-DSA-65", I, kOwn, kJwtMlDsa},
    {Family::JwsVerify, "ML-DSA-87", I, kOwn, kJwtMlDsa},
    {Family::JwsVerify, "SLH-DSA-SHA2-128s", I, kOwn, kJwtSlhDsa},
    {Family::JwsVerify, "SLH-DSA-SHAKE-128s", I, kOwn, kJwtSlhDsa},
    {Family::JwsVerify, "ML-DSA-44-ES256", I, kOwn, kJwtComposite},
    {Family::JwsVerify, "ML-DSA-65-ES256", I, kOwn, kJwtComposite},
    {Family::JwsVerify, "ML-DSA-65-ES384", I, kOwn, kJwtComposite},
    {Family::JwsVerify, "ML-DSA-87-ES384", I, kOwn, kJwtComposite},
    {Family::JwsVerify, "ML-DSA-44-Ed25519", I, kOwn, kJwtComposite},
    {Family::JwsVerify, "ML-DSA-65-Ed25519", I, kOwn, kJwtComposite},
    {Family::JwsVerify, "ML-DSA-87-Ed448", I, kOwn, kJwtComposite},

    // XML Signature, verified (Response, Assertion, ArtifactResponse)
    {Family::XmlVerify, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", S, kXmlsec, ""},
    {Family::XmlVerify, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", S, kXmlsec, ""},
    {Family::XmlVerify, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", S, kXmlsec, ""},
    {Family::XmlVerify, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", S, kXmlsec, ""},
    {Family::XmlVerify, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384", S, kXmlsec, ""},
    {Family::XmlVerify, "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44", S, kXmlsec, ""},
    {Family::XmlVerify, "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65", S, kXmlsec, ""},
    {Family::XmlVerify, "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87", S, kXmlsec, ""},
    {Family::XmlVerify, "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s", S, kXmlsec, ""},

    // XML Signature, made (AuthnRequest over HTTP-POST, ArtifactResolve, sign_xml)
    {Family::XmlSign, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", S, kXmlsec, ""},
    {Family::XmlSign, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", S, kXmlsec, ""},
    {Family::XmlSign, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", S, kXmlsec, ""},
    {Family::XmlSign, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", S, kXmlsec, ""},
    {Family::XmlSign, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384", S, kXmlsec, ""},
    {Family::XmlSign, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512", S, kXmlsec, ""},
    {Family::XmlSign, "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44", S, kXmlsec, ""},
    {Family::XmlSign, "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65", S, kXmlsec, ""},
    {Family::XmlSign, "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87", S, kXmlsec, ""},
    {Family::XmlSign, "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s", S, kXmlsec, ""},
    {Family::XmlSign, "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s", I, kOwn, kXmlsecShake},

    // XML Encryption, the content key (EncryptedKey)
    {Family::XmlKeyTransport, "http://www.w3.org/2009/xmlenc11#rsa-oaep", S, kXmlsec, ""},
    {Family::XmlKeyTransport, "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p", S, kXmlsec, ""},
    // kw-aes256 under an ECDH-ES AgreementMethod with ConcatKDF.
    {Family::XmlKeyTransport, "http://www.w3.org/2001/04/xmlenc#kw-aes256", S, kXmlsec, ""},
    {Family::XmlKeyTransport, "http://www.w3.org/2026/08/xmldsig-more#ml-kem-512", I, kOwn, kXmlsecMlKem},
    {Family::XmlKeyTransport, "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768", I, kOwn, kXmlsecMlKem},
    {Family::XmlKeyTransport, "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024", I, kOwn, kXmlsecMlKem},

    // XML Encryption, the content (EncryptedData)
    {Family::XmlContent, "http://www.w3.org/2009/xmlenc11#aes256-gcm", S, kXmlsec, ""},
    {Family::XmlContent, "http://www.w3.org/2009/xmlenc11#aes128-gcm", S, kXmlsec, ""},
    {Family::XmlContent, "http://www.w3.org/2001/04/xmlenc#aes256-cbc", S, kXmlsec, ""},
    {Family::XmlContent, "http://www.w3.org/2001/04/xmlenc#aes128-cbc", S, kXmlsec, ""},
};

}  // namespace

const std::vector<Row>& table() { return kTable; }

Provider provider_for(Family family, const std::string& id) {
  for (const auto& row : kTable)
    if (row.family == family && id == row.id) return row.provider;
  return Provider::Iya;
}

bool is_standard(Family family, const std::string& id) { return provider_for(family, id) == Provider::Standard; }

const char* family_name(Family family) {
  switch (family) {
    case Family::JwsVerify: return "JWS verification";
    case Family::XmlVerify: return "XML Signature verification";
    case Family::XmlSign: return "XML Signature signing";
    case Family::XmlKeyTransport: return "XML Encryption key transport";
    case Family::XmlContent: return "XML Encryption content";
  }
  return "";
}

}  // namespace iya::saml::crypto
