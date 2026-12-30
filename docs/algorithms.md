---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Which library carries each algorithm

Every algorithm below has one row in `src/crypto_table.cpp`, the only place a provider is chosen. **standard** is a released, widely used library: [libjwt](https://github.com/benmcollins/libjwt) 3.8.0 (MPL-2.0) for JWS, and [xmlsec1](https://www.aleksey.com/xmlsec/) 1.3.14 (MIT) with its OpenSSL backend for XML Signature and XML Encryption. **iya** is this library's own code on OpenSSL 3.5, kept for what no released standard library carries yet (RSASSA-PSS JWS, post-quantum and composite JWS, ML-KEM key transport with HKDF, SLH-DSA-SHAKE XML signing). Moving a row is a one-line change once the release in its last column exists and the vectors in `tests/vectors` pass on it; `crypto_table_tests TestEveryIyaRowNamesWhatItWaitsFor` prints that list.

The rules are this library's whichever provider runs: the key comes from the identity provider's metadata or the transmitter's JWKS by `kid`, never from the message; RSA keys of 2048 bits or more; `none` and HMAC on a Security Event Token are refused before any provider is asked, and so is `rsa-1_5` key transport; base64url segments are decoded strictly; an XML signature has exactly one Reference, to the element being consumed, by a same-document ID that no other element of the document carries, with only the listed transforms; post-quantum XML signatures require the empty context; and every decryption failure is the one error. PSS (`PS256`, `PS384`, `PS512`) is verified by this library's code with salt length equal to the hash length. A compact token longer than 1 MiB is refused on every row, before either provider is asked; libjwt's own JSON limits (jansson's) apply in addition on the standard rows only, and this library's JSON parser reads the header and payload on both: a member named twice is refused, and JSON nesting is limited to 64 levels. The transmitter's answers (discovery, the JWKS, polls) are read the same way.

The HTTP-Redirect binding's signature (`SigAlg` and `Signature` over the query string, SAML Bindings section 3.4.4.1) is not an XML Signature, so no XML Signature library carries it: this library's own code verifies it (`sigalg::verify_xml` on OpenSSL 3.5), with the same SignatureMethod list, key rules and metadata key as the XML rows.

| Algorithm | Use | Provider | Library | Moves to the standard library with |
|---|---|---|---|---|
| `RS256` | JWS, verified | standard | libjwt 3.8.0 | — |
| `RS384` | JWS, verified | standard | libjwt 3.8.0 | — |
| `RS512` | JWS, verified | standard | libjwt 3.8.0 | — |
| `PS256` | JWS, verified | iya | OpenSSL | a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5) |
| `PS384` | JWS, verified | iya | OpenSSL | a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5) |
| `PS512` | JWS, verified | iya | OpenSSL | a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5) |
| `ES256` | JWS, verified | standard | libjwt 3.8.0 | — |
| `ES384` | JWS, verified | standard | libjwt 3.8.0 | — |
| `ES512` | JWS, verified | standard | libjwt 3.8.0 | — |
| `ES256K` | JWS, verified | standard | libjwt 3.8.0 | — |
| `EdDSA` | JWS, verified | standard | libjwt 3.8.0 | — |
| `Ed25519` | JWS, verified | iya | OpenSSL | a libjwt release with the RFC 9864 fully-specified name Ed25519 |
| `ML-DSA-44` | JWS, verified | iya | OpenSSL | a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA |
| `ML-DSA-65` | JWS, verified | iya | OpenSSL | a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA |
| `ML-DSA-87` | JWS, verified | iya | OpenSSL | a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA |
| `SLH-DSA-SHA2-128s` | JWS, verified | iya | OpenSSL | a libjwt release with SLH-DSA in JOSE (draft-ietf-cose-sphincs-plus) |
| `SLH-DSA-SHAKE-128s` | JWS, verified | iya | OpenSSL | a libjwt release with SLH-DSA in JOSE (draft-ietf-cose-sphincs-plus) |
| `ML-DSA-44-ES256` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-65-ES256` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-65-ES384` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-87-ES384` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-44-Ed25519` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-65-Ed25519` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-87-Ed448` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `rsa-sha256` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `rsa-sha384` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `rsa-sha512` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `ecdsa-sha256` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `ecdsa-sha384` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `ml-dsa-44` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `ml-dsa-65` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `ml-dsa-87` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `slh-dsa-sha2-128s` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `rsa-sha256` | XML Signature, signed | standard | xmlsec1 1.3.14 | — |
| `rsa-sha384` | XML Signature, signed | standard | xmlsec1 1.3.14 | — |
| `rsa-sha512` | XML Signature, signed | standard | xmlsec1 1.3.14 | — |
| `ecdsa-sha256` | XML Signature, signed | standard | xmlsec1 1.3.14 | — |
| `ecdsa-sha384` | XML Signature, signed | standard | xmlsec1 1.3.14 | — |
| `ecdsa-sha512` | XML Signature, signed | standard | xmlsec1 1.3.14 | — |
| `ml-dsa-44` | XML Signature, signed | standard | xmlsec1 1.3.14 | — |
| `ml-dsa-65` | XML Signature, signed | standard | xmlsec1 1.3.14 | — |
| `ml-dsa-87` | XML Signature, signed | standard | xmlsec1 1.3.14 | — |
| `slh-dsa-sha2-128s` | XML Signature, signed | standard | xmlsec1 1.3.14 | — |
| `slh-dsa-shake-128s` | XML Signature, signed | iya | OpenSSL | an xmlsec1 release with the SLH-DSA-SHAKE methods of draft-eastlake-rfc9231bis-xmlsec-uris |
| `rsa-oaep` | XML Encryption, content key | standard | xmlsec1 1.3.14 | — |
| `rsa-oaep-mgf1p` | XML Encryption, content key | standard | xmlsec1 1.3.14 | — |
| `kw-aes256` | XML Encryption, content key | standard | xmlsec1 1.3.14 | — |
| `ml-kem-512` | XML Encryption, content key | iya | OpenSSL | an xmlsec1 release with ML-KEM followed by the HKDF KeyDerivationMethod (xmlsec1 1.3.14 uses the ML-KEM shared secret as the content key; iya-sts derives the content key from it with HKDF) |
| `ml-kem-768` | XML Encryption, content key | iya | OpenSSL | an xmlsec1 release with ML-KEM followed by the HKDF KeyDerivationMethod (xmlsec1 1.3.14 uses the ML-KEM shared secret as the content key; iya-sts derives the content key from it with HKDF) |
| `ml-kem-1024` | XML Encryption, content key | iya | OpenSSL | an xmlsec1 release with ML-KEM followed by the HKDF KeyDerivationMethod (xmlsec1 1.3.14 uses the ML-KEM shared secret as the content key; iya-sts derives the content key from it with HKDF) |
| `aes256-gcm` | XML Encryption, content | standard | xmlsec1 1.3.14 | — |
| `aes128-gcm` | XML Encryption, content | standard | xmlsec1 1.3.14 | — |
| `aes256-cbc` | XML Encryption, content | standard | xmlsec1 1.3.14 | — |
| `aes128-cbc` | XML Encryption, content | standard | xmlsec1 1.3.14 | — |

## Signature algorithms

What the library verifies, then what it signs. What it decrypts is under [Encryption algorithms](#encryption-algorithms).

### Verified

`src/sigalg.cpp` and `src/xml.cpp` verify every signature an iya-sts identity provider can put on what this library receives, through the provider [the table above](#which-library-carries-each-algorithm) names. The verifier chooses the algorithm from its own list and the key, never from the token alone. JWS rows are Security Event Tokens on the Shared Signals stream (`SignalsReceiver`, C `iya_saml_verify_jws`). XML Signature rows are the signed Response, Assertion and ArtifactResponse that `acs` receives (and `iya_saml_signature_verifies`).

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | JWS, RSASSA-PKCS1-v1_5 SHA-256 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `RS384` | JWS, RSASSA-PKCS1-v1_5 SHA-384 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `RS512` | JWS, RSASSA-PKCS1-v1_5 SHA-512 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `PS256` | JWS, RSASSA-PSS SHA-256 | Security Event Tokens | `RSA` key of 2048 bits or more; MGF1 SHA-256, salt = hash length |
| `PS384` | JWS, RSASSA-PSS SHA-384 | Security Event Tokens | as `PS256`, SHA-384 |
| `PS512` | JWS, RSASSA-PSS SHA-512 | Security Event Tokens | as `PS256`, SHA-512 |
| `ES256` | JWS, ECDSA P-256 SHA-256 | Security Event Tokens | `EC` key, `crv` `P-256`; signature raw `r \|\| s`, never DER |
| `ES384` | JWS, ECDSA P-384 SHA-384 | Security Event Tokens | `EC` key, `crv` `P-384`; raw `r \|\| s` |
| `ES512` | JWS, ECDSA P-521 SHA-512 | Security Event Tokens | `EC` key, `crv` `P-521`; raw `r \|\| s` |
| `ES256K` | JWS, ECDSA secp256k1 SHA-256 (RFC 8812) | Security Event Tokens | `EC` key, `crv` `secp256k1`; refused with a clear error if the OpenSSL build lacks the curve |
| `EdDSA` | JWS, PureEdDSA (RFC 8037) | Security Event Tokens | `OKP` key; Ed25519 or Ed448, the key's `crv` decides (Ed448 with an empty context) |
| `Ed25519` | JWS, PureEdDSA on Ed25519 | Security Event Tokens | `OKP` key, `crv` `Ed25519` only. iya-sts does not emit this name in JOSE; the suite signs its own token to prove it |
| `ML-DSA-44` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | JWS, ML-DSA | Security Event Tokens | `AKP` key, `alg` `ML-DSA-65`; pure, empty context |
| `ML-DSA-87` | JWS, ML-DSA | Security Event Tokens | `AKP` key, `alg` `ML-DSA-87`; pure, empty context |
| `SLH-DSA-SHA2-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP` key, `alg` `SLH-DSA-SHA2-128s`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP` key, `alg` `SLH-DSA-SHAKE-128s`; pure, empty context |
| `ML-DSA-44-ES256` | JWS, composite ML-DSA-44 + ECDSA P-256 | Security Event Tokens | `AKP` key; draft -03 and -07 |
| `ML-DSA-65-ES256` | JWS, composite ML-DSA-65 + ECDSA P-256 | Security Event Tokens | `AKP` key; draft -03 and -07 |
| `ML-DSA-65-ES384` | JWS, composite ML-DSA-65 + ECDSA P-384 | Security Event Tokens | `AKP` key; draft -07 |
| `ML-DSA-87-ES384` | JWS, composite ML-DSA-87 + ECDSA P-384 | Security Event Tokens | `AKP` key; draft -03 and -07 |
| `ML-DSA-44-Ed25519` | JWS, composite ML-DSA-44 + Ed25519 | Security Event Tokens | `AKP` key; draft -03 and -07 |
| `ML-DSA-65-Ed25519` | JWS, composite ML-DSA-65 + Ed25519 | Security Event Tokens | `AKP` key; draft -03 name |
| `ML-DSA-87-Ed448` | JWS, composite ML-DSA-87 + Ed448 | Security Event Tokens | `AKP` key; draft -03 name; SHAKE256 pre-hash of 64 octets |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA PKCS#1 v1.5 SHA-256 (RFC 9231) | Response, Assertion, ArtifactResponse | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA SHA-384 | Response, Assertion, ArtifactResponse | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA SHA-512 | Response, Assertion, ArtifactResponse | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA SHA-256 (RFC 9231) | Response, Assertion, ArtifactResponse | EC certificate key of 256 bits or more (P-256, P-384, P-521); SignatureValue raw `r \|\| s`, DER also read. See rcbj/iya-sts#2692 below |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA SHA-384 | Response, Assertion, ArtifactResponse | as `ecdsa-sha256` |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA-44 | Response, Assertion, ArtifactResponse | ML-DSA-44 certificate key (RFC 9881); pure, empty context, over the canonical SignedInfo |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA-65 | Response, Assertion, ArtifactResponse | ML-DSA-65 certificate key |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA-87 | Response, Assertion, ArtifactResponse | ML-DSA-87 certificate key |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA-SHA2-128s | Response, Assertion, ArtifactResponse | SLH-DSA-SHA2-128s certificate key (RFC 9909); pure, empty context |

- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 and -03 encodings of the ECDSA public key (`0x04 || x || y` and `x || y`) are both accepted, and both halves must verify; the ML-DSA half takes the composite Label as its FIPS 204 context. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. `ML-DSA-44`/`-65`/`-87` are registered (RFC 9964), as are `ES256K` (RFC 8812) and `EdDSA` (RFC 8037); the `SLH-DSA-*` JWS names and the composite names are draft names.
- **XML URIs**: the RSA and ECDSA URIs are RFC 9231. The `http://www.w3.org/2026/08/xmldsig-more#` URIs come from an individual Internet-Draft (draft-eastlake-rfc9231bis-xmlsec-uris-11) and may change. There is no composite XML method.
- **Keys**: a Security Event Token's key comes from the transmitter's JWKS, chosen by `kid`, and must fit the algorithm: `kty`, the EC curve, the OKP `crv`, and an `AKP` key's `alg` (an AKP key is bound to one algorithm); a key with `use` other than `sig` is skipped. RSA under 2048 bits is refused in JWS and XML Signature. An XML signature is checked only against the identity provider's signing certificates from its metadata (or the certificate given to `iya_saml_signature_verifies`), never against the KeyInfo certificate. Accepted certificate keys: RSA of 2048 bits or more, EC of 256 bits or more (P-256, P-384, P-521; the curve is not tied to the method's hash), ML-DSA-44/65/87 and SLH-DSA-SHA2-128s, each only for its own method. DigestMethod is read from the document: SHA-256, SHA-384 or SHA-512.
- **Refused**: an `alg` outside the list (the error lists the accepted ones), `none`, `HS256`/`HS384`/`HS512`, the RFC 9864 names `Ed448` and `ESP256`/`ESP384`/`ESP512`, DER ECDSA signatures in JWS, SHA-1 XML methods and digests, and any other SignatureMethod.
- **HTTP-Redirect binding**: a signed `SAMLResponse` query accepts the same SignatureMethod URIs as XML signatures (every XML row above) as its `SigAlg`, verified over the raw query octets (`SAMLResponse=…&RelayState=…&SigAlg=…`) against the metadata signing certificates only, through the same verifier as XML signatures. The key type is bound to the method: `rsa-sha*` only with an RSA key of 2048 bits or more (PKCS#1 v1.5), `ecdsa-sha*` only with an EC key of 256 bits or more (raw `r || s`, DER also accepted), each ML-DSA and SLH-DSA method only with a key of exactly its parameter set; so a query labelled `rsa-sha256` never verifies with an EC key. Any other `SigAlg` (SHA-1, unknown) is refused with "the query is signed with …, which is refused". What the service provider signs itself is under [Signed by the library](#signed-by-the-library).
- **Canonicalization**: SignedInfo may use exclusive or inclusive C14N (with or without comments). A Reference whose Transforms list no canonicalization is canonicalized with inclusive Canonical XML 1.0, the XMLDSig default (section 4.4.3.2), with the namespaces in scope at the signed element.
- **rcbj/iya-sts#2692**: iya-sts's ECDSA XML signatures list only the enveloped-signature transform and omit exclusive C14N. Until that is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested in a Response, because the inclusive default takes in the Response's namespaces; an ECDSA-signed Response that is the document root verifies. The library follows XML Signature and does not work around it; RSA and post-quantum signatures are not affected.
- **Runtime**: OpenSSL 3.5 or later (Apache-2.0) provides every algorithm, including ML-DSA, SLH-DSA and the FIPS 204 context string. CMake asks for it (`find_package(OpenSSL 3.5)`), the Conan recipe requires `openssl/[>=3.5 <4]`, the code does not compile against older headers, and a process that loads an older `libcrypto` at run time refuses a post-quantum signature with "needs OpenSSL 3.5 or later; this process runs …". libxml2 (2.12 or later in the Conan recipe) parses and canonicalizes XML; zlib inflates and deflates the Redirect binding. C++17 (the C API is C11). The Docker images are Debian trixie (OpenSSL 3.5).
- **Interop**: `tests/vectors` holds vectors made by iya-sts's signer (data only). `tests/sig_vectors.cpp` runs them through `iya_saml_verify_jws` and `iya_saml_signature_verifies`: every valid one verifies, every altered one is refused with the `signature` error, and `TestEveryListedAlgorithmHasAPassingVector` fails if any algorithm or SignatureMethod on the list has no vector that verifies.

### Signed by the library

Every signature is made by `Signer` (`src/signer.cpp`, OpenSSL 3.5) with the SP's signing key (`privateKey`, `certificate`). The method is the key's own unless `signatureAlgorithm` names another the key can make; `sign_enveloped` (`src/xml.cpp`) writes the enveloped signature and `redirect_query` (`src/provider.cpp`) the HTTP-Redirect query signature.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| `AuthnRequest`, HTTP-Redirect binding (`requestBinding` `redirect`, the default) | Query signature over the octets as sent, `SAMLRequest=…&RelayState=…&SigAlg=…` (SAML Bindings §3.4.4.1); `Signature` standard base64. SigAlg any SignatureMethod below | by the key | as below | `requestBinding`, `signatureAlgorithm`. Always signed |
| `AuthnRequest`, HTTP-POST binding (`requestBinding` `post`) | Enveloped XML Signature: CanonicalizationMethod and the second Transform `http://www.w3.org/2001/10/xml-exc-c14n#`, the first Transform enveloped-signature, Reference `#<ID>`, KeyInfo the SP certificate, placed after `Issuer`. SignatureMethod and DigestMethod as below | by the key | as below | `requestBinding` `post`, `signatureAlgorithm` |
| `ArtifactResolve` (SOAP, HTTP-Artifact response binding) | The same enveloped XML Signature | by the key | as below | `responseBinding` `artifact`, `signatureAlgorithm` |
| Any element by ID: `iya::saml::sign_xml`, `iya_saml_sign_xml` (the key's default method), `iya_saml_sign_xml_with` (a named method) | The same enveloped XML Signature | by the key | as below; the certificate must be the key's | the arguments |
| SP metadata (`metadata()`, `iya_saml_metadata`, `saml2-sp metadata`) | Not signed. `AuthnRequestsSigned="true"`; `KeyDescriptor use="signing"` is the SP certificate; `use="encryption"` is in [Encryption algorithms](#encryption-algorithms) | — | — | — |
| Certificates (`create_key_pair`, `create_service_provider_key_pair`, `create_typed_key_pair`, `iya_saml_create_key_pair`, `iya_saml_create_typed_key_pair`, `saml2-sp generate-keys --type`) | X.509 v3, self-signed: `sha256WithRSAEncryption`, `ecdsa-with-SHA256`, or ML-DSA / SLH-DSA (pure). An ML-KEM certificate is issued by the SP signing key (`--issuer-key`, `--issuer-cert`) with keyUsage `keyEncipherment` (RFC 9935) | RSA 3072 bits, 1095 days | RSA 2048 bits or more (`--bits` 2048/3072/4096); the types in [Configuration](#configuration) | the arguments |

SignatureMethod by key, the default first, and the DigestMethod each uses:

| Key | SignatureMethod (`http://www.w3.org/2001/04/xmldsig-more#…` / `http://www.w3.org/2026/08/xmldsig-more#…`) | DigestMethod |
|---|---|---|
| RSA, 2048 bits or more | `rsa-sha256`, `rsa-sha384`, `rsa-sha512` (RSASSA-PKCS1-v1_5) | `xmlenc#sha256`, `xmldsig-more#sha384`, `xmlenc#sha512` |
| EC P-256 / P-384 / P-521 | `ecdsa-sha256`, `ecdsa-sha384`, `ecdsa-sha512` (the curve's own hash first; SignatureValue raw `r \|\| s`) | `xmlenc#sha256`, `xmldsig-more#sha384`, `xmlenc#sha512` |
| ML-DSA-44 / 65 / 87 | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` (pure, empty context) | `xmlenc#sha256`, `xmldsig-more#sha384`, `xmlenc#sha512` |
| SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-128s | `slh-dsa-sha2-128s`, `slh-dsa-shake-128s` (pure, empty context) | `xmlenc#sha256` |

- **Refused keys**: RSA under 2048 bits (iya-sts in product wants 3072, `saml.xmlSignatureMinRsaBits`), EC curves other than P-256/384/521 (read by OID; secp256k1 has no XML method), Ed25519 and Ed448 (no method here), and any key whose certificate is not its own. There is no composite URI for XML.
- **Verified here** (`src/sigalg.cpp`, inbound) lists only methods with an interop vector; `ecdsa-sha512` and `slh-dsa-shake-128s` are signed but not in that list. `tests/outbound.cpp` checks those two with OpenSSL directly, and iya-sts accepts both (harness below).
- **Not signed**: the library sends no `LogoutRequest` or `LogoutResponse`, no signed metadata, no JWS. TLS client authentication to the Shared Signals transmitter is a TLS handshake.
- **The embedded PEP** (`pep` section) signs its RFC 7523 client assertion and DPoP proofs with `pep.assertionKey` inside [iya-pep-c](https://github.com/rcbj/iya-pep-c) ([docs/remote-pep.md](docs/remote-pep.md)); a key equal to `privateKey` or `ssf.clientKey` is refused.
- **Verified against iya-sts**: `TestEveryMethodSignsAndVerifies` signs an HTTP-Redirect and an HTTP-POST `AuthnRequest` and an `ArtifactResolve` with every key type and method; with `OUTBOUND_ARTIFACTS=<dir>` it writes them for sig-interop-vectors/outbound/tools/sts-verify.mjs, which runs iya-sts's own verifiers (local only: the iya-sts image is not public).

## Encryption algorithms

The library decrypts; it never encrypts. `decrypt_element` (`src/protocol.cpp`) reads the XML and `src/xmlenc.cpp` does the cryptography on OpenSSL 3.5, with the decryption key: `encryptionKey`, else `privateKey` when it is RSA or EC. The first `EncryptedKey` inside the encrypted element is used.

### Decrypted (received)

| What | Key management | Content encryption | Refused | Config |
|---|---|---|---|---|
| `saml:EncryptedAssertion` (POST, Redirect, Artifact), `saml:EncryptedID`, `saml:EncryptedAttribute` | **RSA**: `http://www.w3.org/2009/xmlenc11#rsa-oaep` (DigestMethod and `xenc11:MGF` SHA-1/256/384/512, the same hash for both) and `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`. **EC** (P-256/384/521): `http://www.w3.org/2001/04/xmlenc#kw-aes256` under `xenc:AgreementMethod` `http://www.w3.org/2009/xmlenc11#ECDH-ES`, `ConcatKDF` (SHA-256/384/512; AlgorithmID, PartyUInfo, PartyVInfo bit strings), the originator's `dsig11:ECKeyValue` (NamedCurve, uncompressed point, checked on the curve). **ML-KEM**: `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` with `KeyDerivationMethod` `http://www.w3.org/2021/04/xmldsig-more#hkdf` (PRF hmac-sha256/384/512, no salt, `Info`, `KeyLength` the cipher's): the HKDF output is the content key, nothing is wrapped (draft-eastlake-rfc9231bis-xmlsec-uris; OUTBOUND_SPEC section 10) | `http://www.w3.org/2009/xmlenc11#aes256-gcm`, `…#aes128-gcm` (12-octet IV, 16-octet tag); with `allowCbcEncryption: true` also `http://www.w3.org/2001/04/xmlenc#aes256-cbc`, `…#aes128-cbc` (XML Encryption padding: the last octet is the count, 1 to 16; the other padding octets are not checked) | `rsa-1_5`; `kw-aes128`/`kw-aes192`, ECDH-ES without ConcatKDF, ML-KEM without HKDF, a KeyLength that is not the cipher's; a key of another type than the `EncryptedKey` names; AES-192, AES-CBC without the opt-in, and every other content algorithm | `encryptionKey`, `encryptionCertificate`, `allowCbcEncryption`, `wantAssertionsEncrypted` (default `false`: `true` refuses a plain assertion) |

- **One error**: every cryptographic failure (a wrong key, an altered `CipherValue`, a bad tag, a bad key unwrap, bad CBC padding, and a CBC result that is not an XML element) is the same `decryption` error, "the encrypted data could not be decrypted with this service provider's key". An RSA-OAEP failure continues with a random content key, so it fails where every other failure does. AES-CBC stays unauthenticated: turn it on only for an identity provider that cannot send GCM (iya-sts sends CBC only in development).
- **Order**: the Response signature, when present, is checked before decryption; the assertion is decrypted, then its own signature is verified.
- **SP metadata** (`write_sp_metadata`): `KeyDescriptor use="encryption"` carries the encryption certificate (`encryptionCertificate`, or the SP certificate when `privateKey` is the RSA decryption key) and `EncryptionMethod` lists exactly what is accepted: the content ciphers (CBC only with `allowCbcEncryption`), then the key management of that key's type (RSA: `rsa-oaep`, `rsa-oaep-mgf1p`; ML-KEM: its `ml-kem-*` URI). iya-sts ignores `EncryptionMethod` and picks by the certificate's key type (OUTBOUND_SPEC section 10).
- **EC encryption keys and iya-sts**: iya-sts refuses SP metadata that carries an EC encryption key ([rcbj/iya-sts#2710](https://github.com/rcbj/iya-sts/issues/2710)), so this library leaves an EC decryption key out of the metadata. Set the certificate as the SP's `samlEncryptionCertificate` in iya-sts instead; iya-sts then encrypts with ECDH-ES, which this library decrypts.
- **ML-KEM with iya-sts**: register the ML-KEM certificate as the encryption certificate (SP metadata does it); iya-sts encrypts to it in every mode once the SP metadata carries it. Make the key with `saml2-sp generate-keys --type ml-kem-768 --key enc.key --cert enc.crt --issuer-key sp.key --issuer-cert sp.crt`, or with OpenSSL 3.5:

  ```sh
  openssl genpkey -algorithm ML-KEM-768 -out enc.key
  openssl pkey -in enc.key -pubout -out enc.pub
  printf '[e]\nkeyUsage=critical,keyEncipherment\n' > kem.cnf
  openssl x509 -new -key sp.key -force_pubkey enc.pub -subj "/CN=saml2-sp encryption" -days 1095 -extfile kem.cnf -extensions e -out enc.crt
  ```
- **Interop**: `tests/outbound.cpp` decrypts every assertion in `tests/vectors/outbound/xmlenc` (encrypted by iya-sts's own code: ML-KEM-512/768/1024, EC P-256, RSA `rsa-oaep` and `rsa-oaep-mgf1p`) and checks that another key of the same type or an altered byte fails with the one error; `TestEveryDecryptedAlgorithmHasAPassingCase` fails when a method this library accepts has no passing case.
- **Sent**: nothing. The library encrypts no request and no NameID, and has no JWE support (Security Event Tokens are signed JWS only).

**Other cryptography**: request and message IDs are `_` + 160 random bits from OpenSSL `RAND_bytes`; HTTP-Artifact `SourceID` is checked as SHA-1 of the IdP entityID (an identifier, not a signature); certificate fingerprints shown by `generate-keys` are SHA-256; the PEP key refusal compares RFC 7638 JWK thumbprints. TLS is OpenSSL's, through the library's HTTP/1.1 client.
