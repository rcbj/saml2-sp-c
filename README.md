# saml2-sp

Server-side SAML 2.0 service provider with CAEP and RISC for C and C++. The protocol is implemented once, in C++17. The C header declares the same operations as `extern "C"`. Those functions are defined in this library and call the C++ classes. C callers and C++ callers link one library binary.

Version 0.4.0. License: MIT. `develop` and `main` are one commit when this tree is published.

## Using it from CMake

The build installs the library, its public headers and a CMake package. It builds static by
default and shared with `-DBUILD_SHARED_LIBS=ON`; `-DIYA_SAML_BUILD_TESTS=OFF -DIYA_SAML_BUILD_PROGRAMS=OFF`
builds the library alone (both are on only when this is the top-level project). The embedded iya-sts PEP is
optional: `-DIYA_SAML_PEP=OFF` builds without it, and a configuration with a `pep` section is then refused at
load (see [docs/remote-pep.md](docs/remote-pep.md#build)); it is on by default. Then:

```cmake
find_package(iya_saml REQUIRED)
target_link_libraries(app PRIVATE iya::saml)
```

The package finds the library's own dependencies, `iya_pep` among them when the PEP is built in, and the target carries the include
directory and C++17. `libiya_pep` is installed beside `libiya_saml`; the shared library's `INSTALL_RPATH`
is `$ORIGIN` and the package adds that directory to a consumer's link line, so a shared consumer loads both. The Docker test stage checks this: it installs the static and the shared
library and builds the C++ smoke test against each through `find_package` (`tests/package/`).

A pull request merged into `main` releases the library after the test workflow succeeds on that commit: `release.yml` tags `v<VERSION>` and makes a GitHub Release, whose source archive is what a package recipe (such as a ConanCenter one) builds from. A direct push does not release. A tag that already exists stays. A pull request into `main` that changes the library must raise `VERSION`, which the CMake project, the package and the tag all read: `version-check.yml` fails it otherwise, so the bump lands on `develop` first. `release.yml` then tags the merge commit on `main`, and a change to tests, the demo, or the docs releases nothing.

## Using it from Conan

`conanfile.py` at the root of this repository builds the library from the checkout and puts
the package `iya-saml2-sp` in your local Conan cache (Conan 2, a C++17 profile). Clone a release
tag and create it:

```sh
git clone --branch v0.1.2 https://github.com/rcbj/saml2-sp-c.git
conan create saml2-sp-c --version=0.1.2 --build=missing
```

`--version` may be left out, since the recipe reads `VERSION`; given, it must match.
`-o "iya-saml2-sp/*:shared=True"` builds the shared library, and `-o "iya-saml2-sp/*:pep=False"` builds it
without the embedded PEP (with it, the default, the package lists `iya_pep` as well as `iya_saml`); the recipe refuses Windows, which
the library does not support yet. A project then requires it like any other package:

```
[requires]
iya-saml2-sp/0.1.2

[generators]
CMakeDeps
CMakeToolchain
```

and finds it with `find_package(iya_saml REQUIRED)` as above. The package is not on
ConanCenter: its maintainers asked for a longer history before including it. `conan/` keeps
the ConanCenter-layout recipe, which builds from the release archive instead of a checkout.

## Call surfaces

C++ includes `iya/saml.hpp`. `iya::saml::ServiceProvider::create` reads a configuration document, `login` builds a signed `AuthnRequest`, and `acs` accepts the response. `SignalsReceiver` polls a Shared Signals transmitter.

C includes `iya_saml.h`. `iya_saml_create`, `iya_saml_login`, and `iya_saml_acs` are the same operations. A C failure prints the message once on stderr and returns an error. The C++ classes throw `std::runtime_error` with that message and do not log again.

## Configuration

`saml.json` keys are `entityId`, `acsUrl`, `privateKey`, `certificate`, `idpMetadata`, and the optional `signatureAlgorithm`, `encryptionKey`, `encryptionCertificate`, `allowCbcEncryption`, `requestBinding`, `responseBinding`, `idpCa`, `idpEntityId`, `nameIdFormat`, `clockSkewSeconds`, `wantAssertionsSigned`, `wantAssertionsEncrypted`, `allowUnsolicited`, `signals`, `ssf`, and `pep`. A value may be PEM text, a file path, or an `env:` / `file:` placeholder.

- `privateKey` / `certificate`: the SP's signing key and its certificate (the certificate's public key must be the key's). RSA of 2048 bits or more, EC P-256/P-384/P-521, ML-DSA-44/65/87, SLH-DSA-SHA2-128s or SLH-DSA-SHAKE-128s (PKCS#8 PEM). See [Signed by the library](#signed-by-the-library).
- `signatureAlgorithm`: the SignatureMethod, a URI or its name after `#` (`ecdsa-sha384`); it must fit `privateKey`. Omitted: the key's own (below).
- `encryptionKey` / `encryptionCertificate` (both or neither): the key encrypted assertions are opened with, RSA (2048 bits or more), EC P-256/P-384/P-521 or ML-KEM-512/768/1024, and its certificate. Omitted: `privateKey` when it is RSA or EC; an ML-DSA or SLH-DSA SP then decrypts nothing, and `wantAssertionsEncrypted: true` is refused at load.
- `allowCbcEncryption` (default `false`): accept AES-CBC content encryption, which has no integrity check.

A `pep` object turns on the embedded iya-sts remote PEP ([docs/remote-pep.md](docs/remote-pep.md)): the library registers it, sends heartbeats, pulls the policy and the catalogue, answers the PIP, decides locally (the default) or asks iya-sts centrally, and sends decision records. It does not reverse-proxy. The PEP is keyed on the SP's `entityId`, and `pdpUrl` defaults to the identity provider's `entityID`. `ServiceProvider::decide` and `decide_session` return a `Decision` whose `HttpStatus()` is 200 for a Permit and 403 for anything else; no policy, an unreachable PDP, a bad answer and an engine fault are `Unavailable`, never a Permit, and a Permit with an obligation the host did not list in `supportedObligations` is a Deny. Without a `pep` section every decision is `Unavailable`. With `IYA_SAML_PEP` on (the default) the library links [iya-pep-c](https://github.com/rcbj/iya-pep-c), pinned at `31cf567c38acb220a7768c2dda0df8b81fb196f7`; with it off, a `pep` section is refused at load (`pep is configured, and this build has no embedded PEP (build with -DIYA_SAML_PEP=ON)`). It refuses a `pep.assertionKey` whose JWK thumbprint (`iya::pep::PemThumbprint`) is that of `privateKey` or `ssf.clientKey`.

From C, `iya_saml_decide` (with the action's and the resource's properties and the context as JSON objects), `iya_saml_decide_session` and `iya_saml_pep_status` are the same operations, `iya_saml_decision` carries the Permit's `obligations_json` and `advice_json`, `iya_saml_has_pep()` says whether the PEP is built in, and `iya_saml_receiver_create` takes the receiver's TLS identity, `add_subjects` and the SP whose PEP it serves.

`ssf.clientCertificate` and `ssf.clientKey` (both or neither) are the Shared Signals receiver's own TLS client identity; without them it uses the SP key pair. `ssf.addSubjects` (default `true`) makes the receiver call Add Subject at sign-in and Remove Subject when a person's last session ends.

`signals` omitted or `true` keeps the Shared Signals receiver available and is omitted from the resolved configuration. `false` turns it off, does not require transmitter metadata, does not start a receiver, and is stored as `signals: false`. Any other value is refused: `signals must be true or false`. SAML does not send OAuth scopes, so the flag does not change the `AuthnRequest`.

`wantAssertionsSigned` defaults to refusing an unsigned assertion. Bindings are HTTP-Redirect, HTTP-POST, and HTTP-Artifact. Artifact resolution is a signed SOAP `ArtifactResolve`. What the SP signs (the key's method, or `signatureAlgorithm`) and what it verifies, on XML signatures and on Redirect queries alike, is under [Signature algorithms](#signature-algorithms). Exclusive canonicalization is `http://www.w3.org/2001/10/xml-exc-c14n#`. Success is `urn:oasis:names:tc:SAML:2.0:status:Success`. What it decrypts is under [Encryption algorithms](#encryption-algorithms). A `DOCTYPE` is refused. RelayState on redirect is at most 80 bytes. Assertion identifiers are remembered so a response cannot be replayed. CAEP has eight event types and RISC has fourteen.

```sh
docker compose build
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-c-demo \
  saml2-sp generate-keys --config demo/saml.json
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-c-demo \
  saml2-sp metadata --config demo/saml.json
```

`saml2-sp generate-keys` writes a key and a self-signed certificate (RSA 3072 by default; `--type` ec-p256, ec-p384, ec-p521, ml-dsa-44, ml-dsa-65, ml-dsa-87, slh-dsa-sha2-128s, slh-dsa-shake-128s; `--type ml-kem-512|768|1024 --issuer-key sp.key --issuer-cert sp.crt` writes an ML-KEM encryption key whose certificate the signing key issues, keyUsage `keyEncipherment`), `CN=<--cn, or saml2-sp service provider>, O=saml2-sp`, with a URI subjectAltName of the entityID; it is never named after the entityID's host (the install script uses `--cn "saml2-sp-c demo SP"`). `saml2-sp metadata` writes the service-provider metadata.

## Shared Signals

`iya::saml::SignalsReceiver::create` discovers the transmitter, keeps one poll stream (`urn:ietf:rfc:8936`), and verifies each Security Event Token against the published JWKS. `stop` waits until a poll already running has finished. By default a session ends on `session-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, and `sessions-revoked`. Given the PEP (`ReceiverOptions::pep`) in local mode, or central mode with a Permit cache, the receiver also asks for `pep-policies-changed` (PATCHing a reused stream that lacks it), hands it to the PEP, keeps the PEP told whether the stream carries it, and adds the application as an opaque subject. `verify(state)` (`iya_saml_receiver_verify`) asks the transmitter for a verification event. The C equivalents are `iya_saml_receiver_new`, `iya_saml_receiver_start`, `iya_saml_receiver_poll`, and `iya_saml_receiver_stop`.

## Thread safety

The library is meant for a web application that serves many people at once on many request threads.

- **`ServiceProvider` (`iya_saml_sp`) may be shared by every request thread.** `login`, `acs`, `metadata`, `decide` and `decide_session` keep no per-request state on it; its configuration is fixed when it is created. The replay cache checks and records an assertion id in one step, so the same response offered on several threads at once is accepted exactly once.
- **`SignalsReceiver` (`iya_saml_receiver`) may be shared too.** `track`, `untrack`, `poll_once`, `start`, `stop`, `stream_id`, `sessions_for_person` and `sessions()` may be called from any thread. A track or untrack changes the session index and queues its Add or Remove Subject call as one step, so the transmitter hears about a person in the order the application tracked and untracked them. Polls are single-flight: a `poll_once` that finds one running waits for it and shares its result. `stop` wins over a `start` it overlaps: it waits for that start to finish its calls, the start then fails with `stop() was called while the receiver was starting`, and once `stop` has returned no poll runs and no callback is called until `start` again. `sessions()` returns the receiver's `SessionIndex`, which is itself safe to share; add and remove sessions through `track` and `untrack`, not on the index directly, or no Subject call is sent.
- **Callbacks run on the receiver's background thread** (or on the thread that called `poll_once`): `on_end_sessions` / `iya_saml_end_fn`, the handlers given to `on`, and `log`. They must not block for long, and they must not call `stop` or take a lock the application holds while it calls `stop`: `stop` waits for a running poll, and so for its callbacks. `track` and `untrack` do not wait for callbacks, so a callback may take the lock the application holds around them (the demo does). The pointers in an `iya_saml_event` are valid only during the callback.
- **A pending sign-in belongs to the browser that started it.** `login` returns the AuthnRequest id; keep it with that browser (the demo seals it into a cookie on the ACS path) and pass only that browser's ids to `acs`, never a process-wide list. An unsolicited response is accepted only with `allowUnsolicited`.
- **C getters that return `const char*`** (`iya_saml_entity_id`, `iya_saml_acs_url`, `iya_saml_request_binding`, `iya_saml_response_binding`, `iya_saml_idp_entity_id`, `iya_saml_idp_sso`, `iya_saml_ssf_client_certificate`, `iya_saml_ssf_client_key`) point into the handle's fixed configuration: they never change, are safe to read from any thread, and are valid until `iya_saml_sp_free`. `iya_saml_event_uri` returns a static string. Every other string the C API returns is the caller's: free a single string with `iya_saml_string_free`, and the structures with `iya_saml_login_free`, `iya_saml_login_request_free` and `iya_saml_decision_free`. Strings copied into a caller's buffer (`iya_saml_receiver_stream_id` and the like) are copies.
- **Sessions are the application's.** SAML has no refresh; a session lives until the assertion's `SessionNotOnOrAfter` or the application's own limit. An application that keeps sessions in a store shared by several threads or processes removes a session and untracks it together, and a sign-out, an ended session from the receiver, and a new sign-in for the same browser must not resurrect one another's rows: replace an entry only if it is still present, under one lock or one transaction per session.

## Signature algorithms

What the library verifies, then what it signs. What it decrypts is under [Encryption algorithms](#encryption-algorithms).

### Verified

`src/sigalg.cpp` verifies every signature an iya-sts identity provider can put on what this library receives, on OpenSSL. The verifier chooses the algorithm from its own list and the key, never from the token alone. JWS rows are Security Event Tokens on the Shared Signals stream (`SignalsReceiver`, C `iya_saml_verify_jws`). XML Signature rows are the signed Response, Assertion and ArtifactResponse that `acs` receives (and `iya_saml_signature_verifies`).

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

## Tests

```bash
docker build --target test .
```

The suite runs in a container. The `test` stage is not the default image. The last stage is the demo and does not run the suite.

Signatures and decryption use OpenSSL. Exclusive canonicalization uses libxml2. The JSON parser and the HTTP client are in this repository. The stub identity provider is in the test files. Keys are generated in the test. `tests/trust.c` serves HTTPS from a four-certificate chain shaped like iya-sts's and checks that the whole `idpCa` chain file is the trust store (the leaf alone is refused, and so is a forged leaf followed by the real CA certificates), that the host name is verified, and that `scripts/trust_chain.py` writes the whole chain. `TestEmbeddedPep` (`tests/pep_tests.cpp`) covers the embedded PEP against stub PDPs and transmitters, including every case of `tests/authzen/cases.json` through a local ServiceProvider, and `TestProtectedPagesAskThePep` the demo's protected pages; neither skips. `TestThePepBuildOption` (`tests/pep_build_test.c`) runs in both builds the test image makes, with `IYA_SAML_PEP` on and off, and checks that without the PEP a `pep` section is refused at load and every decision is Unavailable. The `concurrency_*` tests start their threads together at a barrier and repeat for many rounds: sixteen people signing in through one service provider at once, one response offered on eight threads (accepted once), eight browsers with their own cookies using the demo at once while another client holds a connection open, the demo's `session-revoked` handling with two people signed in, the receiver's Add/Remove Subject order under a concurrent track and untrack of the same person, `stop` during `start`, `poll_once` against `stop`, and the session index under concurrent add, take, remove and find. The test stage then builds the whole suite again with ThreadSanitizer and runs it (`tests/tsan.sh`; `tests/tsan.supp` is empty). Where the kernel's `vm.mmap_rnd_bits` is above 28 TSan cannot start inside `docker build`, and the run is skipped with a loud message; CI sets the sysctl to 28 and passes `--build-arg TSAN=required`, so it never skips there. Locally: `docker run --rm --security-opt seccomp=unconfined <test image> sh -c 'TSAN=required sh tests/tsan.sh build-tsan'`.

## Live iya-sts test and the nightly suite

```bash
python3 scripts/live_iya_sts.py
```

The script starts the latest `main` of iya-sts in a container (memory mode, no persistence, no clustering), registers the demo with it, signs in through the demo, emits CAEP `credential-change` and then `session-revoked`, and requires the demo's `GET /live-status` to show both, the second one with the local session ended. It prints JSON ending in `"ok": true`. `IYA_STS_URL` uses an iya-sts that is already running (and does not stop it), `IYA_STS_IMAGE` starts a fresh container from that image, and otherwise iya-sts `main` is cloned and built. `LIVE_STS_PORT` (default 18530) and `LIVE_DEMO_PORT` (default 18630) are the host ports. The library, the demo and the registrar build and run only in containers; the script needs the host's `python3` (standard library) and Docker. Always run it against a fresh iya-sts: a second run against an already-registered service provider is not supported.

`GET /live-status` answers `{"signedIn", "subject", "receiver", "events": [{"type", "jti"}]}` and never a token or an assertion. iya-sts `main` may put the assertion id in `SessionIndex`, so a `session-revoked` event can match no tracked session; the demo then ends the sessions whose person (the `nameidentifier` attribute) or email matches the event's subject, and no one else's, and untracks them (demo code, not the library). An event that names neither ends nothing.

`.github/workflows/nightly.yml` runs the unit suite and the live script every day at 07:58 UTC (`58 7 * * *`), and on demand. Push and pull-request CI stays in `tests.yml`.

## The iya-sts trust chain (`idpCa`)

`idpCa` (demo default `file:generated/idp-ca.pem`, relative to `demo/`) is iya-sts's TLS listener CA trust chain. `scripts/configure_iya_sts.py` writes it on every run through `scripts/trust_chain.py`: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain presented in the TLS handshake when that is missing. It prints the path, the anchor's subject and its SHA-256. `python3 scripts/trust_chain.py --idp <url>` does only that step.

The install script never prints a generated test-user password: it writes it to `demo/generated/<user>.password` (created mode 0600) and prints only that path. No line it or the live script prints carries anything derived from a password or secret.

The library loads every PEM block of `idpCa` into its OpenSSL trust store, so the path ends at the self-signed Root, and it verifies that the listener's certificate names the host in the URL: a DNS name against a DNS SAN, an IP literal (such as `127.0.0.1`) against an IP SAN. A certificate that chains to the trusted root but does not name the host is refused. This applies to the metadata fetch, artifact resolution and the Shared Signals receiver.

**Plain http.** Identity-provider metadata from a URL, artifact resolution and every Shared Signals transmitter call use https. A plain `http://` URL is refused before any connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`), because metadata carries the signing keys, an `ArtifactResolve` returns the assertion, and Shared Signals carry SETs and the bearer token. A URL with userinfo is never loopback, and a URL holding whitespace or a control character is refused outright, so no two parsers can disagree about its host. The library follows no redirect: a 3xx is returned as the answer. The error keeps the fetch's code (`metadata`, `artifact`, `ssf`) and names the scheme and host only. There is no opt-out. The SP's own entityID and ACS URL may stay http: they are never fetched.

The demo image build copies `demo/` after compiling, and `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated`, so the image carries the chain at `/app/demo/generated/idp-ca.pem` with no bind mount. Keys, secrets and metadata stay out of the image. A build before the install script has run still succeeds; the image then has no chain. Rebuild the image after re-running the install script against a different iya-sts.

## Demo

`docker compose up --build`. The demo serves requests on a bounded pool of eight threads (64 more connections may wait; beyond that it answers 503), with 10-second receive and send timeouts and 30 seconds for a whole request. Its sessions are per browser (the `sid` cookie); there is no process-wide current user. Every signed-in user sees every accepted Shared Signals event in `/live-status`, by design. `GET /healthz` is `200` with body `ok` and does not dial an identity provider. `GET /live-status` reports the sign-in and the accepted Shared Signals events as JSON, without tokens or assertions. Pages: sign-in, `/login` (redirect or POST form), `/saml/acs`, logout, and metadata. Loopback entityID and assertion-consumer URLs follow `PORT` (default 3000). Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL. `demo/saml.json` uses `file:` placeholders and omits `signals`. Do not commit `demo/generated/`.

`GET /orders/<id>` (`read`; any other method is `write`) and `GET /attribute-protected` (`read` on `attr1`) ask the PEP. Both are 401 signed out, 200 only on a Permit, and 403 for every other result. Every page links the home page and the two protected pages and shows the username, not the NameID. The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement**. The policy tab is four collapsible panes (Decisions, Cached policy, The PEP, and Control plane). Denied counts refusals. With no PEP configured it says there is no policy enforcement point. `demo/public/pep.js` redraws that tab from `GET /pep-status.html` every two seconds. `GET /pep-status` answers the PEP's status as JSON, and `GET /live-status` carries it under `pep`. `python3 scripts/configure_iya_sts.py --pep [local|central]` (a bare `--pep` is `local`) sets the PEP up: its service account `pep-saml2-sp-c-demo`, an EC P-256 key generated locally in `demo/generated/pep-key.pem` and certified through `issue-pep-credential`, the catalogue row `subject.acr` → `urn:example:acr`, the application's own policy, and the `pep` section.

With an `ssf` block and without `"signals": false`, the demo starts one poll receiver (mutual TLS) on the client certificate the install script has the realm issue (`issue-tls-client-certificate`, label `saml2-sp-c demo SSF`, never `CN=localhost`), or on the service provider's certificate when there is none.

```sh
python scripts/configure_iya_sts.py --config demo/saml.json
```

The registrar is a standard-library Python script. It calls the `saml2-sp` command for keys, metadata, and the identity-provider summary, so run it where that command is on `PATH`, such as inside the demo image (which has `python3`). It writes iya-sts's listener CA trust chain where `idpCa` names it (see above); rebuild the demo image afterwards. The container `PORT` wins over the shell `PORT`.
