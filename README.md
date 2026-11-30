# saml2-sp

Server-side SAML 2.0 service provider with CAEP and RISC for C and C++. The protocol is implemented once, in C++17. The C header declares the same operations as `extern "C"`. Those functions are defined in this library and call the C++ classes. C callers and C++ callers link one library binary.

Version 0.2.0. License: MIT. `develop` and `main` are one commit when this tree is published.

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

`saml.json` keys are `entityId`, `acsUrl`, `privateKey`, `certificate`, `idpMetadata`, and the optional `requestBinding`, `responseBinding`, `idpCa`, `idpEntityId`, `nameIdFormat`, `clockSkewSeconds`, `wantAssertionsSigned`, `wantAssertionsEncrypted`, `allowUnsolicited`, `signals`, `ssf`, and `pep`. A value may be PEM text, a file path, or an `env:` / `file:` placeholder.

A `pep` object turns on the embedded iya-sts remote PEP ([docs/remote-pep.md](docs/remote-pep.md)): the library registers it, sends heartbeats, pulls the policy and the catalogue, answers the PIP, decides locally (the default) or asks iya-sts centrally, and sends decision records. It does not reverse-proxy. The PEP is keyed on the SP's `entityId`, and `pdpUrl` defaults to the identity provider's `entityID`. `ServiceProvider::decide` and `decide_session` return a `Decision` whose `HttpStatus()` is 200 for a Permit and 403 for anything else; no policy, an unreachable PDP, a bad answer and an engine fault are `Unavailable`, never a Permit, and a Permit with an obligation the host did not list in `supportedObligations` is a Deny. Without a `pep` section every decision is `Unavailable`. With `IYA_SAML_PEP` on (the default) the library links [iya-pep-c](https://github.com/rcbj/iya-pep-c), pinned at `eb8d751db27bb3b6d5bc244e2be7f57440a73209`; with it off, a `pep` section is refused at load (`pep is configured, and this build has no embedded PEP (build with -DIYA_SAML_PEP=ON)`). It refuses a `pep.assertionKey` whose JWK thumbprint (`iya::pep::PemThumbprint`) is that of `privateKey` or `ssf.clientKey`.

From C, `iya_saml_decide` (with the action's and the resource's properties and the context as JSON objects), `iya_saml_decide_session` and `iya_saml_pep_status` are the same operations, `iya_saml_decision` carries the Permit's `obligations_json` and `advice_json`, `iya_saml_has_pep()` says whether the PEP is built in, and `iya_saml_receiver_create` takes the receiver's TLS identity, `add_subjects` and the SP whose PEP it serves.

`ssf.clientCertificate` and `ssf.clientKey` (both or neither) are the Shared Signals receiver's own TLS client identity; without them it uses the SP key pair. `ssf.addSubjects` (default `true`) makes the receiver call Add Subject at sign-in and Remove Subject when a person's last session ends.

`signals` omitted or `true` keeps the Shared Signals receiver available and is omitted from the resolved configuration. `false` turns it off, does not require transmitter metadata, does not start a receiver, and is stored as `signals: false`. Any other value is refused: `signals must be true or false`. SAML does not send OAuth scopes, so the flag does not change the `AuthnRequest`.

`wantAssertionsSigned` defaults to refusing an unsigned assertion. Bindings are HTTP-Redirect, HTTP-POST, and HTTP-Artifact. Artifact resolution is a signed SOAP `ArtifactResolve`. Redirect query signatures use RSA-SHA256 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`). Exclusive canonicalization is `http://www.w3.org/2001/10/xml-exc-c14n#`. Success is `urn:oasis:names:tc:SAML:2.0:status:Success`. Content encryption is AES-GCM and AES-CBC with RSA-OAEP. A `DOCTYPE` is refused. RelayState on redirect is at most 80 bytes. Assertion identifiers are remembered so a response cannot be replayed. CAEP has eight event types and RISC has fourteen.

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

`saml2-sp generate-keys` writes a self-signed RSA certificate, `CN=<--cn, or saml2-sp service provider>, O=saml2-sp`, with a URI subjectAltName of the entityID; it is never named after the entityID's host (the install script uses `--cn "saml2-sp-c demo SP"`). `saml2-sp metadata` writes the service-provider metadata.

## Shared Signals

`iya::saml::SignalsReceiver::create` discovers the transmitter, keeps one poll stream (`urn:ietf:rfc:8936`), and verifies each Security Event Token against the published JWKS. `stop` waits until a poll already running has finished. By default a session ends on `session-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, and `sessions-revoked`. Given the PEP (`ReceiverOptions::pep`) in local mode, or central mode with a Permit cache, the receiver also asks for `pep-policies-changed` (PATCHing a reused stream that lacks it), hands it to the PEP, keeps the PEP told whether the stream carries it, and adds the application as an opaque subject. `verify(state)` (`iya_saml_receiver_verify`) asks the transmitter for a verification event. The C equivalents are `iya_saml_receiver_new`, `iya_saml_receiver_start`, `iya_saml_receiver_poll`, and `iya_saml_receiver_stop`.

## Tests

```bash
docker build --target test .
```

The suite runs in a container. The `test` stage is not the default image. The last stage is the demo and does not run the suite.

Signatures and decryption use OpenSSL. Exclusive canonicalization uses libxml2. The JSON parser and the HTTP client are in this repository. The stub identity provider is in the test files. Keys are generated in the test. `tests/trust.c` serves HTTPS from a four-certificate chain shaped like iya-sts's and checks that the whole `idpCa` chain file is the trust store (the leaf alone is refused, and so is a forged leaf followed by the real CA certificates), that the host name is verified, and that `scripts/trust_chain.py` writes the whole chain. `TestEmbeddedPep` (`tests/pep_tests.cpp`) covers the embedded PEP against stub PDPs and transmitters, including every case of `tests/authzen/cases.json` through a local ServiceProvider, and `TestProtectedPagesAskThePep` the demo's protected pages; neither skips. `TestThePepBuildOption` (`tests/pep_build_test.c`) runs in both builds the test image makes, with `IYA_SAML_PEP` on and off, and checks that without the PEP a `pep` section is refused at load and every decision is Unavailable.

## Live iya-sts test and the nightly suite

```bash
python3 scripts/live_iya_sts.py
```

The script starts the latest `main` of iya-sts in a container (memory mode, no persistence, no clustering), registers the demo with it, signs in through the demo, emits CAEP `credential-change` and then `session-revoked`, and requires the demo's `GET /live-status` to show both, the second one with the local session ended. It prints JSON ending in `"ok": true`. `IYA_STS_URL` uses an iya-sts that is already running (and does not stop it), `IYA_STS_IMAGE` starts a fresh container from that image, and otherwise iya-sts `main` is cloned and built. `LIVE_STS_PORT` (default 18530) and `LIVE_DEMO_PORT` (default 18630) are the host ports. The library, the demo and the registrar build and run only in containers; the script needs the host's `python3` (standard library) and Docker. Always run it against a fresh iya-sts: a second run against an already-registered service provider is not supported.

`GET /live-status` answers `{"signedIn", "subject", "receiver", "events": [{"type", "jti"}]}` and never a token or an assertion. iya-sts `main` may put the assertion id in `SessionIndex`, so a `session-revoked` event can match no tracked session; the demo then ends its one local session and untracks it (demo code, not the library).

`.github/workflows/nightly.yml` runs the unit suite and the live script every day at 07:58 UTC (`58 7 * * *`), and on demand. Push and pull-request CI stays in `tests.yml`.

## The iya-sts trust chain (`idpCa`)

`idpCa` (demo default `file:generated/idp-ca.pem`, relative to `demo/`) is iya-sts's TLS listener CA trust chain. `scripts/configure_iya_sts.py` writes it on every run through `scripts/trust_chain.py`: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain presented in the TLS handshake when that is missing. It prints the path, the anchor's subject and its SHA-256. `python3 scripts/trust_chain.py --idp <url>` does only that step.

The install script never prints a generated test-user password: it writes it to `demo/generated/<user>.password` (created mode 0600) and prints only that path. No line it or the live script prints carries anything derived from a password or secret.

The library loads every PEM block of `idpCa` into its OpenSSL trust store, so the path ends at the self-signed Root, and it verifies that the listener's certificate names the host in the URL: a DNS name against a DNS SAN, an IP literal (such as `127.0.0.1`) against an IP SAN. A certificate that chains to the trusted root but does not name the host is refused. This applies to the metadata fetch, artifact resolution and the Shared Signals receiver.

**Plain http.** Identity-provider metadata from a URL, artifact resolution and every Shared Signals transmitter call use https. A plain `http://` URL is refused before any connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`), because metadata carries the signing keys, an `ArtifactResolve` returns the assertion, and Shared Signals carry SETs and the bearer token. A URL with userinfo is never loopback, and a URL holding whitespace or a control character is refused outright, so no two parsers can disagree about its host. The library follows no redirect: a 3xx is returned as the answer. The error keeps the fetch's code (`metadata`, `artifact`, `ssf`) and names the scheme and host only. There is no opt-out. The SP's own entityID and ACS URL may stay http: they are never fetched.

The demo image build copies `demo/` after compiling, and `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated`, so the image carries the chain at `/app/demo/generated/idp-ca.pem` with no bind mount. Keys, secrets and metadata stay out of the image. A build before the install script has run still succeeds; the image then has no chain. Rebuild the image after re-running the install script against a different iya-sts.

## Demo

`docker compose up --build`. `GET /healthz` is `200` with body `ok` and does not dial an identity provider. `GET /live-status` reports the sign-in and the accepted Shared Signals events as JSON, without tokens or assertions. Pages: sign-in, `/login` (redirect or POST form), `/saml/acs`, logout, and metadata. Loopback entityID and assertion-consumer URLs follow `PORT` (default 3000). Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL. `demo/saml.json` uses `file:` placeholders and omits `signals`. Do not commit `demo/generated/`.

`GET /orders/<id>` (`read`; any other method is `write`) and `GET /attribute-protected` (`read` on `attr1`) ask the PEP. Both are 401 signed out, 200 only on a Permit, and 403 for every other result. Every page links the home page and the two protected pages and shows the username, not the NameID. With a `pep` section the signed-in home page has a *Policy enforcement* pane (`demo/public/pep.js`, redrawn from `GET /pep-status.html`), `GET /pep-status` answers the PEP's status as JSON, and `GET /live-status` carries it under `pep`. `python3 scripts/configure_iya_sts.py --pep [local|central]` (a bare `--pep` is `local`) sets the PEP up: its service account `pep-saml-demo`, an EC P-256 key generated locally in `demo/generated/pep-key.pem` and certified through `issue-pep-credential`, the catalogue row `subject.acr` → `urn:example:acr`, the application's own policy, and the `pep` section.

With an `ssf` block and without `"signals": false`, the demo starts one poll receiver (mutual TLS) on the client certificate the install script has the realm issue (`issue-tls-client-certificate`, label `saml2-sp-c demo SSF`, never `CN=localhost`), or on the service provider's certificate when there is none.

```sh
python scripts/configure_iya_sts.py --config demo/saml.json
```

The registrar is a standard-library Python script. It calls the `saml2-sp` command for keys, metadata, and the identity-provider summary, so run it where that command is on `PATH`, such as inside the demo image (which has `python3`). It writes iya-sts's listener CA trust chain where `idpCa` names it (see above); rebuild the demo image afterwards. The container `PORT` wins over the shell `PORT`.
