# saml2-sp

C and C++ service provider for SAML 2.0 Web Browser SSO, plus a Shared Signals poll receiver. One implementation, in C++17. C and C++ call the same library. Version 0.3.0. MIT. `develop` and `main` are one commit when this tree is published. The library is a CMake package: `find_package(iya_saml)` gives `iya::saml`; static by default, shared with `BUILD_SHARED_LIBS`; `IYA_SAML_BUILD_TESTS` and `IYA_SAML_BUILD_PROGRAMS` default on only at the top level. `tests/package/check.sh` (run by the Docker test stage) installs both variants and builds the smoke test against each. A pull request merged into `main` releases the library after the test workflow succeeds on that commit: `release.yml` tags `v<VERSION>` and makes a GitHub Release, whose source archive is what a package recipe (such as a ConanCenter one) builds from. A direct push does not release. A tag that already exists stays. A pull request into `main` that changes the library must raise `VERSION`, which the CMake project, the package and the tag all read: `version-check.yml` fails it otherwise, so the bump lands on `develop` first. `release.yml` then tags the merge commit on `main`, and a change to tests, the demo, or the docs releases nothing. The root `conanfile.py` is the clone-and-`conan create` recipe ConanCenter's maintainers recommended when they declined the package (conan-io/conan-center-index#31317–#31320, 2026-11-03): it builds from the checkout's own files (`exports_sources`), takes its version from `VERSION` and refuses a different `--version`, and runs `conan/all/test_package`. `conan/` stays for a later ConanCenter submission.

## One implementation

Protocol code lives in `src/*.cpp`. `include/iya/saml.hpp` is the C++ surface (`ServiceProvider`, `SignalsReceiver`). `include/iya_saml.h` declares the same operations as `extern "C"`. The C functions are defined in this library and call the C++ classes. They are the C ABI, not a second protocol stack. Do not wrap another language port.

C functions print a failure once with `fprintf(stderr)` and return an error. C++ throws `std::runtime_error` with that message and does not log again.

## Usage

`ServiceProvider::create` or `iya_saml_create`, then login and ACS. JSON keys are `entityId`, `acsUrl`, `privateKey`, `certificate`, `idpMetadata`, optional `requestBinding`, `responseBinding`, `idpCa`, `idpEntityId`, `nameIdFormat`, `clockSkewSeconds`, `wantAssertionsSigned`, `wantAssertionsEncrypted`, `allowUnsolicited`, `signals`, `ssf`, and `pep`.

A `pep` section embeds the iya-sts remote PEP (`src/pep.cpp`, FetchContent of `iya-pep-c` at `31cf567c38acb220a7768c2dda0df8b81fb196f7`, linked when the CMake option `IYA_SAML_PEP` is on (the default; Conan option `pep`, which adds `iya_pep` to `cpp_info.libs`). With it off nothing is fetched, the PEP members of the C++ API are `#if IYA_SAML_PEP` (generated `iya/saml_build.h`), a `pep` section is refused at load like Rust's build without its `pep` feature, and the C API answers `unavailable`; the Docker test stage builds and tests both, `tests/pep_build_test.c` (`TestThePepBuildOption`) in each; `INSTALL_RPATH` `$ORIGIN` and the config's `-Wl,-rpath` keep `libiya_pep` on a shared consumer's loader path). `pdpUrl` defaults to the IdP entityID and `application` to the SP entityID. Thumbprints are `iya::pep::PemThumbprint`; a PEP key equal to `privateKey` or `ssf.clientKey` is refused, and the receiver refuses one equal to its TLS key. A Permit is HTTP 200; every other PEP result is 403. `docs/remote-pep.md` is the operator page. `tests/pep_tests.cpp` (`TestEmbeddedPep`) ports the Rust port's PEP, receiver-identity and Add/Remove Subject tests, tests the C API (`iya_saml_decide`, `iya_saml_decide_session`, `iya_saml_pep_status`, `iya_saml_receiver_create`), runs `tests/authzen/cases.json` offline, and does not skip; its central == local run needs `AUTHZEN_LIVE`. `saml2-sp generate-keys` names the certificate `CN=<--cn or saml2-sp service provider>, O=saml2-sp` with a URI SAN of the entityID, never the entityID's host.

`signals` omitted or `true` keeps the receiver available and is omitted from the resolved configuration. `false` does not start a receiver and does not require transmitter metadata, and the resolved configuration includes `signals: false`. A non-boolean fails with `signals must be true or false`. The flag does not change the AuthnRequest: SAML does not send OAuth scopes.

Request bindings are `redirect` and `post`. Response bindings are `post`, `redirect`, and `artifact`. Artifact resolution is a signed SOAP `ArtifactResolve`. The SP signs HTTP-Redirect queries with RSA-SHA256 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`). Exclusive canonicalization is `http://www.w3.org/2001/10/xml-exc-c14n#`. Success is `urn:oasis:names:tc:SAML:2.0:status:Success`. `wantAssertionsSigned` defaults to refusing an unsigned assertion. `saml2-sp generate-keys` writes a self-signed RSA certificate. `saml2-sp metadata` writes service-provider metadata.

OpenSSL 3.5 or later signs, verifies, and decrypts, and does TLS. What it verifies and signs is in README.md, Signature algorithms; what it decrypts is in README.md, Encryption algorithms. libxml2 parses XML and canonicalizes it. The JSON parser and the HTTP/1.1 client are in this repository.

## Tests

```bash
docker build --target test .
```

The named `test` stage runs `ctest` and is not the default image. The last stage is the demo and does not run the suite. GitHub Actions uses `docker build --target test .`. Do not compile this library on the host. The test image includes python3 so the registrar checks can run. `scripts/configure_iya_sts.py` is standard-library Python and must not invoke another language toolchain; it needs the `saml2-sp` command, so the live driver runs it inside the demo image (which has `python3` and `openssl`).

Signatures and decryption are real. The stub identity provider signs with this library's exclusive canonicalization and is created inside the tests. `tests/trust.c` (target `saml_trust_tests`) serves HTTPS from a four-certificate chain shaped like iya-sts's and checks that the whole `idpCa` chain file is the trust store (the leaf alone and a forged leaf before the real CA certificates are refused), that the host name is verified (right chain, wrong name refused; DNS name and `127.0.0.1` via an IP SAN accepted), and that `scripts/trust_chain.py` writes the whole chain from `GET /tls/server-certificate` and from the handshake. `TestLiveStatusReportsTheSignInWithoutTokens` runs the `saml-demo` binary.

## Live test and nightly

`python3 scripts/live_iya_sts.py` (host stdlib python3 and Docker; never CMake on the host) starts a fresh iya-sts `main` in memory mode as container `iya-sts-live-saml2-sp-c` on `LIVE_STS_PORT` (default 18530), copies the checkout to a scratch build context, builds the demo image, runs `scripts/configure_iya_sts.py` inside it as the host user on the host network (key pair, metadata, trust chain into the context's `demo/generated`), rebuilds the image (which bakes the chain in), checks the image's chain equals the saved one, runs `saml2-sp-c-live-demo` with `--network host` on `LIVE_DEMO_PORT` (default 18630) mounting `sp.key`, `sp.crt` and `idp-metadata.xml`, and `ssf-client.key` and `ssf-client.crt` once they are readable (the script waits for them), signs in through `/authn-api`, emits `credential-change` then `session-revoked`, and checks `GET /live-status`. `IYA_STS_URL` and `IYA_STS_IMAGE` select an existing iya-sts or image. It never binds 3000, 8081 or 18481-18495. Secrets reach docker as `-e NAME`. Always against a fresh iya-sts: a second run against an already-registered service provider is not supported. `.github/workflows/nightly.yml` runs the unit image and the live script at 07:58 UTC (`58 7 * * *`).

`/live-status` is `{signedIn, subject, receiver, events: [{type, jti}]}`, never tokens. When `session-revoked` matched no tracked session (iya-sts `main` may put the assertion id in `SessionIndex`), the demo (`start_receiver` in `src/demo_main.cpp`, not the library) ends the sessions whose person or email matches the event's subject, and only those, and untracks them. The demo serves on a bounded pool (8 workers, 64 waiting) with recv/send timeouts; at shutdown it drains the pool, stops the receiver, joins its start thread and drops it before the session table goes. README *Thread safety* is the library's contract; the `concurrency_*` tests and the ThreadSanitizer pass of the test stage (`tests/tsan.sh`, CI sets `vm.mmap_rnd_bits=28` and `TSAN=required`) hold it.

## idpCa, the iya-sts trust chain

`idpCa` (demo default `file:generated/idp-ca.pem`) is iya-sts's listener CA trust chain. `scripts/configure_iya_sts.py` writes the whole chain on every run via `scripts/trust_chain.py` (`GET /tls/server-certificate`, falling back to the handshake) and prints the path, anchor subject and SHA-256. `src/http.cpp` loads every PEM block as an anchor and verifies the host name (`SSL_set1_host`, or `X509_VERIFY_PARAM_set1_ip_asc` for an IP literal, which gets no SNI); there is no pinning shortcut. The build stage compiles from `CMakeLists.txt`, `VERSION`, `include`, `src`, `tests`, `scripts`; the demo stage then runs `COPY demo demo`; `.dockerignore` excludes `demo/generated/*` except `idp-ca.pem`, so the image carries the chain and no keys, and a build without it still succeeds. Rebuild the demo image after re-running the install script against a different iya-sts.

**Plain http (#8).** `http_send` in `src/http.cpp` is the one place every fetch goes through (metadata URL, `ArtifactResolve`, SSF configuration, stream and poll). It refuses plain `http://` to a host that is not loopback (`127.0.0.0/8`, `::1`, `localhost`) before connecting, naming only the scheme and host; userinfo is never loopback. A URL holding whitespace or a control character (ASCII, C1, U+00A0 and the other Unicode spaces) is refused first, before the scheme check or the parse (`refuse_whitespace_or_control`, #16): another parser could read a different host, and a CR or LF in the path would reach the request line. `http_send` follows no redirect; a 3xx is returned as the status. No opt-out. The `test_plain_*` cases run inside `TestReadsTheIdentityProviderFromItsMetadata`, `TestRefusesAnArtifactFromAnotherIdentityProvider` and `TestRefusesATransmitterWithoutPollDelivery`, and `test_whitespace_urls` inside the first; `http://0.0.0.0:<port>` reaches a 127.0.0.1 listener on Linux, so they prove no connection is opened.

The install script never prints a generated test-user password: it writes it to `demo/generated/<user>.password` (created mode 0600) and prints only that path. No line it or the live script prints carries anything derived from a password or secret.

## Layout

`include/iya_saml.h`, `include/iya/saml.hpp`, `src/*.cpp`, CLI target `saml2-sp`, demo binary `saml-demo`, `scripts/configure_iya_sts.py`, `scripts/trust_chain.py`, `scripts/live_iya_sts.py`, `.github/workflows/nightly.yml`, `Dockerfile`, `docker-compose.yml`. The image name is `saml2-sp-c-demo`. Compose uses `network_mode: host`, service `saml-demo`, and `ENV PORT=3000` in the image. `GET /healthz` returns body `ok`.

## Demo

`docker compose up --build`. `GET /healthz` is `200` with body `ok`. Pages: sign-in, `/login` (redirect or POST form), `/saml/acs`, logout, metadata, and `GET /live-status`. Loopback entityID and assertion-consumer URLs follow `PORT`. Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL. `demo/saml.json` uses `file:` placeholders and omits `signals`. Do not commit `demo/generated/`.

## Signals

With an `ssf` block and without `"signals": false`, the demo starts one poll receiver on the service provider's certificate (mutual TLS). `stop` waits for an in-flight poll. CAEP has eight event types and RISC has fourteen. `scripts/configure_iya_sts.py` registers the SP metadata, pins AES-256-GCM / RSA-OAEP, turns on multiple accounts, and, unless signals are off, grants `ssf.manage`. Run it with `python scripts/configure_iya_sts.py --config demo/saml.json`. The container `PORT` wins over the shell `PORT` at registration.

```sh
docker compose build
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-c-demo \
  saml2-sp generate-keys --config demo/saml.json
```

## Signature algorithms

The algorithm list lives in one place: README.md, section "Signature algorithms" (the docs site's home page), which names every JWS algorithm and XML SignatureMethod URI `src/sigalg.cpp` verifies and states that the HTTP-Redirect binding's `SigAlg` set is the XML set: `read_redirect` in `src/provider.cpp` calls `sigalg::xml_method_supported` and `sigalg::verify_xml`, so each method is bound to its own key type and RSA is 2048 bits or more (`tests/redirect_sigalg.cpp`); keep it equal to `jws_algorithms()` and `xml_signature_methods()`. `tests/sig_vectors.cpp` (`TestEveryListedAlgorithmHasAPassingVector`) runs the iya-sts interop data in `tests/vectors` (data only, never iya-sts code; wire formats in sig-interop-vectors/SPEC.md) through the public verification path and fails when a listed algorithm has no vector that verifies, so never list one without a vector. OpenSSL 3.5 is the minimum (ML-DSA, SLH-DSA): CMake, Conan and the trixie images ask for it. A Reference with no canonicalization Transform is inclusive C14N 1.0; that is why iya-sts's ECDSA assertions fail inside a Response (rcbj/iya-sts#2692). Do not "fix" it by assuming exclusive.

README.md also has "### Signed by the library" (the `rsa-sha256` Redirect query and enveloped signatures from `redirect_query` in `src/provider.cpp` and `sign_enveloped` in `src/xml.cpp`, the generated certificate from `make_key_pair` in `src/crypto.cpp`) and "## Encryption algorithms" (`decrypt_element`, `unwrap_key`, `cipher_of` and `write_sp_metadata` in `src/protocol.cpp`; `rsa_oaep_decrypt`, `aes_gcm_decrypt`, `aes_cbc_decrypt` in `src/crypto.cpp`; covered by `tests/saml_tests.c`). Change those sections whenever any of those functions change; they are read from the code, not from older docs.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
