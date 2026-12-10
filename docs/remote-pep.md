# Using the iya-sts Remote PEP

This library can ask iya-sts's authorization policy whether a signed-in person (a `SamlLogin` from the ACS) may do something to a resource in your application, through an embedded **Remote PEP** (Policy Enforcement Point). The PEP itself is [`iya-pep-c`](https://github.com/rcbj/iya-pep-c) at commit `1d6a8a2875267c1f3df0e2bca970963ca261f9c6` (`iya::pep`, header `iya/pep.hpp`). This library builds it from your configuration, turns a SAML sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. It does not reverse-proxy anything: your application asks, and answers the request itself. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

The library always links `iya::pep`. The PEP is off unless `saml.json` has a `pep` object. A section that names no `mode` is `local`.

The PEP never permits by default. A decision is `Permit`, `Deny` or `Unavailable`, and `Unavailable` (no policy held yet, iya-sts unreachable or answering badly, an engine fault, or a fault while deciding, which the PEP catches) must be treated as a refusal. Every PEP failure is a 403: `Decision::HttpStatus()` is 200 for a Permit and 403 for a Deny and an `Unavailable` alike. `decide` and `decide_session` do not throw.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, with the PEP's own XACML engine |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is `Unavailable`, and a Permit cache is emptied | decisions continue with the policies held |
| Policy changes | at once | on the `pep-policies-changed` event, or the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

Pick `central` when decisions are infrequent or must reflect a change immediately, and `local` when decisions are on a hot path or must survive a short outage. Both modes give the same answer for the same request: `local` maps the request through the realm's catalogue exactly as iya-sts does, and its engine is held to iya-sts's conformance corpus. `tests/authzen/cases.json` is this library's own table of SAML sign-ins and the answer each must get (see *Tests*).

## Before you start: set up iya-sts

You need an iya-sts release with embedded-PEP support (iya-sts #2026, #2027 and #2028). The steps below use the management API; `$API` is `https://<host>/realm/<realm>/admin-api` (or `https://<host>/admin-api` for the default realm) and `$TOKEN` a token for it with write access. Every step has a console equivalent, named after it.

```bash
api() { curl -s -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d "$2" "$API/$1"; }
```

### 1. Register the service provider

Register the SAML service provider in iya-sts as usual (its metadata); `scripts/configure_iya_sts.py` does it for the demo. **The PEP is keyed on the SP's `entityId`**: that is the `application` it is bound to.

**For the demo, one command does steps 1 to 6**: `python3 scripts/configure_iya_sts.py --pep central` (or `local`); see *The demo* below.

### 2. Create the PEP's service account

The PEP signs in as a service account of its own, never as a person or as the application:

```bash
api users/create '{"username":"pep-orders","invent":false,
  "credential":"none","serviceAccount":true,"owners":["admin-write"],
  "attributes":{"cn":"pep-orders","displayName":"pep-orders"}}'
api groups/add-member '{"group":"remote-peps","member":"pep-orders"}'
```

Console: **Users → New user** (tick **Service account**), then the `remote-peps` group's **Add member**.

### 3. Make the PEP's key, certify it and bind the PEP

Generate the key where the application runs. Only the certificate request leaves the machine. The request's CN is the PEP account name (`pep-saml2-sp-c-demo` in the demo), never `localhost`:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out pep-key.pem
openssl req -new -key pep-key.pem -subj /CN=pep-orders -out pep-key.csr
api xacml/issue-pep-credential "$(jq -n --rawfile csr pep-key.csr \
  '{name: "pep-orders", csr: $csr, application: "<the SP entityID>"}')"
```

`application` binds the PEP to the application in the same call (`POST /admin-api/xacml/set-pep-application` does it on its own). An EC P-256 key is preferred; RSA of 2048 bits or more is accepted. **The key must be the PEP's own**: this library refuses a configuration where its thumbprint is the SP's `privateKey` or `ssf.clientKey`, and the receiver refuses one that is its TLS client key. The comparison is `iya::pep::PemThumbprint` (RFC 7638) against `Pep::KeyThumbprint()`. An empty or unusable thumbprint does not refuse.

Console: **Protocols → XACML → Remote PEPs**, **Certify the key**, then the PEP's Overview, **Embedded in an application**.

### 4. Declare the claims your policy reads

The PEP sends a subject's claims only through the realm's AuthZEN attribute catalogue: a claim with no catalogue row is not sent (iya-sts would refuse the whole request). Add one row per claim your policy uses, on **Protocols → XACML → AuthZEN** or with `POST /admin-api/xacml/authzen/set-attribute`. For example, to make the sign-in's `acr` (its AuthnContextClassRef) available as `urn:example:acr`:

```bash
api xacml/authzen/set-attribute '{"object":"subject","property":"acr","attributeId":"urn:example:acr"}'
```

which is the row

| `object` | `property` | `attributeId` |
|---|---|---|
| `subject` | `acr` | `urn:example:acr` |

The same applies to `resource_properties`, `action_properties` and `context` members you put on an `Access`. iya-sts's [AuthZEN page](https://rcbj.github.io/iya-sts/v1.2.0/authzen.html), *The realm's conversion rules*, describes the rows.

### 5. Write the policy

The policy that decides is the application's own fine-grained authorization policy when the application enforces fine-grained authorization, and otherwise the realm's root policy. A `local` PEP is sent that policy and everything it references, and nothing else. The subject's id arrives as XACML's `subject-id`, the action's name as `action-id` and the resource's id as `resource-id`; anything else comes through the catalogue rows of step 4, or from iya-sts's PIP for attributes on the person's directory entry. The resource's type arrives as `urn:sts:xacml:authzen:resource-type`.

A root that permits `read` on an `order` when the sign-in carried an `acr`, and denies everything else, in ALFA (the console's **Policies** tab does the same):

```bash
api xacml/import-alfa "$(jq -n --arg alfa '
namespace orders {
    attribute act { category = actionCat
        id = "urn:oasis:names:tc:xacml:1.0:action:action-id" type = string }
    attribute rtype { category = resourceCat
        id = "urn:sts:xacml:authzen:resource-type" type = string }
    attribute acr { category = subjectCat id = "urn:example:acr" type = string }
    policy ordersRoot {
        id = "urn:example:orders"
        apply firstApplicable
        rule readOrder {
            permit
            target clause act == "read"
            target clause rtype == "order"
            condition integerGreaterThan(stringBagSize(acr), 0)
        }
        rule otherwise { deny }
    }
}' '{name: "orders", alfa: $alfa}')"
api xacml/set-root '{"name":"orders"}'
```

Every change to that policy, or to which policy is the root, is sent to a `local` PEP as `pep-policies-changed` (step 6).

### 6. (`local` with signals) let the event through

If the application's entry restricts its Shared Signals streams with `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed` to it. Otherwise the PEP doesn't hear of a change until its poll.

## Build

The PEP is optional, as the Rust library's `pep` feature is. The CMake option `IYA_SAML_PEP` (default `ON`) builds it in: `CMakeLists.txt` fetches `iya-pep-c` at the commit above, never a branch (`FetchContent`; a failed clone fails the build), and links `iya::pep` into `iya::saml`. `IYA_PEP_BUILD_TESTS` is forced off so the dependency's own suite is not built here. The Docker build stage installs `git` and `ca-certificates` for that fetch.

`-DIYA_SAML_PEP=OFF` builds the library without it: `iya-pep-c` is not fetched or linked, the PEP members of the C++ API (`pep()`, `decide`, `decide_session`, `subject_of`, `ReceiverOptions::pep`) are left out, and the generated header `iya/saml_build.h` defines `IYA_SAML_PEP` as `0` so a consumer can test for them. A configuration that carries a `pep` section is then **refused at load** (`config`: `pep is configured, and this build has no embedded PEP (build with -DIYA_SAML_PEP=ON)`), never ignored; `"pep": null` is no section. The C API keeps every call: `iya_saml_has_pep()` is `0`, and `iya_saml_decide` answers `unavailable` (403). The installed package's `iya_samlConfig.cmake` looks for `iya_pep` only when the PEP was built in.

With Conan, the option is `pep` (default `True`): `-o "iya-saml2-sp/*:pep=False"` builds without it, and with it the package lists `iya_pep` among its libraries beside `iya_saml`.

The test image runs both builds: `ON`, with every PEP test, and `OFF`, with the rest of the suite, `TestThePepBuildOption` (the refusal), and a consumer of the installed package that has no `iya_pep`.

The installed package carries `libiya_pep` beside `libiya_saml`. `libiya_saml.so` has `INSTALL_RPATH` `$ORIGIN`, and `iya_samlConfig.cmake` adds `-Wl,-rpath,<libdir>` to `iya::saml`'s link options, because Debian's `DT_RUNPATH` on a consumer does not cover a dependency of a dependency. `tests/package/check.sh` builds and runs a static and a shared consumer through `find_package(iya_saml)`.

## Configure

Add a `pep` object to `saml.json`. Anything else (`"pep": "local"`, a string, a number) is refused with `pep must be an object`.

```json
"pep": {
  "name": "pep-orders",
  "mode": "local",
  "assertionKey": "generated/pep-key.pem"
}
```

| Member | Default here | What it is |
|---|---|---|
| `name` | required | The PEP's service account (step 2): 1 to 128 characters of `[A-Za-z0-9._-]`. |
| `mode` | `local` | `local` (the PEP pulls its application's policies, caches them in memory and decides in process) or `central` (it asks iya-sts for every decision). |
| `assertionKey` | required | The PEP's private key file in PEM. A relative path is resolved against the configuration file's directory; `file:` and `env:` placeholders are expanded. The file is re-read when it changes. |
| `pdpUrl` | the identity provider's metadata `entityID` (iya-sts publishes its realm's issuer there, with the `/realm/<id>` prefix) | iya-sts. When the entityID is not an http(s) URL without a query, the configuration is refused and the message says to name the service in `pep.pdpUrl`. |
| `application` | the SP's `entityId` | The application the PEP is bound to (step 3). |
| `clientId` | `sts-remote-pep` | The client the PEP's assertion is presented through. |
| `signals` | on when the configuration has an `ssf` object and `signals` is not `false`; otherwise off | Whether a signal stream hands over policy-change events. |
| `pollIntervalMs` | 15000 | `local`: the poll period while the stream does not carry the event. 1000 to 86400000. |
| `fallbackPollMs` | 300000 | `local`: the poll period while the stream carries the event, in case one is lost. |
| `heartbeatIntervalMs` | 30000 | How often the PEP reports to iya-sts. |
| `permitCacheMs` | 0 (off) | `central` only: reuse a Permit for this long, at most 60000. Refused in `local` mode. |
| `permitCacheMaxEntries` | 10000 | `central`: the most Permits the cache holds; past it the least recently used is dropped. 1 to 1000000, refused outside that range. |
| `supportedObligations` | `[]` | The obligation types your application discharges (see *Obligations*). |
| `decisionRecords` | `true` | `local`: send each decision to iya-sts's audit log. |
| `tlsCa` | `idpCa` | PEM trust anchors for iya-sts's TLS. |
| `timeoutMs` | 10000 | Per request to iya-sts. 100 to 86400000. |

An unknown member is refused, so a misspelt one doesn't quietly fall back to a default. `ServiceProvider::create` and `from_file` start the PEP; `sp.pep()` is the running PEP, or null without a section.

The service provider refuses, before the PEP dials anything:

- `pep.assertionKey is the service provider's privateKey (its signing, decryption and TLS client key); the PEP needs a key of its own`
- `pep.assertionKey is ssf.clientKey (the Shared Signals receiver's TLS client key); the PEP needs a key of its own`

## Decide

```cpp
#include "iya/saml.hpp"

auto sp = iya::saml::ServiceProvider::from_file("saml.json");
iya::saml::SamlLogin login = /* the ACS result for this session */;
auto access = iya::pep::Access::Of("read", "order", order_id);
iya::pep::Decision decision = sp.decide_session(receiver.sessions(), session_id, login, access);
int status = decision.HttpStatus(); // 200 for a Permit, 403 for anything else
if (decision.IsPermit()) {
  serve(decision.obligations);
} else {
  forbidden(status, decision.why);   // a Deny or Unavailable: fail closed
}
// Without a receiver: sp.decide(login, access)
```

Answer the request with `decision.HttpStatus()` rather than your own mapping, so a failure can never become anything but a 403. Whether the person is signed in at all (a 401) is your question, asked before the PEP's.

`Access::Of(action, resource_type, resource_id)` carries the AuthZEN action and resource. Add `resource_properties`, `action_properties` or `context` members as your policy needs them, each declared in the catalogue (step 4). The PEP always sets `context.application` to the bound application, whatever you put there.

**The subject** comes from the sign-in, never from a request header. `iya::saml::subject_of(login)` builds it:

- **id:** `login.username()`, the first non-empty value of `username`, `preferred_username`, `urn:oid:0.9.2342.19200300.100.1.1`, `uid` or `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name`; else the NameID.
- **properties:** every attribute under its Name, one value as a string and several (or none) as an array; then each FriendlyName that is not already a key, with the same value. `amr` is the `amr` or `http://schemas.microsoft.com/claims/authnmethodsreferences` attribute as an array, `acr` the AuthnContextClassRef, and `auth_time` the AuthnInstant in epoch seconds (left out when there is none).

Only the properties the catalogue declares are sent.

**Ended sessions.** `decide_session` is a Deny without asking (`no signed-in session`) when the index does not hold the session, or holds it past its expiry. A session a Shared Signals event ended is dropped from the receiver's index, so the next decision is that Deny.

**Without a `pep` section**, every decision is `Unavailable` with `no pep section is configured` (a 403).

### Obligations

A `Permit` can carry obligations, which your application must carry out before it grants the access (for example a `step-up` to a stronger `acr`). The PEP only hands you obligations of types you list in `supportedObligations`. A Permit carrying any other obligation is turned into a Deny, so an obligation is never silently dropped. `advice` (local mode) can be ignored.

### From C

`iya_saml.h` has the same operations. `iya_saml_decide(sp, login, &access, &decision, &err)` and `iya_saml_decide_session(sp, receiver, local_id, login, &access, &decision, &err)` take the `iya_saml_acs_result` the ACS returned (its `authn_instant_ms` becomes `auth_time`) and an `iya_saml_access` (`action`, `resource_type`, `resource_id`, and optional `resource_properties_json`, `action_properties_json`, `context_json`, each a JSON object). The access properties and the context reach the PEP as AuthZEN `action.properties`, `resource.properties` and `context` (its `application` and `supported_obligations` are the PEP's). `iya_saml_decision` has `kind` (`permit`, `deny`, `unavailable`), `why`, `http_status` (200 only for a Permit), `permit`, and `obligations_json` and `advice_json`, the Permit's obligations and advice, each a JSON array of `{id, type, properties}` (`[]` when there are none); free it with `iya_saml_decision_free`, which frees both. `iya_saml_has_pep()` says whether the library was built with the PEP. A `NULL` login is a Deny (`no signed-in session`), and a missing `pep` section is `unavailable` without failing the call. `iya_saml_pep_status` returns the status as JSON (`{}` without a section).

`iya_saml_receiver_create` takes an `iya_saml_receiver_options` (set it up with `iya_saml_receiver_options_init`, which turns `add_subjects` on): `transmitter`, `poll_interval_ms`, `tls_ca`, `tls_cert`, `tls_key`, `description`, `add_subjects`, and `pep_of`, the service provider whose PEP the stream serves. `iya_saml_ssf_client_certificate`, `iya_saml_ssf_client_key` and `iya_saml_add_subjects` read the SP's `ssf` settings for it. `iya_saml_receiver_subject_error` and `iya_saml_receiver_verify` are `subject_error()` and `verify()`.

## Receive policy-change events

In `local` mode, and in `central` mode with a Permit cache, the PEP wants to hear when the policies change. Pass it on `ReceiverOptions::pep`. `SignalsReceiver::create` also refuses a PEP key that is its own TLS client key, even when the PEP does not want events:

`the receiver's TLS client key (ssf.clientKey, or the SP's privateKey it falls back to) is pep.assertionKey; the PEP needs a key of its own`

```cpp
iya::saml::ReceiverOptions options;
options.transmitter = transmitter_url;
options.tls_cert = sp.ssf_client_certificate().empty() ? sp.certificate_pem() : sp.ssf_client_certificate();
options.tls_key = sp.ssf_client_key().empty() ? sp.private_key_pem() : sp.ssf_client_key();
options.tls_ca = sp.idp_ca();
options.add_subjects = sp.add_subjects(); // ssf.addSubjects, default true
options.pep = sp.pep();
auto receiver = iya::saml::SignalsReceiver::create(std::move(options));
```

When the PEP wants events, the receiver asks a new stream for `urn:iya:sts:secevent:event-type:pep-policies-changed`, and a stream it reuses that lacks the event is PATCHed to add it (a refusal leaves the stream as it was). It verifies each SET like every other one and calls `Pep::OnPolicyEvent`. The PEP is told `requested` when the stream delivers the event, `excluded` when it does not, and `down` after a failed poll and on `stop()`. The event is only a hint: the PEP pulls with its own credential and never trusts the event's contents.

The receiver also tells the transmitter which people it cares about. With `add_subjects` on, `track()` queues Add Subject for the person (`iss_sub`) and their address (`email`), and the end of a person's last tracked session queues Remove Subject. The calls follow SSF 1.0 §8.1.3.2–8.1.3.3 and are made only when the transmitter publishes those endpoints. A refusal is logged and reported by `subject_error()`, is not retried, and never fails the sign-in or the receiver. A receiver that holds the PEP also adds the application itself (`{"format":"opaque","id":<entityId>}`) when it starts, and never removes it, because iya-sts narrows a stream that names subjects to those subjects and the policy event is about the application.

`receiver.verify(state)` asks the transmitter for a verification event on the stream (SSF 1.0 §8.1.4), with `state` echoed back when it is not empty. It is refused before `start()`, when the transmitter publishes no `verification_endpoint`, and when the answer is not 200 or 204.

## Credentials

### The application's own credentials

The SP's key pair (`privateKey`, `certificate`) signs requests, decrypts assertions and is the SP's identity in its metadata. `saml2-sp generate-keys` (and `create_service_provider_key_pair`) writes `CN=<--cn>, O=saml2-sp` with a URI subjectAltName of the entityID; without `--cn` the name is `saml2-sp service provider`. It is never the entityID's host, so a demo certificate never reads `CN=localhost`. The install script uses `--cn "saml2-sp-c demo SP"`.

The Shared Signals receiver has a TLS client identity of its own: `ssf.clientCertificate` and `ssf.clientKey` (both or neither; without them it falls back to the SP's pair). The install script issues it with `POST /admin-api/applications/issue-tls-client-certificate` (`keyAlg` `ec-p256`, label `saml2-sp-c demo SSF`) and writes `generated/ssf-client.key` (0600, never printed) and `generated/ssf-client.crt`. The PEP uses neither key, and the library makes sure it can't.

### The embedded PEP's credentials

**The service account.** `pep-saml2-sp-c-demo` in the demo (`--pep-name`), with no password (`credential: none`), owned by `admin-write`, and a member of `remote-peps`. The install script creates it only when `GET /admin-api/users?user=` says it doesn't exist.

**The key.** `pep.assertionKey`, an EC P-256 private key the install script makes locally with `openssl genpkey` at `generated/pep-key.pem` (0600). It is never printed and never in the image. Only its certificate request (`CN=<name>`) leaves the machine, to `POST /admin-api/xacml/issue-pep-credential` with `application` set to the SP's entityID, which certifies the key and binds the PEP in one call.

**What the key authenticates.** iya-pep signs an RFC 7523 self-assertion with it, through the client `sts-remote-pep`, at iya-sts's token endpoint, and receives DPoP-bound (RFC 9449) access tokens, one per audience:

| Scope | Resource | Calls |
|---|---|---|
| `xacml:pep` | `<pdpUrl>/xacml/pep` | registration, heartbeat, the catalogue, the policy pull (`local`) and the PIP (`POST /xacml/pip`, `local`) |
| `xacml:pep-audit` | `<pdpUrl>/admin-api` | decision records (`POST /admin-api/pep-audit`, `local`) |
| `authzen:evaluate` | `<pdpUrl>/access/v1` | the evaluation (`POST /access/v1/evaluation`, `central`) |

**Separate from the application's keys.** A shared key would let whoever holds the application's key obtain the PEP's tokens and act as the PEP, which is why the three refusals above exist.

**Rotation.** The install script's `--pep` keeps an existing account and key and only binds them again. To replace the key, delete `generated/pep-key.pem` and run `--pep <mode>` again, then revoke the old certificate on **Protocols → XACML → Remote PEPs**. The PEP reads the file again when it changes (`Pep::ReloadKey()`).

## Operate it

- **Health.** `sp.pep()->GetStatus()` reports whether the PEP is registered and running, whether it holds a policy (and which sync token), the stream state, its decision counters and its last problem. It holds no secret. The demo's `GET /pep-status` and the `pep` member of `GET /live-status` are that status.
- **In the console.** The PEP appears under **Protocols → XACML → Remote PEPs** with its kind (`embedded`), application, mode and protocol version.
- **Audit.** In `local` mode each decision becomes an audit row in iya-sts. In `central` mode iya-sts records its own.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| Every decision `Unavailable`, `registered` false, a problem mentioning 403 | The PEP is not bound to this entityID (iya-sts `STS-XACML-0338`, `0339`). Repeat step 3 with the right `application`. |
| `Unavailable` and a problem naming the token endpoint (`invalid_grant`) | The key isn't certified for this account, or the account isn't in `remote-peps`. |
| `Unavailable` with "no policy is held yet" (`local`) | The first pull hasn't succeeded. Check `GetStatus().last_error`. |
| `Deny` saying the evaluation was refused | A resource, action or context property you sent has no catalogue row (step 4). |
| `Deny` although the policy should permit | The policy reads a claim that has no catalogue row, or a Permit carried an obligation type missing from `supportedObligations`. |
| The configuration is refused naming `pep.pdpUrl` | The IdP's entityID is not iya-sts's URL; set `pep.pdpUrl`. |
| The configuration is refused for the assertion key | It is the SP's `privateKey` or `ssf.clientKey`. The PEP needs a key of its own. |

## The demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Request verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

The demo protects two pages. Both are 401 signed out. Signed in, they answer `HttpStatus()`: 200 on a Permit, and 403 on a Deny and on `Unavailable` (which is every request when `demo/saml.json` has no `pep` section).

- `GET /orders/<id>` is `read` on resource type `order` and that id; any other method is `write`. The demo policy permits `read` when the sign-in carried an AuthnContextClassRef.
- `GET /attribute-protected` is `read` on resource type `attribute-protected` and id `attr1`. The policy permits it when the person's directory attribute `attr1` is `abc123`, which the PEP asks iya-sts's PIP for: it is not in the assertion.

Every page links the demo home, Attribute-protected and Order 42, and shows the username, not the NameID. `demo/public/pep.js` redraws the Policy enforcement tab from `GET /pep-status.html` every two seconds. `GET /pep-status` is the status JSON (401 signed out), and `GET /live-status` carries it under `pep`.

```bash
ADMIN_API_CLIENT_SECRET=... python3 scripts/configure_iya_sts.py --pep central
```

does steps 2 to 6 through the management API (a bare `--pep` is `local`): the service account `pep-saml2-sp-c-demo` in `remote-peps`; the P-256 key, certified and bound to the SP's entityID; the catalogue row `subject.acr` → `urn:example:acr`; the application's **own** policy, enforced (PolicyId `urn:saml-sp-demo:samlspdemo:orders`; a policy under another PolicyId is left as it is; the realm root is never touched); `pep-policies-changed` in `ssfAllowedEvents` when the application restricts its events; and the `pep` section in `demo/saml.json`. With the test user (default `saml-demo-user`) it also gives that user `attr1=abc123`. `--dry-run` lists the calls. Run it again to switch modes: the account and the key are kept and the binding is set again.

## Tests

`docker build --target test .` runs them all; none skips.

- `TestEmbeddedPep` (`tests/pep_tests.cpp`, 25 groups) covers `from_file` keeping the section (the key relative to the file, the PEP started), the bad sections (`pep.mode`, a misspelt member, no or an unreadable `assertionKey`, an IdP entityID that is not a URL), a central decision carrying only the catalogue's claims, a `pep-policies-changed` SET reaching the PEP (and one signed by another key not), the PEP's stream state following the polls, the receiver's own TLS identity (`ssf.clientCertificate` / `ssf.clientKey`, both or neither), Add Subject at sign-in and Remove Subject at the last sign-out or a session an event ended, nothing sent without the endpoints, `verify()`, the SP certificate's subject and subjectAltName, the C API, and the subject and `username()`, a missing section, an untracked and an expired session, `ssf.addSubjects`, a `pep` value that is not an object, an unknown member, the key refusals (`privateKey`, `ssf.clientKey`, and the receiver's TLS key, each before anything is dialed), the `pdpUrl` hint, the entityID defaults, a `local` PEP against a stub (Unavailable before a policy is held, then a Permit for `read` and a Deny for `write`, and no evaluation call), a `central` PEP (true is a Permit; false, a 500, a body that is not JSON, an unreachable PDP are not), the stream (no policy event and no application subject for a central PEP without a cache; a reused stream PATCHed and the application added for a local one; a refused Add Subject reported once and not retried), and every case of `tests/authzen/cases.json` through a `local` ServiceProvider against a stub serving the table's catalogue, its XACML (`tests/authzen/*.xml`) and its directory as the PIP — undeclared claims dropped, typed rows, a declared and an undeclared obligation, a processing error as Unavailable, and the application phase. The differential run (central == local == the table, against a provisioned iya-sts) is the same binary with `AUTHZEN_LIVE` naming a settings file; without it, it says so and passes, and this repository has no script that provisions one yet.
- `TestThePepBuildOption` (`tests/pep_build_test.c`) runs in both builds of the test image. With `IYA_SAML_PEP` off it checks that a `pep` section is refused at load with the option named, and with either: `"pep": null` is no section, `iya_saml_has_pep()` matches the build, a decision without a section is `unavailable` (403) with `[]` obligations and advice, a missing login and an untracked session are Denies, a context that is not an object is refused, and the status is `{}`. `TestEmbeddedPep`'s C API group also checks a Permit's advice reaching `advice_json` and the access properties and context reaching the evaluation.
- `TestProtectedPagesAskThePep` runs `saml-demo`: both pages are 401 signed out and 403 signed in without a `pep` section.
- `TestConfigureScriptSignals` checks the install script's Shared Signals client certificate plan and that neither certificate name is `localhost`.

## See also

- [`iya-pep-c`](https://github.com/rcbj/iya-pep-c) at `1d6a8a2875267c1f3df0e2bca970963ca261f9c6`: the PEP's own API.
- iya-sts's [Remote PEP page](https://rcbj.github.io/iya-sts/v1.2.0/remote-pep.html), *An embedded PEP's application*.
- iya-sts's [CAEP events page](https://rcbj.github.io/iya-sts/v1.2.0/caep-events.html): the `pep-policies-changed` event.
