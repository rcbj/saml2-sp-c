---
title: What the library caches, and how
---

<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# What the library caches, and how

This library holds no token: a SAML session is the application's. Two things are kept in memory by the library itself, and both are protected by default with nothing beyond OpenSSL:

- the **replay cache** of the `ServiceProvider`: the assertions it has accepted, until they expire;
- the **session index** of the `SignalsReceiver` (`sessions()`): which of the application's sessions belong to which person, email address and IdP session, so a Shared Signals event can end exactly those.

| What | Default |
|---|---|
| Replay cache keys | **HMAC-SHA-256** of the issuer and assertion id under a random 32-byte key made with the cache and held only in memory; the ids themselves are not kept. |
| Session index rows | **Encrypted**: each row (local id, person, email, IdP session) is an AES-256-GCM envelope (OpenSSL EVP, a fresh random 12-byte nonce per write; additional data the length-prefixed `iya-token-cache/v1`, the namespace `saml-session`, the hashed id and the key id) under a random 32-byte key held only in memory. |
| Session index lookups | **By HMAC-SHA-256** of the local id, person, email (lower-cased) and IdP session, compared in constant time, under a second random in-memory key. |
| Idle timeout | **Off** (`set_lifetimes`, `iya_saml_receiver_set_session_lifetimes`; 0 is off). Set it, and a lookup that finds a session counts as use, written at most once a minute. |
| Absolute lifetime | **30 days** (same calls; 0 is off), counted from `track`. The assertion's `SessionNotOnOrAfter` (the `expires` given to `track`) still applies. Both are checked when the index is read; no timer runs. |
| Events that end sessions | **`session-revoked`** (by IdP session, else the whole subject), **`sessions-revoked`**, **`account-disabled`**, **`account-purged`**, **`credential-compromise`**, as before; only once the application starts a receiver. |
| More ending events | **None.** `ReceiverOptions::also_end_on`, `SignalsReceiver::end_on(type, true)` or `iya_saml_receiver_end_on` add one, for example `credential-change`, `token-claims-change` or `identifier-changed`. |
| Redaction | **On**: `operator<<` of `KeyPair` prints `<redacted>` for the private key. No error names a session or a person. |
| Wiping | **On**: keys and every decrypted row are wiped with `OPENSSL_cleanse` when released. |
| Process hardening | **Off**; the library never calls it. |

What this library does **not** do, because it caches no tokens: key providers for a shared store and compare-and-set refresh. SAML has no refresh, and the index lives in one process (README, *Thread safety*). An event ends only the sessions tracked at or before the earlier of its `iat` and its arrival, plus 60 seconds of clock tolerance, so a SET that arrives late does not end a sign-in made after it; a session with no known start time counts as covered. A session an event ends is removed from the index first (one that cannot be removed is logged and the rest still go), and then `on_end_sessions` is called, where the application removes it from its own store. If `on_end_sessions` throws (or returns an error from C), that is logged and the SET is still acknowledged.

After an upgrade nothing persists to change: both caches live only in memory and start empty.

## Upgrading from 0.4

- **The C++ ABI of `SessionIndex` changed**: it holds its rows behind a private implementation now (`set_lifetimes` and `by_account_of_idp_session` are new), and `ReceiverOptions` gained `also_end_on`. Rebuild everything that includes `iya/saml.hpp`. The C API only gained functions.
- Nothing persisted changes: both caches live in memory and start empty.

## The opt-in hardening

`iya::saml::harden_process(flags)` (`iya_saml_harden_process`) is for the application to call, once, at start:

| Flag | Effect |
|---|---|
| `kHardenNoDumps` (`IYA_SAML_HARDEN_NO_DUMPS`) | `prctl(PR_SET_DUMPABLE, 0)`: no core dump, and no `ptrace` attach by the same user. Linux only; elsewhere it reports "not supported on this platform" |
| `kHardenNoCoreFiles` (`IYA_SAML_HARDEN_NO_CORE_FILES`) | `setrlimit(RLIMIT_CORE, 0)` |
| `kHardenLockKeys` (`IYA_SAML_HARDEN_LOCK_KEYS`) | makes OpenSSL's secure heap (`CRYPTO_secure_malloc_init`, 64 KiB) unless the application already has: one arena with guard pages, locked into memory and on Linux excluded from core dumps (`MADV_DONTDUMP`); every cache key made afterwards is held there . If the arena fills up, later keys go in ordinary memory and a warning is printed once. **Call it before starting any thread**: setting up the secure heap is not safe while other threads use OpenSSL |

A step that fails is reported (`Failure("config")`, or `-1` with `err` set) and the others still apply.

## Tests

`tests/concurrency_tests.cpp`: `tc_envelope`, `tc_replay_cache`, `tc_index_lifetimes`, `tc_redaction`, `tc_hardening`, and `tc_concurrency_sealed_index` (eight threads started together over ten rounds); `TestSessionIndexOptions` in `tests/saml_tests.c` covers the C calls, including that `credential-change` ends nothing until it is opted in. The test stage runs them under ThreadSanitizer.
