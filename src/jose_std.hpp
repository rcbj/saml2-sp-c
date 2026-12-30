// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The standard JOSE provider: libjwt (3.8.0 or later) verifies the JWS rows
// src/crypto_table.cpp gives it. The caller has already chosen the key (by kid,
// from the transmitter's JWKS only), checked that it fits the algorithm and
// applied its own refusals; this checks the signature and nothing else.

#pragma once

#include "sigalg.hpp"

#include <cstddef>
#include <string>

namespace iya::saml::jose_std {

// Fills OpenSSL's method, encoder and decoder caches and runs libjwt's first
// use of each kind of key, once per process (std::call_once). Every
// verification calls it first, whichever provider its row names, so
// concurrent first uses do not reach OpenSSL's lock-free cache lookups
// together (src/jose_std.cpp says why that matters to ThreadSanitizer).
void init();

// True when sig is alg's signature of signing_input (the protected header and
// payload, as received) under key. libjwt is given the token, an allow-list of
// exactly alg, and that one key; its claim checks are off, since the caller
// checks the claims. False for every failure.
bool verify(const std::string& alg, const sigalg::Jwk& key, const std::string& signing_input, const unsigned char* sig,
            size_t sig_len);

}  // namespace iya::saml::jose_std
