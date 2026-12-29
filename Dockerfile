# `docker build --target test` runs the suite in this image.
# The demo image below does not run it.
FROM debian:trixie-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake pkg-config libssl-dev libxml2-dev zlib1g-dev libjansson-dev python3 git ca-certificates \
    curl xz-utils \
 && rm -rf /var/lib/apt/lists/*
# The two standard cryptography libraries (src/crypto_table.cpp), built from their
# release archives and checked against these SHA-256 sums before anything is
# unpacked: trixie packages libjwt 1.17 and xmlsec1 1.2.41, and this library needs
# libjwt 3.8.0 (JWS) and xmlsec1 1.3.14 (XML Signature and XML Encryption 1.1 with
# ECDH-ES and ML-DSA). Both come from the projects' GitHub releases. The xmlsec1
# sum is that of the archive whose detached signature (xmlsec1-1.3.14.sig)
# verifies under Aleksey Sanin's key 00FD D6A7 DFB8 1C88 F34B 9BF0 E63E CDEF
# 9E1D 829E, the same archive aleksey.com serves; libjwt's is the one GitHub
# publishes for the v3.8.0 release asset. Both install under /usr/local.
ARG LIBJWT_VERSION=3.8.0
ARG LIBJWT_SHA256=47997a95451017efc17fe7ae1b348fc1afda125eb228bbb6d1c2ee8248ec8c28
ARG XMLSEC_VERSION=1.3.14
ARG XMLSEC_SHA256=ba4c9c1271ba746582a5b823bdaca31d423a4200489fc452acfd52f3d5073612
RUN set -eu; cd /tmp \
 && curl -fsSLo libjwt.tar.xz "https://github.com/benmcollins/libjwt/releases/download/v${LIBJWT_VERSION}/libjwt-${LIBJWT_VERSION}.tar.xz" \
 && echo "${LIBJWT_SHA256}  libjwt.tar.xz" | sha256sum -c - \
 && mkdir libjwt && tar -xJf libjwt.tar.xz -C libjwt --strip-components=1 \
 && cmake -S libjwt -B libjwt/build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local \
      -DWITH_OPENSSL=ON -DWITH_GNUTLS=OFF -DWITH_MBEDTLS=OFF -DWITH_LIBCURL=OFF -DWITH_TESTS=OFF -DWITH_ML_DSA=OFF \
      -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
 && cmake --build libjwt/build -j >/dev/null && cmake --install libjwt/build \
 && curl -fsSLo xmlsec.tar.gz "https://github.com/lsh123/xmlsec/releases/download/${XMLSEC_VERSION}/xmlsec1-${XMLSEC_VERSION}.tar.gz" \
 && echo "${XMLSEC_SHA256}  xmlsec.tar.gz" | sha256sum -c - \
 && mkdir xmlsec && tar -xzf xmlsec.tar.gz -C xmlsec --strip-components=1 \
 && cd xmlsec && ./configure --prefix=/usr/local --with-openssl --without-nss --without-gnutls --without-gcrypt \
      --without-libxslt --disable-crypto-dl --disable-apps-crypto-dl --disable-apps --enable-static=no \
 && make -j"$(nproc)" >/dev/null && make install >/dev/null && cd /tmp \
 && ldconfig && rm -rf /tmp/libjwt* /tmp/xmlsec* \
 && pkg-config --atleast-version="${LIBJWT_VERSION}" libjwt && pkg-config --atleast-version="${XMLSEC_VERSION}" xmlsec1-openssl
WORKDIR /src
# Only what the build and the suite read, so a new trust chain in demo/ does not
# rebuild the binaries.
COPY CMakeLists.txt VERSION ./
COPY cmake cmake
COPY include include
COPY src src
COPY tests tests
COPY scripts scripts
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j

FROM build AS test
# auto: tests/tsan.sh skips the ThreadSanitizer run out loud where this kernel
# cannot run TSan (vm.mmap_rnd_bits above 28 inside docker build). CI lowers
# that sysctl and passes TSAN=required, so CI never skips it.
ARG TSAN=auto
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN ctest --test-dir build --output-on-failure
# The install script's Iya-Transaction-ID handling, against a stubbed HTTP layer.
RUN cd scripts && python3 -m unittest -v test_admin_transactions
# The same suite built with ThreadSanitizer, the concurrency_* tests among it.
RUN cmake -S . -B build-tsan -DCMAKE_BUILD_TYPE=Debug \
      "-DCMAKE_C_FLAGS=-fsanitize=thread -g -O1" "-DCMAKE_CXX_FLAGS=-fsanitize=thread -g -O1" \
      -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=thread -DCMAKE_SHARED_LINKER_FLAGS=-fsanitize=thread \
 && cmake --build build-tsan -j \
 && TSAN=$TSAN sh tests/tsan.sh build-tsan
# The installed package, static and shared, consumed through find_package.
RUN sh tests/package/check.sh iya_saml iya_saml IYA_SAML
# The library without the embedded PEP (-DIYA_SAML_PEP=OFF): iya-pep-c is not
# fetched, the suite runs without the PEP's tests, a pep section is refused at
# load (TestThePepBuildOption), and the installed package needs no iya_pep.
RUN cmake -S . -B build-nopep -DCMAKE_BUILD_TYPE=Release -DIYA_SAML_PEP=OFF \
 && cmake --build build-nopep -j \
 && test ! -e build-nopep/_deps/iya_pep-src \
 && grep -q "define IYA_SAML_PEP 0" build-nopep/include/iya/saml_build.h \
 && ctest --test-dir build-nopep --output-on-failure \
 && cmake --install build-nopep --prefix /tmp/pkg-nopep \
 && test -z "$(find /tmp/pkg-nopep -name 'libiya_pep*' -o -name 'iya_pepConfig.cmake')" \
 && cmake -S tests/package -B /tmp/consumer-nopep -DCMAKE_PREFIX_PATH=/tmp/pkg-nopep \
      -Diya_saml_EXPECTED_VERSION="$(tr -d '[:space:]' < VERSION)" \
 && cmake --build /tmp/consumer-nopep \
 && /tmp/consumer-nopep/consumer

FROM debian:trixie-slim
# python3 and openssl run scripts/configure_iya_sts.py inside this image, where
# the saml2-sp command makes the keys and the metadata.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 libxml2 zlib1g libjansson4 ca-certificates openssl python3 git \
 && rm -rf /var/lib/apt/lists/*
# libjwt and xmlsec1 as the build stage made them.
COPY --from=build /usr/local/lib/libjwt.so* /usr/local/lib/libxmlsec1*.so* /usr/local/lib/
RUN ldconfig
WORKDIR /app
COPY --from=build /src/build/saml2-sp /usr/local/bin/saml2-sp
COPY --from=build /src/build/saml-demo /usr/local/bin/saml-demo
COPY scripts scripts
COPY README.md LICENSE VERSION ./
# demo/ comes after the build. .dockerignore admits one file of demo/generated:
# idp-ca.pem, the iya-sts listener CA trust chain scripts/configure_iya_sts.py
# writes where idpCa names it. When it exists, this COPY puts it at
# /app/demo/generated/idp-ca.pem; when it does not (a fresh clone, CI), the
# directory carries nothing from demo/generated and the build still succeeds.
# Keys and metadata never enter the image.
COPY demo demo
ENV PORT=3000
EXPOSE 3000
CMD ["saml-demo"]
