# Outbound XML Encryption vectors

`xmlenc/` is copied unchanged from sig-interop-vectors/outbound/xmlenc: SAML
`EncryptedAssertion`s that iya-sts's own encryption code made for SP
certificates of each key type (ML-KEM-512/768/1024, EC P-256, RSA with
`rsa-oaep` and `rsa-oaep-mgf1p`), with the TEST private key and the expected
plaintext. Data only; no iya-sts code. `tests/outbound.cpp` reads them.

`rsa-1024-test-key.pem` is a TEST RSA key of 1024 bits, made with the OpenSSL
CLI, that `tests/outbound.cpp` uses to check that a key under 2048 bits is
refused, so the tests never generate a weak key.
