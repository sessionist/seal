# Vendored from the HPKE test vectors

Source repository: https://github.com/cfrg/draft-irtf-cfrg-hpke
File: `test-vectors.json` at commit `5f503c564da00b0687b3de75f1dfbdfc4079ad31` (2021-05-24),
the vectors published with RFC 9180.

`rfc9180-x25519-sha256-aes256gcm.json` is the one vector of that file for base mode (`mode` 0)
with DHKEM(X25519, HKDF-SHA256) (`kem_id` 32), HKDF-SHA256 (`kdf_id` 1) and AES-256-GCM
(`aead_id` 2), which is the suite of the sealed format. It keeps the members a single-shot test
needs: the keys, `enc`, the shared secret, the derived key and base nonce, and the first
encryption of the vector, whose nonce is the base nonce. Values are hex, as in the source.
