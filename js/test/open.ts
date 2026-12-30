// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

// The opener the tests use. It is not part of the package: a sealer never holds a private key.

import { type KeyObject, createDecipheriv, createPrivateKey } from "node:crypto";
import { N_ENC, N_TAG, dh, kemSharedSecret, keySchedule, publicKeyFromRaw, rawPublicKey } from "../src/hpke.js";

const EMPTY = Buffer.alloc(0);
// The DER wrapper for a raw X25519 private key (RFC 8410): the 32 key bytes follow the prefix.
const PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

export function privateKeyFromRaw(raw: Uint8Array): KeyObject {
  if (raw.length !== N_ENC) throw new Error(`an X25519 private key is ${N_ENC} bytes, got ${raw.length}`);
  return createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, raw]), format: "der", type: "pkcs8" });
}

/** Opens what `seal` wrote: `enc` followed by the ciphertext. Throws when it does not open. */
export function open(
  recipientPrivateKey: Uint8Array,
  info: Uint8Array,
  sealed: Uint8Array,
  aad: Uint8Array = EMPTY,
): Buffer {
  if (sealed.length < N_ENC + N_TAG) throw new Error("the sealed value is shorter than a key and a tag");
  const enc = sealed.subarray(0, N_ENC);
  const ciphertext = sealed.subarray(N_ENC, sealed.length - N_TAG);
  const tag = sealed.subarray(sealed.length - N_TAG);
  const privateKey = privateKeyFromRaw(recipientPrivateKey);
  const dhResult = dh(privateKey, publicKeyFromRaw(enc));
  const { key, baseNonce } = keySchedule(kemSharedSecret(dhResult, enc, rawPublicKey(privateKey)), info);
  const decipher = createDecipheriv("aes-256-gcm", key, baseNonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}
