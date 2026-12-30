// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

// HPKE (RFC 9180) for the one suite the sealed format uses: base mode, single-shot,
// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM. Built on node:crypto with no dependency.
// This module seals. Nothing in the package decrypts; the opener used by the tests is in test/.

import {
  createCipheriv,
  createHmac,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";

export const KEM_ID = 0x0020;
export const KDF_ID = 0x0001;
export const AEAD_ID = 0x0002;

/** Length in bytes of an X25519 public key, and so of the encapsulated key. */
export const N_ENC = 32;
/** Length in bytes of the AES-GCM tag that ends every ciphertext. */
export const N_TAG = 16;

const N_SECRET = 32;
const N_HASH = 32;
const N_KEY = 32;
const N_NONCE = 12;

const EMPTY = Buffer.alloc(0);
const VERSION_LABEL = Buffer.from("HPKE-v1", "ascii");
const KEM_SUITE_ID = Buffer.concat([Buffer.from("KEM", "ascii"), i2osp(KEM_ID, 2)]);
const HPKE_SUITE_ID = Buffer.concat([
  Buffer.from("HPKE", "ascii"),
  i2osp(KEM_ID, 2),
  i2osp(KDF_ID, 2),
  i2osp(AEAD_ID, 2),
]);
const MODE_BASE = Buffer.from([0x00]);

// The DER wrapper for a raw X25519 public key (RFC 8410): the 32 key bytes follow the prefix.
const SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

function i2osp(value: number, length: number): Buffer {
  const out = Buffer.alloc(length);
  out.writeUIntBE(value, 0, length);
  return out;
}

function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Buffer {
  // RFC 5869: a salt that is not provided is a string of hash-length zeros.
  const key = salt.length === 0 ? Buffer.alloc(N_HASH) : salt;
  return createHmac("sha256", key).update(ikm).digest();
}

function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Buffer {
  const blocks: Buffer[] = [];
  let previous: Buffer = EMPTY;
  for (let counter = 1; blocks.length * N_HASH < length; counter++) {
    previous = createHmac("sha256", prk)
      .update(previous)
      .update(info)
      .update(Buffer.from([counter]))
      .digest();
    blocks.push(previous);
  }
  return Buffer.concat(blocks).subarray(0, length);
}

function labeledExtract(suiteId: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array): Buffer {
  return hkdfExtract(salt, Buffer.concat([VERSION_LABEL, suiteId, Buffer.from(label, "ascii"), ikm]));
}

function labeledExpand(
  suiteId: Uint8Array,
  prk: Uint8Array,
  label: string,
  info: Uint8Array,
  length: number,
): Buffer {
  const labeledInfo = Buffer.concat([i2osp(length, 2), VERSION_LABEL, suiteId, Buffer.from(label, "ascii"), info]);
  return hkdfExpand(prk, labeledInfo, length);
}

export function publicKeyFromRaw(raw: Uint8Array): KeyObject {
  if (raw.length !== N_ENC) throw new Error(`an X25519 public key is ${N_ENC} bytes, got ${raw.length}`);
  return createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: "der", type: "spki" });
}

export function rawPublicKey(key: KeyObject): Buffer {
  const publicKey = key.type === "private" ? createPublicKey(key) : key;
  return Buffer.from(publicKey.export({ format: "der", type: "spki" }).subarray(-N_ENC));
}

/** The X25519 shared point. RFC 9180 section 7.1.4: an all-zero result is rejected. */
export function dh(privateKey: KeyObject, publicKey: KeyObject): Buffer {
  const shared = diffieHellman({ privateKey, publicKey });
  if (shared.every((byte) => byte === 0)) throw new Error("the X25519 result is all zeros");
  return shared;
}

/** DHKEM's ExtractAndExpand: the KEM shared secret from the DH result, `enc` and the recipient key. */
export function kemSharedSecret(dhResult: Uint8Array, enc: Uint8Array, recipientPublicKey: Uint8Array): Buffer {
  const kemContext = Buffer.concat([enc, recipientPublicKey]);
  const prk = labeledExtract(KEM_SUITE_ID, EMPTY, "eae_prk", dhResult);
  return labeledExpand(KEM_SUITE_ID, prk, "shared_secret", kemContext, N_SECRET);
}

/** KeySchedule for base mode: no pre-shared key, so `psk` and `psk_id` are empty. */
export function keySchedule(sharedSecret: Uint8Array, info: Uint8Array): { key: Buffer; baseNonce: Buffer } {
  const pskIdHash = labeledExtract(HPKE_SUITE_ID, EMPTY, "psk_id_hash", EMPTY);
  const infoHash = labeledExtract(HPKE_SUITE_ID, EMPTY, "info_hash", info);
  const context = Buffer.concat([MODE_BASE, pskIdHash, infoHash]);
  const secret = labeledExtract(HPKE_SUITE_ID, sharedSecret, "secret", EMPTY);
  return {
    key: labeledExpand(HPKE_SUITE_ID, secret, "key", context, N_KEY),
    baseNonce: labeledExpand(HPKE_SUITE_ID, secret, "base_nonce", context, N_NONCE),
  };
}

/**
 * Seals with a given ephemeral key. The key and nonce are derived from the ephemeral key, so one
 * ephemeral key must never seal two messages: `seal` below makes a new one every call, and only
 * the test against the RFC's vectors calls this directly.
 */
export function sealWithEphemeralKey(
  ephemeralPrivateKey: KeyObject,
  recipientPublicKey: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Buffer {
  const enc = rawPublicKey(ephemeralPrivateKey);
  const dhResult = dh(ephemeralPrivateKey, publicKeyFromRaw(recipientPublicKey));
  const { key, baseNonce } = keySchedule(kemSharedSecret(dhResult, enc, recipientPublicKey), info);
  // Single-shot: this context encrypts one message, at sequence number 0, where the nonce is the base nonce.
  const cipher = createCipheriv("aes-256-gcm", key, baseNonce);
  cipher.setAAD(aad);
  return Buffer.concat([enc, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

/**
 * Seals `plaintext` to a raw X25519 public key. Returns the encapsulated key (32 bytes) followed
 * by the ciphertext, which is the plaintext's length plus a 16 byte tag. `info` binds the result
 * to a context: it opens only with the same `info`.
 */
export function seal(recipientPublicKey: Uint8Array, info: Uint8Array, plaintext: Uint8Array): Buffer {
  const { privateKey } = generateKeyPairSync("x25519");
  return sealWithEphemeralKey(privateKey, recipientPublicKey, info, EMPTY, plaintext);
}
