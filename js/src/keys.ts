// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

// The text forms of the two values a sealer is given (format section 1).

import { createHash } from "node:crypto";

export const PUBLIC_KEY_ENV = "SESSIONIST_SEAL_PUBLIC_KEY";
export const HASH_SECRET_ENV = "SESSIONIST_SEAL_HASH_SECRET";

const PUBLIC_KEY_PREFIX = "sessionist_pk1_";
const HASH_SECRET_PREFIX = "sessionist_hs1_";
const SECRET_KEY_PREFIX = "sessionist_sk1_";

const BASE64URL = /^[A-Za-z0-9_-]+$/;

/** The value is not in the form the format defines. The message never quotes the value. */
export class KeyFormatError extends Error {
  override name = "KeyFormatError";
}

function decode(text: string, prefix: string, what: string): Buffer {
  const trimmed = text.trim();
  if (trimmed.startsWith(SECRET_KEY_PREFIX)) {
    throw new KeyFormatError(`${what} was given a private key; a sealer takes the public key and never a private one`);
  }
  if (!trimmed.startsWith(prefix)) throw new KeyFormatError(`${what} must start with ${prefix}`);
  const body = trimmed.slice(prefix.length);
  if (!BASE64URL.test(body) || body.length % 4 === 1) {
    throw new KeyFormatError(`${what} is not base64url without padding after ${prefix}`);
  }
  const raw = Buffer.from(body, "base64url");
  if (raw.length !== 32) throw new KeyFormatError(`${what} must hold 32 bytes, and this one holds ${raw.length}`);
  return raw;
}

/** The 32 raw bytes of an X25519 public key written `sessionist_pk1_...`. */
export function parsePublicKey(text: string): Buffer {
  return decode(text, PUBLIC_KEY_PREFIX, "the public key");
}

/** The 32 raw bytes of a hashing secret written `sessionist_hs1_...`. */
export function parseHashSecret(text: string): Buffer {
  return decode(text, HASH_SECRET_PREFIX, "the hashing secret");
}

/** The first 8 bytes of the SHA-256 of the public key, in lowercase hex. */
export function keyId(publicKey: Uint8Array): string {
  return createHash("sha256").update(publicKey).digest("hex").slice(0, 16);
}
