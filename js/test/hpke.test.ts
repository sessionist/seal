// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sessionist

import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  N_ENC,
  N_TAG,
  dh,
  kemSharedSecret,
  keySchedule,
  publicKeyFromRaw,
  rawPublicKey,
  seal,
  sealWithEphemeralKey,
} from "../src/hpke.js";
import { open, privateKeyFromRaw } from "./open.js";

interface Vector {
  mode: number;
  kem_id: number;
  kdf_id: number;
  aead_id: number;
  info: string;
  skRm: string;
  pkRm: string;
  skEm: string;
  pkEm: string;
  enc: string;
  shared_secret: string;
  key: string;
  base_nonce: string;
  first_encryption: { aad: string; nonce: string; pt: string; ct: string };
}

const vector = JSON.parse(
  readFileSync(new URL("./vectors/rfc9180-x25519-sha256-aes256gcm.json", import.meta.url), "utf8"),
) as Vector;
const hex = (value: string): Buffer => Buffer.from(value, "hex");

function newRecipient(): { publicKey: Buffer; privateKey: Buffer } {
  const pair = generateKeyPairSync("x25519");
  return {
    publicKey: rawPublicKey(pair.publicKey),
    privateKey: Buffer.from(pair.privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32)),
  };
}

describe("HPKE against the RFC 9180 vector for X25519, HKDF-SHA256, AES-256-GCM", () => {
  it("is the vector for this suite in base mode", () => {
    expect([vector.mode, vector.kem_id, vector.kdf_id, vector.aead_id]).toEqual([0, 0x20, 1, 2]);
  });

  it("derives the vector's public keys from its private keys", () => {
    expect(rawPublicKey(privateKeyFromRaw(hex(vector.skEm))).toString("hex")).toBe(vector.pkEm);
    expect(rawPublicKey(privateKeyFromRaw(hex(vector.skRm))).toString("hex")).toBe(vector.pkRm);
  });

  it("derives the vector's shared secret, key and base nonce", () => {
    const enc = hex(vector.enc);
    const dhResult = dh(privateKeyFromRaw(hex(vector.skEm)), publicKeyFromRaw(hex(vector.pkRm)));
    const sharedSecret = kemSharedSecret(dhResult, enc, hex(vector.pkRm));
    expect(sharedSecret.toString("hex")).toBe(vector.shared_secret);
    const { key, baseNonce } = keySchedule(sharedSecret, hex(vector.info));
    expect(key.toString("hex")).toBe(vector.key);
    expect(baseNonce.toString("hex")).toBe(vector.base_nonce);
  });

  it("seals the vector's first message to the vector's ciphertext", () => {
    const sealed = sealWithEphemeralKey(
      privateKeyFromRaw(hex(vector.skEm)),
      hex(vector.pkRm),
      hex(vector.info),
      hex(vector.first_encryption.aad),
      hex(vector.first_encryption.pt),
    );
    expect(sealed.subarray(0, N_ENC).toString("hex")).toBe(vector.enc);
    expect(sealed.subarray(N_ENC).toString("hex")).toBe(vector.first_encryption.ct);
  });

  it("opens the vector's ciphertext with the test opener", () => {
    const sealed = Buffer.concat([hex(vector.enc), hex(vector.first_encryption.ct)]);
    const opened = open(hex(vector.skRm), hex(vector.info), sealed, hex(vector.first_encryption.aad));
    expect(opened.toString("hex")).toBe(vector.first_encryption.pt);
  });
});

describe("seal", () => {
  const info = Buffer.from("sessionist.sealed/1 span 5b8efff798038103d269b633813fc60c eee19b7ec3c1b174", "ascii");
  const plaintext = Buffer.from('{"v":1,"span":{"name":"chat"}}', "utf8");

  it("round-trips through the test opener", () => {
    const recipient = newRecipient();
    const sealed = seal(recipient.publicKey, info, plaintext);
    expect(sealed.length).toBe(N_ENC + plaintext.length + N_TAG);
    expect(open(recipient.privateKey, info, sealed).equals(plaintext)).toBe(true);
  });

  it("seals an empty plaintext and a large one", () => {
    const recipient = newRecipient();
    const large = Buffer.alloc(4 * 1024 * 1024, 0x61);
    expect(open(recipient.privateKey, info, seal(recipient.publicKey, info, Buffer.alloc(0))).length).toBe(0);
    expect(open(recipient.privateKey, info, seal(recipient.publicKey, info, large)).equals(large)).toBe(true);
  });

  it("uses a new ephemeral key every call", () => {
    const recipient = newRecipient();
    const first = seal(recipient.publicKey, info, plaintext);
    const second = seal(recipient.publicKey, info, plaintext);
    expect(first.subarray(0, N_ENC).equals(second.subarray(0, N_ENC))).toBe(false);
    expect(first.subarray(N_ENC).equals(second.subarray(N_ENC))).toBe(false);
  });

  it("does not contain the plaintext", () => {
    const recipient = newRecipient();
    expect(seal(recipient.publicKey, info, plaintext).includes(plaintext)).toBe(false);
  });

  it("does not open under another info, so a value moved to another span fails", () => {
    const recipient = newRecipient();
    const sealed = seal(recipient.publicKey, info, plaintext);
    const otherSpan = Buffer.from("sessionist.sealed/1 span 5b8efff798038103d269b633813fc60c eee19b7ec3c1b175", "ascii");
    expect(() => open(recipient.privateKey, otherSpan, sealed)).toThrow();
  });

  it("does not open with another private key", () => {
    const sealed = seal(newRecipient().publicKey, info, plaintext);
    expect(() => open(newRecipient().privateKey, info, sealed)).toThrow();
  });

  it("does not open when a byte is changed or the value is cut", () => {
    const recipient = newRecipient();
    const sealed = seal(recipient.publicKey, info, plaintext);
    for (const index of [0, N_ENC, sealed.length - 1]) {
      const changed = Buffer.from(sealed);
      changed[index] = changed[index]! ^ 0x01;
      expect(() => open(recipient.privateKey, info, changed)).toThrow();
    }
    expect(() => open(recipient.privateKey, info, sealed.subarray(0, sealed.length - 5))).toThrow();
    expect(() => open(recipient.privateKey, info, sealed.subarray(0, 20))).toThrow();
  });

  it("refuses a public key of the wrong length", () => {
    expect(() => seal(Buffer.alloc(31), info, plaintext)).toThrow(/32 bytes/);
    expect(() => seal(Buffer.alloc(33), info, plaintext)).toThrow(/32 bytes/);
  });

  it("refuses a public key whose shared point is all zeros", () => {
    expect(() => seal(Buffer.alloc(32), info, plaintext)).toThrow();
  });
});
