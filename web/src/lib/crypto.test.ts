import { describe, it, expect } from "vitest";
import {
  deriveFileKeyBytes,
  advanceEpochSecret,
  exportEpochSecret,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  eciesDecryptWelcome,
  ed25519PublicKeyToPEM,
  sha256Bytes,
} from "./crypto.js";

/** Convert hex string to Uint8Array. */
function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return bytes;
}

/** Convert Uint8Array to hex string. */
function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Wrap a raw 32-byte X25519 private key in PKCS8 DER format.
 * PKCS8 for X25519: SEQUENCE { SEQUENCE { OID 1.3.101.110 }, OCTET STRING { OCTET STRING { key } } }
 */
function wrapX25519PrivateKeyPKCS8(raw32: Uint8Array): Uint8Array {
  // DER encoding:
  // 30 2e                           -- SEQUENCE (46 bytes)
  //   02 01 00                      -- INTEGER 0 (version)
  //   30 05                         -- SEQUENCE (5 bytes)
  //     06 03 2b 65 6e              -- OID 1.3.101.110 (X25519)
  //   04 22                         -- OCTET STRING (34 bytes)
  //     04 20                       -- OCTET STRING (32 bytes, the key)
  //       <32 bytes>
  const header = new Uint8Array([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e,
    0x04, 0x22, 0x04, 0x20,
  ]);
  const pkcs8 = new Uint8Array(header.length + 32);
  pkcs8.set(header);
  pkcs8.set(raw32, header.length);
  return pkcs8;
}

// Test vectors from Go implementation (TestPrintTestVectors)
const RAW_SECRET = hexToBytes(
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
);
const EXPORTED_SECRET = hexToBytes(
  "441cb3e22e4c95e66e844ed3969ac84e1781a02b55488161a65e525c2a7d8c58",
);

describe("crypto", () => {
  describe("exportEpochSecret", () => {
    it("matches Go test vector", async () => {
      const exported = await exportEpochSecret(RAW_SECRET);
      expect(bytesToHex(exported)).toBe(
        "441cb3e22e4c95e66e844ed3969ac84e1781a02b55488161a65e525c2a7d8c58",
      );
    });
  });

  describe("deriveFileKey", () => {
    it("matches Go test vector for test.txt epoch=0", async () => {
      const key = await deriveFileKeyBytes(EXPORTED_SECRET, "test.txt", 0);
      expect(bytesToHex(key)).toBe(
        "2945a9d5f7e22cef16e0a12fe76e05856f352816063b36733d142e4889215d44",
      );
    });

    it("matches Go test vector for src/main.go epoch=1", async () => {
      const key = await deriveFileKeyBytes(EXPORTED_SECRET, "src/main.go", 1);
      expect(bytesToHex(key)).toBe(
        "e09f687f41b7a56de5516e2cbe155ad3e947be085c57f41df1f7e53ab34aae5d",
      );
    });

    it("derives different keys for different paths", async () => {
      const key1 = await deriveFileKeyBytes(EXPORTED_SECRET, "a.txt", 0);
      const key2 = await deriveFileKeyBytes(EXPORTED_SECRET, "b.txt", 0);
      expect(bytesToHex(key1)).not.toBe(bytesToHex(key2));
    });

    it("derives different keys for different epochs", async () => {
      const key1 = await deriveFileKeyBytes(EXPORTED_SECRET, "test.txt", 0);
      const key2 = await deriveFileKeyBytes(EXPORTED_SECRET, "test.txt", 1);
      expect(bytesToHex(key1)).not.toBe(bytesToHex(key2));
    });
  });

  describe("advanceEpochSecret", () => {
    it("matches Go test vector for epoch 0->1", async () => {
      const advanced = await advanceEpochSecret(RAW_SECRET, 0);
      expect(bytesToHex(advanced)).toBe(
        "d78e3e93c151a3015503710f54c3b861289cf7675aabdb3304afb41439376995",
      );
    });

    it("matches Go test vector for epoch 1->2", async () => {
      const epoch1Secret = hexToBytes(
        "d78e3e93c151a3015503710f54c3b861289cf7675aabdb3304afb41439376995",
      );
      const advanced = await advanceEpochSecret(epoch1Secret, 1);
      expect(bytesToHex(advanced)).toBe(
        "fb8945a2a2742859b88ac7d985c037adf3ffdfaa69001c1bcb41b6fb3f6b7066",
      );
    });

    it("ratchet is deterministic", async () => {
      const a = await advanceEpochSecret(RAW_SECRET, 0);
      const b = await advanceEpochSecret(RAW_SECRET, 0);
      expect(bytesToHex(a)).toBe(bytesToHex(b));
    });
  });

  describe("archive key", () => {
    it("matches Go test vector", async () => {
      const key = await deriveFileKeyBytes(
        EXPORTED_SECRET,
        "mlsgit-archive",
        0,
      );
      expect(bytesToHex(key)).toBe(
        "7da368b69b10f385356c325fc92d303b02f28eaeb1381a13f2c016c3d115fbb8",
      );
    });
  });

  describe("generateEd25519KeyPair", () => {
    it("generates a 32-byte public key", async () => {
      const kp = await generateEd25519KeyPair();
      expect(kp.publicKey.length).toBe(32);
      expect(kp.privatePkcs8.length).toBeGreaterThan(32);
    });
  });

  describe("generateX25519KeyPair", () => {
    it("generates a 32-byte public key", async () => {
      const kp = await generateX25519KeyPair();
      expect(kp.publicKey.length).toBe(32);
      expect(kp.privatePkcs8.length).toBeGreaterThan(32);
    });
  });

  describe("eciesDecryptWelcome", () => {
    it("decrypts Go ECIES test vector", async () => {
      // Test vector from Go TestPrintECIESTestVector
      const recipientPrivRaw = hexToBytes(
        "11101e6e81c91786ad836416bfb13bc9facb2b0792516c0c1624e87d8a1ea4de",
      );
      const encrypted = hexToBytes(
        "b05ae31054b3cb1f29467d417453c5dd96cca336916eaf38d7e9f1d15d157a1e389b100abe70dd4eb67fc0e35e6c4c0f86e71d904bd7b20d7194ff95f5d75cfacbf03f8a30c00e11572686806694578af0d90cd6d1c894f5bda516917d3f73c2175c8080bef677f2f39de67c790ee6d5a7b228265baf3cc5edd1a7bac5e93c918421708843bff489e76523a464d0804d56a8d07f8249e41301",
      );
      const expectedPlaintext =
        '{"group_id":"test-group","epoch":3,"epoch_secret":"dGVzdC1zZWNyZXQtMzItYnl0ZXMtcGFkZGluZy4u"}';

      // Wrap raw X25519 key in PKCS8 format for Web Crypto
      const recipientPrivPkcs8 = wrapX25519PrivateKeyPKCS8(recipientPrivRaw);

      const plaintext = await eciesDecryptWelcome(recipientPrivPkcs8, encrypted);
      const text = new TextDecoder().decode(plaintext);
      expect(text).toBe(expectedPlaintext);
    });

    it("round-trips with Web Crypto generated keys", async () => {
      // Generate keys
      const kp = await generateX25519KeyPair();

      // Manually construct ECIES ciphertext using Web Crypto
      const ephKP = await generateX25519KeyPair();
      const ephPub = ephKP.publicKey;

      // Import keys for ECDH
      const ephPrivKey = await crypto.subtle.importKey(
        "pkcs8",
        ephKP.privatePkcs8 as BufferSource,
        "X25519",
        false,
        ["deriveBits"],
      );
      const recipientPubKey = await crypto.subtle.importKey(
        "raw",
        kp.publicKey as BufferSource,
        "X25519",
        false,
        [],
      );

      // ECDH
      const sharedBits = await crypto.subtle.deriveBits(
        { name: "X25519", public: recipientPubKey },
        ephPrivKey,
        256,
      );
      const shared = new Uint8Array(sharedBits);

      // HKDF
      const hkdfKey = await crypto.subtle.importKey(
        "raw",
        shared as BufferSource,
        "HKDF",
        false,
        ["deriveBits"],
      );
      const aesKeyBits = await crypto.subtle.deriveBits(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: new Uint8Array(0),
          info: new TextEncoder().encode("mlsgit-welcome"),
        },
        hkdfKey,
        256,
      );
      const aesKey = await crypto.subtle.importKey(
        "raw",
        aesKeyBits,
        "AES-GCM",
        false,
        ["encrypt"],
      );

      // Encrypt
      const nonce = crypto.getRandomValues(new Uint8Array(12));
      const message = new TextEncoder().encode("hello welcome");
      const ct = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: "AES-GCM", iv: nonce },
          aesKey,
          message,
        ),
      );

      // Build wire format: ephPub(32) || nonce(12) || ct+tag
      const encrypted = new Uint8Array(32 + 12 + ct.length);
      encrypted.set(ephPub, 0);
      encrypted.set(nonce, 32);
      encrypted.set(ct, 44);

      // Decrypt with our function
      const decrypted = await eciesDecryptWelcome(kp.privatePkcs8, encrypted);
      expect(new TextDecoder().decode(decrypted)).toBe("hello welcome");
    });
  });

  describe("ed25519PublicKeyToPEM", () => {
    it("produces valid PEM format", async () => {
      const kp = await generateEd25519KeyPair();
      const pem = ed25519PublicKeyToPEM(kp.publicKey);
      expect(pem).toContain("-----BEGIN PUBLIC KEY-----");
      expect(pem).toContain("-----END PUBLIC KEY-----");
      // Ed25519 SPKI is 44 bytes = 60 base64 chars (1 line)
      const lines = pem.split("\n").filter((l) => !l.startsWith("-----"));
      expect(lines.length).toBe(1);
      // Decode should give 44 bytes (12 header + 32 key)
      const der = Uint8Array.from(atob(lines.join("")), (c) =>
        c.charCodeAt(0),
      );
      expect(der.length).toBe(44);
      expect(der.slice(12)).toEqual(kp.publicKey);
    });
  });

  describe("sha256Bytes", () => {
    it("produces correct hash", async () => {
      const data = new TextEncoder().encode("test");
      const hash = await sha256Bytes(data);
      expect(bytesToHex(hash)).toBe(
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      );
    });
  });
});
