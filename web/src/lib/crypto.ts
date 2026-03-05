/**
 * WebCrypto wrappers matching the Go mlsgit implementation exactly.
 *
 * Key derivation chain:
 *   Raw epoch secret (32 bytes)
 *     ├── advanceEpochSecret(): HKDF(raw, salt=epoch_be64, info="mlsgit-epoch-advance")
 *     └── exportEpochSecret(): HKDF(raw, salt=nil, info="mlsgit-epoch-secret")
 *           └── deriveFileKey(): HKDF(exported, salt=filePath, info="mlsgit-file-key"||epoch_be64)
 */

const encoder = new TextEncoder();

// Helper type to satisfy TS 5.7+ strict Uint8Array/BufferSource checks
type Bytes = BufferSource;
function buf(a: Uint8Array): Bytes {
  return a as Bytes;
}

/** Convert a number to an 8-byte big-endian Uint8Array. */
function uint64BE(n: number): Uint8Array {
  const b = new Uint8Array(8);
  const hi = Math.floor(n / 0x100000000);
  const lo = n >>> 0;
  b[0] = (hi >>> 24) & 0xff;
  b[1] = (hi >>> 16) & 0xff;
  b[2] = (hi >>> 8) & 0xff;
  b[3] = hi & 0xff;
  b[4] = (lo >>> 24) & 0xff;
  b[5] = (lo >>> 16) & 0xff;
  b[6] = (lo >>> 8) & 0xff;
  b[7] = lo & 0xff;
  return b;
}

/** Concatenate multiple Uint8Arrays. */
function concat(...arrays: Uint8Array[]): Uint8Array {
  let totalLen = 0;
  for (const a of arrays) totalLen += a.length;
  const result = new Uint8Array(totalLen);
  let offset = 0;
  for (const a of arrays) {
    result.set(a, offset);
    offset += a.length;
  }
  return result;
}

/**
 * HKDF-SHA256 key derivation.
 * Matches Go's hkdf.New(sha256.New, ikm, salt, info) + io.ReadFull(r, out).
 */
async function hkdfDerive(
  ikm: Uint8Array,
  salt: Uint8Array | null,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    buf(ikm),
    "HKDF",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: buf(salt ?? new Uint8Array(0)),
      info: buf(info),
    },
    keyMaterial,
    length * 8,
  );
  return new Uint8Array(bits);
}

/**
 * Derive a per-file AES-256 key from the exported epoch secret.
 * key = HKDF-SHA256(secret=epochSecret, salt=filePath, info="mlsgit-file-key"||epoch_be64)
 */
export async function deriveFileKey(
  epochSecret: Uint8Array,
  filePath: string,
  epoch: number,
): Promise<CryptoKey> {
  const salt = encoder.encode(filePath);
  const info = concat(encoder.encode("mlsgit-file-key"), uint64BE(epoch));
  const rawKey = await hkdfDerive(epochSecret, salt, info, 32);
  return crypto.subtle.importKey("raw", buf(rawKey), "AES-GCM", false, [
    "decrypt",
  ]);
}

/**
 * Derive the raw 32-byte file key bytes (for testing).
 */
export async function deriveFileKeyBytes(
  epochSecret: Uint8Array,
  filePath: string,
  epoch: number,
): Promise<Uint8Array> {
  const salt = encoder.encode(filePath);
  const info = concat(encoder.encode("mlsgit-file-key"), uint64BE(epoch));
  return hkdfDerive(epochSecret, salt, info, 32);
}

/**
 * AES-256-GCM decrypt. Matches Go's gcm.Open(nil, nonce, ciphertext, nil).
 * The ciphertext includes the 16-byte GCM tag appended at the end.
 */
export async function aesGcmDecrypt(
  key: CryptoKey,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
): Promise<Uint8Array> {
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: buf(nonce) },
    key,
    buf(ciphertext),
  );
  return new Uint8Array(plaintext);
}

/** SHA-256 hash, returned as hex string. */
export async function sha256Hex(data: string): Promise<string> {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(data),
  );
  const bytes = new Uint8Array(hash);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Advance the raw epoch secret by one epoch (deterministic HKDF ratchet).
 * newSecret = HKDF(oldSecret, salt=epoch_be64, info="mlsgit-epoch-advance")
 * Then epoch increments.
 */
export async function advanceEpochSecret(
  rawSecret: Uint8Array,
  currentEpoch: number,
): Promise<Uint8Array> {
  const salt = uint64BE(currentEpoch);
  const info = encoder.encode("mlsgit-epoch-advance");
  return hkdfDerive(rawSecret, salt, info, 32);
}

/**
 * Export the epoch secret for file encryption.
 * exported = HKDF(rawSecret, salt=nil, info="mlsgit-epoch-secret")
 */
export async function exportEpochSecret(
  rawSecret: Uint8Array,
): Promise<Uint8Array> {
  const info = encoder.encode("mlsgit-epoch-secret");
  return hkdfDerive(rawSecret, null, info, 32);
}

/**
 * Verify an Ed25519 signature.
 * Returns true if the signature is valid.
 */
export async function verifyEd25519(
  pubKeyBytes: Uint8Array,
  data: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      buf(pubKeyBytes),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return crypto.subtle.verify("Ed25519", key, buf(signature), buf(data));
  } catch {
    return false;
  }
}

/**
 * Derive the archive encryption key from the exported epoch secret.
 * Same as DeriveFileKey with filePath="mlsgit-archive" and epoch=0.
 */
export async function deriveArchiveKey(
  exportedEpochSecret: Uint8Array,
): Promise<CryptoKey> {
  return deriveFileKey(exportedEpochSecret, "mlsgit-archive", 0);
}

/** Generate an Ed25519 signing keypair. */
export async function generateEd25519KeyPair(): Promise<{
  publicKey: Uint8Array;
  privatePkcs8: Uint8Array;
}> {
  const keyPair = (await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const publicKey = new Uint8Array(
    await crypto.subtle.exportKey("raw", keyPair.publicKey),
  );
  const privatePkcs8 = new Uint8Array(
    await crypto.subtle.exportKey("pkcs8", keyPair.privateKey),
  );
  return { publicKey, privatePkcs8 };
}

/** Generate an X25519 key-agreement keypair. */
export async function generateX25519KeyPair(): Promise<{
  publicKey: Uint8Array;
  privatePkcs8: Uint8Array;
}> {
  const keyPair = (await crypto.subtle.generateKey("X25519", true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const publicKey = new Uint8Array(
    await crypto.subtle.exportKey("raw", keyPair.publicKey),
  );
  const privatePkcs8 = new Uint8Array(
    await crypto.subtle.exportKey("pkcs8", keyPair.privateKey),
  );
  return { publicKey, privatePkcs8 };
}

/**
 * ECIES-decrypt a Welcome message.
 * Wire format: ephPub(32) || nonce(12) || ciphertext+tag
 * Matches Go's DecryptWelcome in internal/crypto/ecies.go.
 */
export async function eciesDecryptWelcome(
  recipientPrivPkcs8: Uint8Array,
  encrypted: Uint8Array,
): Promise<Uint8Array> {
  const EPH_PUB_SIZE = 32;
  const NONCE_SIZE = 12;
  const MIN_SIZE = EPH_PUB_SIZE + NONCE_SIZE + 16; // 16 = GCM tag
  if (encrypted.length < MIN_SIZE) {
    throw new Error(
      `encrypted welcome too short: ${encrypted.length} bytes (minimum ${MIN_SIZE})`,
    );
  }

  const ephPubBytes = encrypted.slice(0, EPH_PUB_SIZE);
  const nonce = encrypted.slice(EPH_PUB_SIZE, EPH_PUB_SIZE + NONCE_SIZE);
  const ct = encrypted.slice(EPH_PUB_SIZE + NONCE_SIZE);

  // Import keys
  const ephPubKey = await crypto.subtle.importKey(
    "raw",
    buf(ephPubBytes),
    "X25519",
    false,
    [],
  );
  const privKey = await crypto.subtle.importKey(
    "pkcs8",
    buf(recipientPrivPkcs8),
    "X25519",
    false,
    ["deriveBits"],
  );

  // ECDH
  const sharedBits = await crypto.subtle.deriveBits(
    { name: "X25519", public: ephPubKey },
    privKey,
    256,
  );
  const shared = new Uint8Array(sharedBits);

  // KDF: HKDF(shared, salt=null, info="mlsgit-welcome") -> 32-byte AES key
  const aesKeyBytes = await hkdfDerive(
    shared,
    null,
    encoder.encode("mlsgit-welcome"),
    32,
  );
  const aesKey = await crypto.subtle.importKey(
    "raw",
    buf(aesKeyBytes),
    "AES-GCM",
    false,
    ["decrypt"],
  );

  // AES-GCM decrypt
  return aesGcmDecrypt(aesKey, nonce, ct);
}

/**
 * Convert a raw 32-byte Ed25519 public key to PEM format.
 * Wraps in SPKI DER: 12-byte header + 32-byte key = 44 bytes.
 */
export function ed25519PublicKeyToPEM(raw32: Uint8Array): string {
  // SPKI DER header for Ed25519: SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING }
  const header = new Uint8Array([
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
  ]);
  const der = concat(header, raw32);
  let b64 = "";
  for (let i = 0; i < der.length; i++) {
    b64 += String.fromCharCode(der[i]!);
  }
  b64 = btoa(b64);
  // Wrap at 64 chars per line
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return (
    "-----BEGIN PUBLIC KEY-----\n" +
    lines.join("\n") +
    "\n-----END PUBLIC KEY-----"
  );
}

/** SHA-256 hash, returned as Uint8Array. */
export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const hash = await crypto.subtle.digest("SHA-256", buf(data));
  return new Uint8Array(hash);
}
