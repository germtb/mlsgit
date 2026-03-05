import { describe, it, expect } from "vitest";
import {
  looksCritCiphertext,
  parseMemberTOML,
  generateMemberID,
  buildKeyPackageB64,
  buildPendingRequestTOML,
} from "./mlsgit.js";

describe("mlsgit", () => {
  describe("looksCritCiphertext", () => {
    it("returns true for valid ciphertext", () => {
      // URL-safe base64 of JSON with epoch, ct, iv fields
      const json = JSON.stringify({ epoch: 0, ct: "abc", iv: "def", seq: 0 });
      const b64 = btoa(json)
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
      expect(looksCritCiphertext(b64)).toBe(true);
    });

    it("returns false for plain text", () => {
      expect(looksCritCiphertext("hello world")).toBe(false);
    });

    it("returns false for empty string", () => {
      expect(looksCritCiphertext("")).toBe(false);
    });

    it("returns false for partial JSON", () => {
      const json = JSON.stringify({ epoch: 0 });
      const b64 = btoa(json)
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
      expect(looksCritCiphertext(b64)).toBe(false);
    });
  });

  describe("parseMemberTOML", () => {
    it("parses member TOML", () => {
      const toml = `[member]
name = "alice"
public_key = """
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA...
-----END PUBLIC KEY-----
"""
joined_epoch = 0
added_by = "self"
`;
      const info = parseMemberTOML(toml);
      expect(info.name).toBe("alice");
      expect(info.joinedEpoch).toBe(0);
      expect(info.addedBy).toBe("self");
      expect(info.publicKey).toContain("BEGIN PUBLIC KEY");
    });
  });

  describe("generateMemberID", () => {
    it("returns a 12-character hex string", async () => {
      const id = await generateMemberID("alice");
      expect(id).toMatch(/^[0-9a-f]{12}$/);
    });

    it("generates different IDs for different names", async () => {
      const id1 = await generateMemberID("alice");
      // Small delay to ensure different timestamp
      await new Promise((r) => setTimeout(r, 2));
      const id2 = await generateMemberID("bob");
      expect(id1).not.toBe(id2);
    });
  });

  describe("buildKeyPackageB64", () => {
    it("produces valid base64 wrapping JSON with base64 fields", () => {
      const identity = new TextEncoder().encode("alice");
      const sigPub = new Uint8Array(32).fill(0xaa);
      const initPub = new Uint8Array(32).fill(0xbb);

      const result = buildKeyPackageB64(identity, sigPub, initPub);

      // Should be valid base64
      const json = atob(result);
      const parsed = JSON.parse(json);

      expect(parsed).toHaveProperty("identity");
      expect(parsed).toHaveProperty("sig_pub");
      expect(parsed).toHaveProperty("init_pub");

      // Decode the inner base64 fields
      const decodedIdentity = Uint8Array.from(atob(parsed.identity), (c) =>
        c.charCodeAt(0),
      );
      expect(new TextDecoder().decode(decodedIdentity)).toBe("alice");
    });
  });

  describe("buildPendingRequestTOML", () => {
    it("produces valid TOML format matching Go", () => {
      const toml = buildPendingRequestTOML(
        "abcdef012345",
        "alice",
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAtest\n-----END PUBLIC KEY-----",
        "base64keypackage==",
      );

      expect(toml).toContain('[request]');
      expect(toml).toContain('member_id = "abcdef012345"');
      expect(toml).toContain('name = "alice"');
      expect(toml).toContain('public_key = """');
      expect(toml).toContain("-----BEGIN PUBLIC KEY-----");
      expect(toml).toContain('keypackage = """');
      expect(toml).toContain("base64keypackage==");
      expect(toml).toMatch(/timestamp = \d+/);
    });
  });
});
