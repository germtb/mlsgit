/**
 * Join flow state machine for the web client.
 * Handles key generation, join request creation via GitHub API,
 * Welcome message polling, and ECIES decryption.
 */

import { useState, useCallback } from "react";
import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
  eciesDecryptWelcome,
  ed25519PublicKeyToPEM,
} from "../lib/crypto.js";
import {
  generateMemberID,
  buildKeyPackageB64,
  buildPendingRequestTOML,
} from "../lib/mlsgit.js";
import {
  getDefaultBranchSHA,
  createBranch,
  createOrUpdateFile,
  checkFileExists,
  getRawFileContent,
} from "../lib/github.js";
import { saveIdentity, loadIdentity, hasIdentity } from "../lib/store.js";
import { b64Decode } from "../lib/base64.js";
import type { JoinPhase, IdentityData } from "../types/index.js";

export interface UseJoinResult {
  phase: JoinPhase;
  error: string | null;
  memberID: string | null;
  createJoinRequest: (
    owner: string,
    repo: string,
    name: string,
    token: string,
  ) => Promise<void>;
  checkForWelcome: (
    owner: string,
    repo: string,
    token: string,
  ) => Promise<{ rawEpochSecret: Uint8Array; epoch: number } | null>;
  resumeFromStore: (
    repoKey: string,
  ) => Promise<{ rawEpochSecret: Uint8Array; epoch: number } | null>;
  hasStoredIdentity: (repoKey: string) => Promise<boolean>;
}

export function useJoin(): UseJoinResult {
  const [phase, setPhase] = useState<JoinPhase>("idle");
  const [error, setError] = useState<string | null>(null);
  const [memberID, setMemberID] = useState<string | null>(null);

  const createJoinRequest = useCallback(
    async (
      owner: string,
      repo: string,
      name: string,
      token: string,
    ) => {
      try {
        setPhase("generating");
        setError(null);

        // Generate keypairs
        const signingKP = await generateEd25519KeyPair();
        const mlsSigKP = await generateEd25519KeyPair();
        const initKP = await generateX25519KeyPair();

        // Build key package
        const identity = new TextEncoder().encode(name);
        const keypackageB64 = buildKeyPackageB64(
          identity,
          mlsSigKP.publicKey,
          initKP.publicKey,
        );

        // Build pending request TOML
        const id = await generateMemberID(name);
        const pubKeyPEM = ed25519PublicKeyToPEM(signingKP.publicKey);
        const toml = buildPendingRequestTOML(id, name, pubKeyPEM, keypackageB64);

        // Create welcome branch on GitHub
        const opts = { token };
        const { sha: masterSHA } = await getDefaultBranchSHA(owner, repo, opts);
        await createBranch(owner, repo, `welcome/${id}`, masterSHA, opts);
        await createOrUpdateFile(
          owner,
          repo,
          `.mlsgit/pending/${id}.request.toml`,
          toml,
          `request to join: ${name}`,
          `welcome/${id}`,
          null,
          opts,
        );

        // Save identity to IndexedDB
        const identityData: IdentityData = {
          memberID: id,
          name,
          signingPrivPkcs8: Array.from(signingKP.privatePkcs8),
          signingPubRaw: Array.from(signingKP.publicKey),
          mlsSigPrivPkcs8: Array.from(mlsSigKP.privatePkcs8),
          mlsSigPubRaw: Array.from(mlsSigKP.publicKey),
          initPrivPkcs8: Array.from(initKP.privatePkcs8),
          initPubRaw: Array.from(initKP.publicKey),
          phase: "requested",
        };
        await saveIdentity(`${owner}/${repo}`, identityData);

        setMemberID(id);
        setPhase("requested");
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Join request failed";
        setError(msg);
        setPhase("error");
        throw err; // Re-throw so caller can handle
      }
    },
    [],
  );

  const checkForWelcome = useCallback(
    async (
      owner: string,
      repo: string,
      token: string,
    ): Promise<{ rawEpochSecret: Uint8Array; epoch: number } | null> => {
      try {
        setPhase("processing");
        setError(null);

        const repoKey = `${owner}/${repo}`;
        const identity = await loadIdentity(repoKey);
        if (!identity) {
          setError("No stored identity found");
          setPhase("error");
          return null;
        }

        const id = identity.memberID;
        const opts = { token };
        const welcomePath = `.mlsgit/group/welcome/${id}.welcome.b64`;
        const branch = `welcome/${id}`;

        const exists = await checkFileExists(
          owner,
          repo,
          welcomePath,
          branch,
          opts,
        );
        if (!exists) {
          setPhase("requested");
          return null;
        }

        // Read and decrypt the Welcome
        const welcomeB64 = await getRawFileContent(
          owner,
          repo,
          welcomePath,
          branch,
          opts,
        );
        const encryptedWelcome = b64Decode(welcomeB64.trim());
        const initPrivPkcs8 = new Uint8Array(identity.initPrivPkcs8);
        const welcomeBytes = await eciesDecryptWelcome(
          initPrivPkcs8,
          encryptedWelcome,
        );

        // Parse the Welcome JSON
        const welcomeJson = JSON.parse(
          new TextDecoder().decode(welcomeBytes),
        ) as {
          epoch: number;
          epoch_secret: string; // base64 (Go json.Marshal []byte)
        };

        const rawEpochSecret = b64Decode(welcomeJson.epoch_secret);
        const epoch = welcomeJson.epoch;

        // Update identity in store
        const updatedIdentity: IdentityData = {
          ...identity,
          phase: "complete",
          rawEpochSecret: Array.from(rawEpochSecret),
          epoch,
        };
        await saveIdentity(repoKey, updatedIdentity);

        setPhase("complete");
        return { rawEpochSecret, epoch };
      } catch (err) {
        setError(err instanceof Error ? err.message : "Welcome processing failed");
        setPhase("error");
        return null;
      }
    },
    [],
  );

  const resumeFromStore = useCallback(
    async (
      repoKey: string,
    ): Promise<{ rawEpochSecret: Uint8Array; epoch: number } | null> => {
      const identity = await loadIdentity(repoKey);
      if (!identity) return null;

      setMemberID(identity.memberID);

      if (
        identity.phase === "complete" &&
        identity.rawEpochSecret &&
        identity.epoch !== undefined
      ) {
        setPhase("complete");
        return {
          rawEpochSecret: new Uint8Array(identity.rawEpochSecret),
          epoch: identity.epoch,
        };
      }

      setPhase("requested");
      return null;
    },
    [],
  );

  const hasStoredIdentity = useCallback(async (repoKey: string) => {
    return hasIdentity(repoKey);
  }, []);

  return {
    phase,
    error,
    memberID,
    createJoinRequest,
    checkForWelcome,
    resumeFromStore,
    hasStoredIdentity,
  };
}
