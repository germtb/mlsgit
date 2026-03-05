import { useState, useCallback, useEffect, useRef } from "react";
import { useAuth } from "./hooks/useAuth.js";
import { useRepo } from "./hooks/useRepo.js";
import { useCrypto } from "./hooks/useCrypto.js";
import { useJoin } from "./hooks/useJoin.js";
import { AuthGate } from "./components/AuthGate.js";
import { Layout } from "./components/Layout.js";
import { FileTree } from "./components/FileTree.js";
import { FileViewer } from "./components/FileViewer.js";
import { CommitLog } from "./components/CommitLog.js";
import { MemberList } from "./components/MemberList.js";
import { JoinFlow } from "./components/JoinFlow.js";
import { getRawFileContent } from "./lib/github.js";
import { b64Decode } from "./lib/base64.js";
import { parseMemberTOML } from "./lib/mlsgit.js";
import type { View, MemberInfo } from "./types/index.js";

/** Parse owner/repo from the URL pathname (e.g. /germtb/encrypted-repository). */
function viewFromURL(): { owner: string; repo: string } | null {
  const parts = window.location.pathname.split("/").filter(Boolean);
  if (parts.length >= 2 && parts[0] && parts[1]) {
    return { owner: parts[0], repo: parts[1] };
  }
  return null;
}

export function App() {
  const { token, setToken, logout, isLoggedIn } = useAuth();

  const initialView = (): View => {
    if (!isLoggedIn) return { kind: "login" };
    const parsed = viewFromURL();
    if (parsed) return { kind: "viewer", ...parsed };
    return { kind: "login" };
  };

  const [view, setView] = useState<View>(initialView);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [tab, setTab] = useState<"files" | "commits" | "members">("files");
  const [members, setMembers] = useState<Map<string, MemberInfo>>(new Map());
  const [commitPage, setCommitPage] = useState(1);

  const owner = view.kind === "viewer" ? view.owner : "";
  const repo = view.kind === "viewer" ? view.repo : "";

  const { tree, loading, error, commits, loadRepo, loadFile, loadCommits } =
    useRepo(token);
  const {
    unlocked,
    initFromWelcome,
    unlockFromStore,
    hasStoredState,
    decryptFile,
  } = useCrypto();

  const {
    phase: joinPhase,
    error: joinError,
    memberID: joinMemberID,
    createJoinRequest,
    checkForWelcome,
    resumeFromStore,
    hasStoredIdentity,
  } = useJoin();

  const [hasStored, setHasStored] = useState(false);
  const [hasIdentity, setHasIdentity] = useState(false);
  const checkedRef = useRef(false);

  // Load repo on mount when URL has owner/repo and we're logged in
  const initialLoadRef = useRef(false);
  useEffect(() => {
    if (view.kind === "viewer" && token && !initialLoadRef.current) {
      initialLoadRef.current = true;
      loadRepo(view.owner, view.repo);
      loadCommits(view.owner, view.repo, 1);
    }
  }, [view, token, loadRepo, loadCommits]);

  // Check for stored state when entering viewer
  useEffect(() => {
    if (view.kind === "viewer" && !checkedRef.current) {
      checkedRef.current = true;
      const repoKey = `${view.owner}/${view.repo}`;
      hasStoredState(repoKey).then(setHasStored);
      hasStoredIdentity(repoKey).then(setHasIdentity);
    }
  }, [view, hasStoredState, hasStoredIdentity]);

  const handleLogin = useCallback(
    (t: string) => {
      setToken(t);
      const parsed = viewFromURL();
      if (parsed) {
        setView({ kind: "viewer", ...parsed });
      }
    },
    [setToken],
  );

  const handleLogout = useCallback(() => {
    logout();
    setView({ kind: "login" });
  }, [logout]);

  // Load members from .mlsgit/members/
  useEffect(() => {
    if (view.kind !== "viewer" || !token || !tree) return;
    const memberNodes = tree.find((n) => n.path === ".mlsgit")
      ?.children?.find((n) => n.name === "members")?.children;
    if (!memberNodes) return;

    const tomlFiles = memberNodes.filter((n) => n.name.endsWith(".toml"));

    Promise.all(
      tomlFiles.map(async (n) => {
        try {
          const content = await getRawFileContent(
            view.owner,
            view.repo,
            n.path,
            "HEAD",
            { token },
          );
          const id = n.name.replace(".toml", "");
          return [id, parseMemberTOML(content)] as const;
        } catch {
          return null;
        }
      }),
    ).then((results) => {
      const map = new Map<string, MemberInfo>();
      for (const r of results) {
        if (r) map.set(r[0], r[1]);
      }
      setMembers(map);
    });
  }, [view, token, tree]);

  // Get archive data for crypto
  const loadArchiveData = useCallback(async (): Promise<Uint8Array | null> => {
    if (!token || view.kind !== "viewer") return null;
    try {
      const b64 = await getRawFileContent(
        view.owner,
        view.repo,
        ".mlsgit/epoch_keys.b64",
        "HEAD",
        { token },
      );
      return b64Decode(b64.trim());
    } catch {
      return null;
    }
  }, [token, view]);

  const handleUnlock = useCallback(
    async (rawSecret: Uint8Array, epoch: number) => {
      const archiveData = await loadArchiveData();
      await initFromWelcome(rawSecret, epoch, archiveData);
    },
    [initFromWelcome, loadArchiveData],
  );

  const handleUnlockFromStore = useCallback(
    async (passphrase: string): Promise<boolean> => {
      if (view.kind !== "viewer") return false;
      const archiveData = await loadArchiveData();
      return unlockFromStore(
        `${view.owner}/${view.repo}`,
        passphrase,
        archiveData,
      );
    },
    [view, unlockFromStore, loadArchiveData],
  );

  // --- Join flow handlers ---
  const handleCreateJoinRequest = useCallback(
    async (name: string) => {
      if (view.kind !== "viewer" || !token) return;
      await createJoinRequest(view.owner, view.repo, name, token);
    },
    [view, token, createJoinRequest],
  );

  const handleCheckForWelcome = useCallback(
    async (): Promise<boolean> => {
      if (view.kind !== "viewer" || !token) return false;
      const result = await checkForWelcome(
        view.owner,
        view.repo,
        token,
      );
      if (result) {
        const archiveData = await loadArchiveData();
        await initFromWelcome(result.rawEpochSecret, result.epoch, archiveData);
        return true;
      }
      return false;
    },
    [view, token, checkForWelcome, loadArchiveData, initFromWelcome],
  );

  const handleResumeFromStore = useCallback(
    async (): Promise<boolean> => {
      if (view.kind !== "viewer") return false;
      const repoKey = `${view.owner}/${view.repo}`;
      const result = await resumeFromStore(repoKey);
      if (result) {
        const archiveData = await loadArchiveData();
        await initFromWelcome(result.rawEpochSecret, result.epoch, archiveData);
        return true;
      }
      return false;
    },
    [view, resumeFromStore, loadArchiveData, initFromWelcome],
  );

  const handleDecryptFile = useCallback(
    async (ciphertext: string, filePath: string): Promise<string | null> => {
      if (!token || view.kind !== "viewer") return ciphertext;

      const getMemberTOML = async (author: string): Promise<string> => {
        return getRawFileContent(
          view.owner,
          view.repo,
          `.mlsgit/members/${author}.toml`,
          "HEAD",
          { token },
        );
      };

      return decryptFile(ciphertext, filePath, getMemberTOML);
    },
    [token, view, decryptFile],
  );

  // Route views
  if (view.kind === "login") {
    return <AuthGate onToken={handleLogin} />;
  }

  // Viewer
  const sidebar = (
    <div>
      <div style={tabBarStyles.bar}>
        {(["files", "commits", "members"] as const).map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            style={{
              ...tabBarStyles.tab,
              ...(tab === t ? tabBarStyles.active : {}),
            }}
          >
            {t.charAt(0).toUpperCase() + t.slice(1)}
          </button>
        ))}
      </div>
      {tab === "files" && tree && (
        <FileTree
          nodes={tree}
          onSelectFile={setSelectedFile}
          selectedPath={selectedFile}
        />
      )}
      {tab === "commits" && (
        <CommitLog
          commits={commits}
          onLoadMore={() => {
            const next = commitPage + 1;
            setCommitPage(next);
            loadCommits(owner, repo, next);
          }}
        />
      )}
      {tab === "members" && <MemberList members={members} />}
    </div>
  );

  const content = (() => {
    if (loading) {
      return (
        <div style={{ padding: 40, textAlign: "center", color: "#656d76" }}>
          Loading repository...
        </div>
      );
    }
    if (error) {
      return (
        <div style={{ padding: 40, textAlign: "center", color: "#cf222e" }}>
          {error}
        </div>
      );
    }
    if (!unlocked) {
      return (
        <JoinFlow
          owner={owner}
          repo={repo}
          onUnlock={handleUnlock}
          hasStoredKeyData={hasStored}
          onUnlockFromStore={handleUnlockFromStore}
          hasStoredIdentity={hasIdentity}
          joinPhase={joinPhase}
          joinError={joinError}
          joinMemberID={joinMemberID}
          onCreateJoinRequest={handleCreateJoinRequest}
          onCheckForWelcome={handleCheckForWelcome}
          onResumeFromStore={handleResumeFromStore}
        />
      );
    }
    if (selectedFile) {
      return (
        <FileViewer
          key={selectedFile}
          path={selectedFile}
          loadContent={() => loadFile(owner, repo, selectedFile)}
          decryptContent={handleDecryptFile}
        />
      );
    }
    return (
      <div style={{ padding: 40, textAlign: "center", color: "#656d76" }}>
        Select a file from the tree to view its contents.
      </div>
    );
  })();

  return (
    <Layout
      sidebar={sidebar}
      content={content}
      owner={owner}
      repo={repo}
      onLogout={handleLogout}
    />
  );
}

const tabBarStyles: Record<string, React.CSSProperties> = {
  bar: {
    display: "flex",
    borderBottom: "1px solid #d0d7de",
  },
  tab: {
    flex: 1,
    padding: "10px 8px",
    border: "none",
    background: "none",
    cursor: "pointer",
    fontSize: 12,
    fontWeight: 500,
    color: "#656d76",
    borderBottom: "2px solid transparent",
  },
  active: {
    color: "#24292f",
    borderBottomColor: "#fd8c73",
  },
};
