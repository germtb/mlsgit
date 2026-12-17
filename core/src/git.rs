pub use mlsgit_tcb::seal::is_valid_git_oid_bytes;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

/// Walk up from `start` (or cwd) to locate the repository root (standard, worktree, or bare).
pub fn find_git_root(start: Option<&Path>) -> anyhow::Result<PathBuf> {
    let start = match start {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir()?,
    };
    let mut cur = start.as_path();
    loop {
        if cur.join(".git").exists()
            || (cur.join("HEAD").is_file() && cur.join("objects").is_dir())
        {
            return Ok(cur.to_path_buf());
        }
        cur = cur
            .parent()
            .ok_or_else(|| anyhow::anyhow!("not a git repository (no .git found)"))?;
    }
}

/// Run a git command and return stdout as UTF-8 string.
pub fn git_run(root: &Path, args: &[&str]) -> anyhow::Result<String> {
    let bytes = git_run_bytes(root, args)?;
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// Run a git command and return raw stdout bytes.
pub(crate) fn git_run_bytes(root: &Path, args: &[&str]) -> anyhow::Result<Vec<u8>> {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("git {} failed: {}", args.join(" "), stderr.trim());
    }
    Ok(output.stdout)
}

/// List all tracked paths in the git index (`git ls-files -z`).
pub(crate) fn ls_index_all(root: &Path) -> anyhow::Result<Vec<String>> {
    let out = git_run(root, &["ls-files", "-z"])?;
    Ok(out
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

/// List `(mode, blob_oid, path)` entries in a commit or tree using STRICT UTF-8 (`git ls-tree -r -z`).
/// Rejects any non-UTF-8 path bytes fail-closed (blocks lossy UTF-8 filename aliasing attacks!).
pub(crate) fn ls_tree_entries_with_oid(root: &Path, rev: &str) -> anyhow::Result<Vec<(String, String, String)>> {
    let raw = git_run_bytes(root, &["ls-tree", "-r", "-z", rev])?;
    let mut entries = Vec::new();
    for rec in raw.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let rec_str = std::str::from_utf8(rec)
            .map_err(|_| anyhow::anyhow!("forbidden non-UTF-8 filename in git tree '{}'", rev))?;
        let (meta, path) = rec_str
            .split_once('\t')
            .ok_or_else(|| anyhow::anyhow!("malformed git ls-tree entry: {}", rec_str))?;
        let mut parts = meta.split_whitespace();
        let mode = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing mode in git ls-tree entry: {}", rec_str))?;
        let _kind = parts.next();
        let oid = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing blob oid in git ls-tree entry: {}", rec_str))?;
        entries.push((mode.to_string(), oid.to_string(), path.to_string()));
    }
    Ok(entries)
}

/// Directory contents are relative to their mount point. Never cache expanded paths.
#[derive(Default)]
pub(crate) struct Trees {
    dirs: HashMap<String, Rc<[Entry]>>,
    rows: usize,
}

pub(crate) type TreeEntry = (String, String, String);

struct Entry {
    mode: &'static str,
    name: Box<str>,
    id: Box<[u8]>,
}

impl Entry {
    fn dir(&self) -> bool {
        self.mode == "40000"
    }
    fn oid(&self) -> String {
        crate::crypto::hex_encode(&self.id)
    }
}

/// Match by name, never by rank alone. Most entries retain their previous position.
fn find<'a>(rows: &'a [Entry], i: usize, name: &str) -> Option<&'a Entry> {
    if let Some(row) = rows.get(i).filter(|r| r.name.as_ref() == name) {
        return Some(row);
    }
    rows.binary_search_by(|r| r.name.as_ref().cmp(name))
        .ok()
        .map(|j| &rows[j])
}

/// Git binary tree: mode, space, name, NUL, raw SHA-1 or SHA-256.
fn directory(mut raw: &[u8], width: usize) -> anyhow::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    while !raw.is_empty() {
        let end = raw
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| anyhow::anyhow!("unterminated tree entry"))?;
        let text = std::str::from_utf8(&raw[..end])
            .map_err(|_| anyhow::anyhow!("forbidden non-UTF-8 filename in git tree"))?;
        let (mode, name) = text
            .split_once(' ')
            .ok_or_else(|| anyhow::anyhow!("missing tree mode"))?;
        let mode = match mode {
            "100644" => "100644",
            "100755" => "100755",
            "40000" => "40000",
            _ => anyhow::bail!("forbidden non-regular git entry '{name}' (mode {mode})"),
        };
        anyhow::ensure!(
            !matches!(name, "" | "." | "..") && !name.contains('/'),
            "invalid tree name"
        );
        let (id, rest) = raw[end + 1..]
            .split_at_checked(width)
            .ok_or_else(|| anyhow::anyhow!("truncated tree OID"))?;
        entries.push(Entry {
            mode,
            name: name.into(),
            id: id.into(),
        });
        raw = rest;
    }
    // Git sorts a directory as if it had a trailing slash. Use plain component order for lookup.
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    anyhow::ensure!(
        entries.windows(2).all(|p| p[0].name != p[1].name),
        "duplicate tree name"
    );
    Ok(entries)
}

#[derive(Default)]
pub(crate) struct Edits {
    pub files: Vec<(TreeEntry, Vec<String>)>,
    pub removed: HashSet<String>,
}

impl Trees {
    fn load(&mut self, objects: &mut ObjectReader, oid: &str) -> anyhow::Result<Rc<[Entry]>> {
        if let Some(dir) = self.dirs.get(oid) {
            return Ok(dir.clone());
        }
        let dir: Rc<[Entry]> = directory(&objects.read("tree", oid)?, oid.len() / 2)?.into();
        if self.rows > 250_000 {
            *self = Self::default();
        }
        self.rows += dir.len() + 1;
        self.dirs.insert(oid.to_owned(), dir.clone());
        Ok(dir)
    }

    pub fn file(
        &mut self,
        objects: &mut ObjectReader,
        tree: &str,
        path: &str,
    ) -> anyhow::Result<Option<(&'static str, String)>> {
        let mut rows = self.load(objects, tree)?;
        let mut parts = path.split('/').peekable();
        while let Some(name) = parts.next() {
            let Some(row) = find(&rows, 0, name) else {
                return Ok(None);
            };
            if !row.dir() {
                return Ok(parts.peek().is_none().then(|| (row.mode, row.oid())));
            }
            rows = self.load(objects, &row.oid())?;
        }
        Ok(None)
    }

    /// Compare each path with the verified snapshot and every real parent at that prefix.
    pub fn edits(
        &mut self,
        objects: &mut ObjectReader,
        current: &str,
        previous: Option<&str>,
        parents: &[String],
    ) -> anyhow::Result<Option<Edits>> {
        let mut edits = Edits::default();
        if let Some(old) = previous {
            if parents.iter().any(|p| {
                crate::protocol::untouched(current.as_bytes(), old.as_bytes(), p.as_bytes())
            }) {
                return Ok(Some(edits));
            }
        }
        let mut stack = vec![(
            String::new(),
            Some(current.to_owned()),
            previous.map(str::to_owned),
            parents.to_vec(),
        )];
        while let Some((prefix, tree, old, bases)) = stack.pop() {
            if prefix.matches('/').count() > 512 {
                return Ok(None);
            }
            let current = tree
                .map(|id| self.load(objects, &id))
                .transpose()?
                .unwrap_or_default();
            // The last verified tree may belong to an unrelated, now unavailable branch.
            let previous = match old.map(|id| self.load(objects, &id)).transpose() {
                Ok(dir) => dir.unwrap_or_default(),
                Err(_) => return Ok(None),
            };
            let parents = bases
                .iter()
                .map(|id| self.load(objects, id))
                .collect::<anyhow::Result<Vec<_>>>()?;
            // A mode change overwrites the path; a file/directory swap removes the old keys.
            for (i, prior) in previous.iter().enumerate() {
                if find(&current, i, &prior.name).is_some_and(|e| e.dir() == prior.dir()) {
                    continue;
                }
                if prior.dir() {
                    stack.push((
                        format!("{prefix}{}/", prior.name),
                        None,
                        Some(prior.oid()),
                        vec![],
                    ));
                } else {
                    edits.removed.insert(format!("{prefix}{}", prior.name));
                }
            }
            for (i, row) in current.iter().enumerate() {
                let prior = find(&previous, i, &row.name).filter(|e| e.mode == row.mode);
                let sources = parents
                    .iter()
                    .filter_map(|dir| find(dir, i, &row.name))
                    .filter(|e| e.dir() == row.dir());
                if let Some(old) = prior {
                    if sources
                        .clone()
                        .any(|p| crate::protocol::untouched(&row.id, &old.id, &p.id))
                    {
                        continue;
                    }
                }
                let path = format!("{prefix}{}", row.name);
                let ids = sources.map(Entry::oid).collect();
                if row.dir() {
                    stack.push((
                        format!("{path}/"),
                        Some(row.oid()),
                        prior.map(Entry::oid),
                        ids,
                    ));
                } else {
                    edits
                        .files
                        .push(((row.mode.to_owned(), row.oid(), path), ids));
                }
            }
        }
        Ok(Some(edits))
    }
}

/// Git can return a valid but misplaced loose object. Verify the name as well as the payload.
pub(crate) fn check_oid(kind: &str, oid: &str, data: &[u8]) -> anyhow::Result<()> {
    use sha2::Digest;
    let header = format!("{kind} {}\0", data.len());
    let actual = match oid.len() {
        40 => crate::crypto::hex_encode(
            &sha1::Sha1::new()
                .chain_update(header)
                .chain_update(data)
                .finalize(),
        ),
        64 => crate::crypto::hex_encode(
            &sha2::Sha256::new()
                .chain_update(header)
                .chain_update(data)
                .finalize(),
        ),
        _ => anyhow::bail!("invalid {kind} OID"),
    };
    anyhow::ensure!(actual == oid, "Git object ID mismatch for {kind} {oid}");
    Ok(())
}

/// One Git process per replay or epoch chain. Read a single object at a time, with no persistent cache.
pub(crate) struct ObjectReader {
    child: std::process::Child,
    output: std::io::BufReader<std::process::ChildStdout>,
}

impl ObjectReader {
    pub fn open(root: &Path) -> anyhow::Result<Self> {
        use std::process::Stdio;
        let mut child = Command::new("git")
            .args(["cat-file", "--batch"])
            .current_dir(root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let output = std::io::BufReader::new(child.stdout.take().unwrap());
        Ok(Self { child, output })
    }

    pub fn read(&mut self, kind: &str, oid: &str) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(
            crate::seal::is_valid_git_oid_bytes(oid.as_bytes()),
            "invalid object OID"
        );
        match self.lookup(kind, oid)? {
            Some((id, bytes)) if id == oid => Ok(bytes),
            _ => anyhow::bail!("missing or invalid {kind} {oid}"),
        }
    }

    pub fn flat_tree(&mut self, oid: &str) -> anyhow::Result<Vec<TreeEntry>> {
        let entries = directory(&self.read("tree", oid)?, oid.len() / 2)?;
        Ok(entries.into_iter().map(|e| (e.mode.into(), e.oid(), e.name.into())).collect())
    }

    pub fn blob(&mut self, root: &Path, rev: &str, path: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let spec = format!("{rev}:{path}");
        // LF is the batch delimiter; preserve unusual names via Git's argv interface.
        if path.contains(['\n', '\r']) {
            return Ok(git_run_bytes(root, &["cat-file", "blob", &spec]).ok());
        }
        Ok(self.lookup("blob", &spec)?.map(|(_, data)| data))
    }

    fn lookup(&mut self, kind: &str, spec: &str) -> anyhow::Result<Option<(String, Vec<u8>)>> {
        use std::io::{BufRead, Read, Write};
        anyhow::ensure!(!spec.contains(['\n', '\0']), "invalid batch query");
        writeln!(self.child.stdin.as_mut().unwrap(), "{spec}")?;
        let mut header = String::new();
        self.output.read_line(&mut header)?;
        if header == format!("{spec} missing\n") {
            return Ok(None);
        }
        let mut fields = header.split_ascii_whitespace();
        let oid = fields.next().unwrap_or_default();
        let actual = fields.next().unwrap_or_default();
        let size = fields.next().unwrap_or_default().parse::<u64>()?;
        anyhow::ensure!(
            crate::seal::is_valid_git_oid_bytes(oid.as_bytes()) && fields.next().is_none(),
            "invalid batch header"
        );
        let mut data = Vec::new();
        let n = (&mut self.output).take(size).read_to_end(&mut data)?;
        let mut lf = [0];
        self.output.read_exact(&mut lf)?;
        anyhow::ensure!(n as u64 == size && lf == [b'\n'], "invalid batch framing for {oid}");
        check_oid(actual, oid, &data)?;
        Ok((actual == kind).then(|| (oid.to_owned(), data)))
    }

    pub fn commit_id(&mut self, rev: &str) -> anyhow::Result<Option<String>> {
        Ok(self.lookup("commit", rev)?.map(|(id, _)| id))
    }

    pub fn finish(mut self) -> anyhow::Result<()> {
        anyhow::ensure!(self.child.wait()?.success(), "git cat-file --batch failed");
        Ok(())
    }
}

impl Drop for ObjectReader {
    fn drop(&mut self) {
        // A failed validation can leave Git waiting for input or blocked on output.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// True for regular Git file modes (`100644` non-executable, `100755` executable).
pub(crate) fn is_regular_file_mode(mode: &str) -> bool {
    mode == "100644" || mode == "100755"
}

pub(crate) fn is_content_file(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    !path.starts_with(".mlsgit/") && file_name != ".gitattributes" && file_name != ".gitignore"
}

/// True for metadata paths covered by the Merkle tree (includes `.gitattributes`, `.gitignore`, and `.mlsgit/*`).
pub(crate) fn is_merkle_meta_file(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    file_name == ".gitattributes"
        || file_name == ".gitignore"
        || path == ".mlsgit/config.toml"
        || path == ".mlsgit/README.md"
        || path == ".mlsgit/.gitattributes"
}

/// Run a git command with stdin bytes and return stdout as UTF-8.
pub fn git_run_stdin(root: &Path, args: &[&str], input: &[u8]) -> anyhow::Result<String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("git")
        .args(args)
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("git {} failed: {}", args.join(" "), stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Return parent commit OIDs of `rev`.
pub(crate) fn commit_parents(root: &Path, rev: &str) -> anyhow::Result<Vec<String>> {
    let out = git_run(root, &["rev-list", "--parents", "-n", "1", rev])?;
    Ok(out.split_whitespace().skip(1).map(ToString::to_string).collect())
}

/// Read raw blob bytes from the git index (`git show :<path>`).
pub(crate) fn show_index_blob(root: &Path, path: &str) -> anyhow::Result<Vec<u8>> {
    git_run_bytes(root, &["show", &format!(":{}", path)])
}

/// Read raw blob bytes from a revision or tree OID (`git show <rev>:<path>`).
pub fn show_rev_blob(root: &Path, rev: &str, path: &str) -> anyhow::Result<Vec<u8>> {
    git_run_bytes(root, &["show", &format!("{}:{}", rev, path)])
}

/// Read raw commit object bytes (`git cat-file commit <rev>`).
pub fn cat_file_commit(root: &Path, rev: &str) -> anyhow::Result<Vec<u8>> {
    git_run_bytes(root, &["cat-file", "commit", rev])
}

/// Return current HEAD commit SHA, or empty string if HEAD is unborn.
pub(crate) fn head_commit(root: &Path) -> String {
    git_run(root, &["rev-parse", "--verify", "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub(crate) fn get_current_branch(root: &Path) -> anyhow::Result<String> {
    Ok(git_run(root, &["rev-parse", "--abbrev-ref", "HEAD"])?
        .trim()
        .to_string())
}

pub(crate) fn get_main_branch(root: &Path) -> anyhow::Result<String> {
    let target = git_run(root, &["symbolic-ref", "refs/remotes/origin/HEAD"])?;
    let branch = target
        .trim()
        .strip_prefix("refs/remotes/origin/")
        .ok_or_else(|| anyhow::anyhow!("missing origin default branch"))?;
    anyhow::ensure!(
        !branch.starts_with("welcome/"),
        "default branch is a join request"
    );
    Ok(branch.to_owned())
}

/// Install clean/smudge filters, textconv diff, encrypted merge driver, and commit signing in `.git/config`.
pub(crate) fn install_git_config(root: &Path, binary: &str) -> anyhow::Result<()> {
    let paths = crate::paths::MlsGitPaths::new(root);
    let quoted = shell_quote(binary);

    // Disable CRLF mangling so multi-record SGitChar delta separators stay byte-exact on Windows.
    git_run(root, &["config", "core.autocrlf", "false"])?;

    git_run(root, &["config", "filter.mlsgit.process", &format!("{} filter process", quoted)])?;
    git_run(root, &["config", "filter.mlsgit.required", "true"])?;

    git_run(root, &["config", "diff.mlsgit.textconv", &format!("{} filter textconv", quoted)])?;

    git_run(root, &["config", "merge.mlsgit.name", "mlsgit encrypted merge driver"])?;
    git_run(
        root,
        &["config", "merge.mlsgit.driver", &format!("{} filter merge %O %A %B %P", quoted)],
    )?;

    // Install repo-local gpg.program wrapper so every commit/merge/rebase/cherry-pick is sealed & checked.
    std::fs::create_dir_all(paths.local_dir())?;
    let gpg_script = paths.gpg_wrapper();
    #[cfg(windows)]
    {
        let win_bin = binary.replace('"', "\"\"");
        std::fs::write(&gpg_script, format!("@echo off\r\n\"{}\" filter gpg %*\r\n", win_bin))?;
    }
    #[cfg(not(windows))]
    {
        std::fs::write(&gpg_script, format!("#!/bin/sh\nexec {} filter gpg \"$@\"\n", quoted))?;
        set_executable(&gpg_script)?;
    }

    let gpg_cfg_path = gpg_script.to_string_lossy().replace('\\', "/");
    git_run(root, &["config", "commit.gpgsign", "true"])?;
    git_run(root, &["config", "gpg.format", "openpgp"])?;
    git_run(root, &["config", "gpg.program", &gpg_cfg_path])?;
    git_run(root, &["config", "user.signingkey", "mlsgit"])?;

    // Lock filter rules inside `$GIT_DIR/info/attributes` (highest Git precedence — overrides tracked
    // `.gitattributes` so a malicious server can NEVER strip filters on checkout), while preserving
    // any pre-existing user lines!
    let info_dir = paths.git_dir().join("info");
    std::fs::create_dir_all(&info_dir)?;
    let info_attr = info_dir.join("attributes");
    let mut attr_out = std::fs::read_to_string(&info_attr).unwrap_or_default();
    if !attr_out.is_empty() && !attr_out.ends_with('\n') {
        attr_out.push('\n');
    }
    for rule in [
        "* -text filter=mlsgit diff=mlsgit merge=mlsgit",
        ".gitattributes -filter !diff !merge",
        ".gitignore -filter !diff !merge",
        "**/.gitattributes -filter !diff !merge",
        "**/.gitignore -filter !diff !merge",
        ".mlsgit/** -filter !diff !merge",
    ] {
        if !attr_out.lines().any(|l| l.trim() == rule) {
            attr_out.push_str(rule);
            attr_out.push('\n');
        }
    }
    std::fs::write(&info_attr, attr_out)?;

    ensure_origin_transport(root)?;
    Ok(())
}

/// Only the publication adapter may advance the log and observed epoch pins.
pub(crate) fn ensure_origin_transport(root: &Path) -> anyhow::Result<()> {
    if let Ok(raw) = git_run(root, &["remote", "get-url", "origin"]) {
        let url = raw.trim();
        if !url.starts_with("mlsgit::") {
            git_run(
                root,
                &["remote", "set-url", "origin", &format!("mlsgit::{url}")],
            )?;
        }
    }
    Ok(())
}

/// Install pre-commit, commit-msg, pre-push, post-merge, post-checkout, and post-rewrite hooks
/// (worktree-safe via `paths.git_dir().join("hooks")`).
pub(crate) fn install_hooks(root: &Path, binary: &str) -> anyhow::Result<()> {
    if let Ok(hp) = git_run(root, &["config", "--get", "core.hooksPath"]) {
        let hp = hp.trim();
        if !hp.is_empty() {
            eprintln!(
                "mlsgit warning: Git `core.hooksPath` is set to '{}' — hooks installed in .git/hooks/ will be skipped unless you unset `core.hooksPath` or invoke mlsgit hooks from your hook runner!",
                hp
            );
        }
    }
    let paths = crate::paths::MlsGitPaths::new(root);
    let hooks_dir = paths.git_dir().join("hooks");
    if !hooks_dir.exists() {
        std::fs::create_dir_all(&hooks_dir)?;
    }
    let marker = "# mlsgit-managed hook";
    let quoted = shell_quote(binary);

    for (name, cmd) in [
        ("pre-commit", format!("{quoted} filter pre-commit")),
        ("commit-msg", format!("{quoted} filter commit-msg \"$1\"")),
        ("pre-push", format!("{quoted} filter pre-push \"$@\"")),
        ("post-merge", format!("{quoted} filter post-merge")),
        ("post-checkout", format!("{quoted} filter post-checkout \"$@\"")),
        ("post-rewrite", format!("{quoted} filter post-checkout")),
    ] {
        let path = hooks_dir.join(name);
        if !hook_has_marker(&path, marker) {
            // Preserve any pre-existing user hook as `<hook>.mlsgit-user` and chain-run it!
            let user_backup = hooks_dir.join(format!("{}.mlsgit-user", name));
            let has_user_hook = if path.exists() {
                if !user_backup.exists() {
                    std::fs::rename(&path, &user_backup)?;
                }
                true
            } else {
                user_backup.exists()
            };
            let script = if has_user_hook {
                format!(
                    "#!/bin/sh\nset -e\n{marker}\n{cmd}\nif [ -x \"$0.mlsgit-user\" ]; then \"$0.mlsgit-user\" \"$@\"; fi\n"
                )
            } else {
                format!("#!/bin/sh\nset -e\n{marker}\nexec {cmd}\n")
            };
            std::fs::write(&path, script)?;
            set_executable(&path)?;
        }
    }
    Ok(())
}

/// Hash raw bytes into the git object DB (`git hash-object -w --stdin`) and return the OID.
pub fn hash_object_write(root: &Path, data: &[u8]) -> anyhow::Result<String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("git")
        .args(["hash-object", "-w", "--stdin"])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(data)?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        anyhow::bail!(
            "git hash-object failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Get the git file mode (e.g. "100644" or "100755") for a staged path.
pub(crate) fn index_file_mode(root: &Path, path: &str) -> anyhow::Result<String> {
    let out = git_run(root, &["ls-files", "-s", "--", path])?;
    let mode = out
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow::anyhow!("path '{}' not in git index", path))?;
    Ok(mode.to_string())
}

/// Resolve the mlsgit executable path (respects MLSGIT_BIN override for tests).
pub fn resolve_binary() -> anyhow::Result<String> {
    if let Ok(override_bin) = std::env::var("MLSGIT_BIN") {
        if !override_bin.is_empty() {
            return Ok(override_bin);
        }
    }
    Ok(std::env::current_exe()?.to_string_lossy().to_string())
}

/// Delete a remote branch (best-effort).
pub(crate) fn delete_remote_branch(root: &Path, branch: &str) {
    if let Err(e) = git_run(root, &["push", "origin", "--delete", branch]) {
        eprintln!("warning: could not delete remote branch '{}': {}", branch, e);
    }
}

fn hook_has_marker(path: &Path, marker: &str) -> bool {
    std::fs::read_to_string(path)
        .map(|c| c.contains(marker))
        .unwrap_or(false)
}

#[allow(unused_variables)]
fn set_executable(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

fn shell_quote(s: &str) -> String {
    #[cfg(windows)]
    let s = s.replace('\\', "/");
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[test]
fn tree_edits_match_git_for_every_base_and_parent() -> anyhow::Result<()> {
    for format in ["sha1", "sha256"] {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        git_run(root, &["init", &format!("--object-format={format}")])?;
        let mut trees = Trees::default();
        let mut versions = Vec::new();
        let mut save = || -> anyhow::Result<()> {
            let tree = git_run(root, &["write-tree"])?.trim().to_owned();
            let entries = ls_tree_entries_with_oid(root, &tree)?;
            versions.push((entries, tree));
            Ok(())
        };
        for (i, path) in [
            "a/nested/name",
            "b/nested/name",
            "a.b",
            "plain",
            "a/nested/name",
            "plain",
            "b/nested/name",
            "new",
        ]
        .iter()
        .enumerate()
        {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().unwrap())?;
            // Initially mount the same subtree twice. Git sorts a.b before a/.
            std::fs::write(file, format!("v{}", i.saturating_sub(1)))?;
            git_run(root, &["add", "."])?;
            save()?;
        }
        for args in [
            ["mv", "new", "renamed"],
            ["update-index", "--chmod=+x", "plain"],
            ["rm", "-rf", "b"],
        ] {
            git_run(root, &args)?;
            save()?;
        }
        std::fs::write(root.join("b"), "now a file")?;
        git_run(root, &["add", "b"])?;
        save()?;
        let mut objects = ObjectReader::open(root)?;
        for (files, current) in &versions {
            for (old, previous) in &versions {
                for (parents, parent) in &versions {
                    // The second parent need not agree with either the snapshot or the first parent.
                    for second in std::iter::once(None).chain(versions.iter().map(Some)) {
                        let mut ids = vec![parent.clone()];
                        if let Some((_, id)) = second {
                            ids.push(id.clone());
                        }
                        let mut result = trees
                            .edits(&mut objects, current, Some(previous), &ids)?
                            .unwrap();
                        let mut expected = vec![];
                        for file in files {
                            let sources: Vec<_> = parents
                                .iter()
                                .chain(second.into_iter().flat_map(|(rows, _)| rows))
                                .filter(|p| p.2 == file.2)
                                .map(|p| p.1.clone())
                                .collect();
                            if !old.contains(file) || !sources.contains(&file.1) {
                                expected.push((file.clone(), sources));
                            }
                        }
                        result.files.sort();
                        expected.sort();
                        assert_eq!(result.files, expected);
                        let removed = old
                            .iter()
                            .filter(|(_, _, p)| !files.iter().any(|f| &f.2 == p))
                            .map(|(_, _, p)| p.clone())
                            .collect();
                        assert_eq!(result.removed, removed);
                    }
                }
            }
        }
        objects.finish()?;
    }
    Ok(())
}

#[test]
fn invalid_directory_cannot_hide_a_leaf() {
    let record = b"100644 f\x0012345678901234567890";
    assert!(directory(&record[..record.len() - 1], 20).is_err());
    assert!(directory(&[record.as_slice(), record].concat(), 20).is_err());
    assert!(directory(b"100644 a/b\x0012345678901234567890", 20).is_err());
    assert!(directory(b"120000 f\x0012345678901234567890", 20).is_err());
}
