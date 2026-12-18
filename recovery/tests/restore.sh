#!/usr/bin/env bash
# Real binaries; nothing from the former account survives the restore.
set -euo pipefail
bin=$(cd "${CARGO_TARGET_DIR:-target}/debug" && pwd)
for tool in mlsgit git-remote-mlsgit mlsgit-backup mlsgit-recover; do test -x "$bin/$tool"; done
export PATH="$bin:$PATH"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export MLSGIT_BIN="$(command -v mlsgit)" MLSGIT_HOME="$PWD/state" MLSGIT_MOCK_KEYCHAIN_DIR="$PWD/keychain"
export MLSGIT_SKIP_BIOMETRIC=1 GIT_TERMINAL_PROMPT=0
umask 077
openssl rand -hex 32 > key
git init -q --bare --initial-branch=main origin.git
git init -q -b main writer
cd writer
git config user.name Alice
git config user.email alice@example.test
git remote add origin "$PWD/../origin.git"
mlsgit init --name Alice
printf 'first\n' > notes
printf '\0\377\1' > data
git add .
git commit -qm first
git push -qu origin main
first=$(git rev-parse HEAD:notes)
binary=$(git rev-parse HEAD:data)
mlsgit-backup ../old < ../key
mlsgit update
printf 'second\n' >> notes
git add notes
git commit -qm second
git push -q origin main
second=$(git rev-parse HEAD:notes)
git cat-file blob "$second" | grep -q -- '---MLSGIT-DELTA---'
mlsgit-backup ../current < ../key
if mlsgit-backup ../old < ../key; then exit 1; fi
# More code in the same epoch needs no new key backup.
printf 'third\n' >> notes
git add notes
git commit -qm third
git push -q origin main
third=$(git rev-parse HEAD:notes)
cd ..
git clone -q --no-local --mirror origin.git mirror.git
rm -rf writer origin.git state keychain
cd mirror.git
mlsgit-recover ../current < ../key | grep -F 'epochs=0..1'
reject() {
    if mlsgit-recover "$@" > ../output; then exit 1; fi
    test ! -s ../output
}
reject ../old "$second" notes < ../key
reject ../current "$first" renamed < ../key
openssl rand -hex 32 | reject ../current "$first" notes
head -c 100 ../current > ../broken
reject ../broken "$first" notes < ../key
# Even the epoch ladder may be missing; only the trusted blob and path are needed.
epoch=$(git rev-parse refs/mlsgit/epoch)
git update-ref -d refs/mlsgit/epoch
git update-ref -d refs/mlsgit/publications
git reflog expire --expire=now --all
git gc -q --prune=now
if git cat-file -e "$epoch"; then exit 1; fi
mlsgit-recover ../old "$first" notes < ../key | cmp - <(printf 'first\n')
mlsgit-recover ../current "$second" notes < ../key | cmp - <(printf 'first\nsecond\n')
mlsgit-recover ../current "$third" notes < ../key | cmp - <(printf 'first\nsecond\nthird\n')
# These two files belong to the same new revision, but only one needs the new key.
test "$(git rev-parse main:data)" = "$binary"
reject ../old "$third" notes < ../key
mlsgit-recover ../old "$binary" data < ../key | cmp - <(printf '\0\377\1')
mlsgit-recover ../current "$binary" data < ../key | cmp - <(printf '\0\377\1')
