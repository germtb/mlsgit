.PHONY: faults faults-full publication-proof mls-proof build install test clean tamarin lean verify-all

APPLE_TEAM_ID ?= 95A98B2E76
SIGN_CERT ?= mlsgit-dev

build:
	cargo build --release

install:
	cargo install --path cli --locked
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		DEV_ID=$$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\(Developer ID Application:.*($(APPLE_TEAM_ID))\)".*/\1/p' | head -n 1); \
		if [ -n "$$DEV_ID" ]; then \
			echo "Signing ~/.cargo/bin/mlsgit and git-remote-mlsgit with $$DEV_ID..."; \
			codesign --force --options runtime --timestamp -s "$$DEV_ID" -i "com.mlsgit.cli" "$$HOME/.cargo/bin/mlsgit"; \
			[ -x "$$HOME/.cargo/bin/git-remote-mlsgit" ] && codesign --force --options runtime --timestamp -s "$$DEV_ID" -i "com.mlsgit.remote" "$$HOME/.cargo/bin/git-remote-mlsgit" || true; \
		elif security find-certificate -c "$(SIGN_CERT)" >/dev/null 2>&1; then \
			echo "Signing ~/.cargo/bin/mlsgit and git-remote-mlsgit with $(SIGN_CERT)..."; \
			codesign --force -s "$(SIGN_CERT)" -i "com.mlsgit.cli" "$$HOME/.cargo/bin/mlsgit"; \
			[ -x "$$HOME/.cargo/bin/git-remote-mlsgit" ] && codesign --force -s "$(SIGN_CERT)" -i "com.mlsgit.remote" "$$HOME/.cargo/bin/git-remote-mlsgit" || true; \
		fi; \
	fi

test:
	cargo test --all-targets

faults:
	cargo test -p mlsgit --features fs-faults --test e2e fs_faults:: -- --nocapture
	cargo test -p mlsgit --features fs-faults --test adversarial attack_poisoned_prev_key

faults-full: faults
	cargo test -p mlsgit --features fs-faults --test e2e fs_faults:: -- --ignored --nocapture

publication-proof: formal/publication.spthy
mls-proof: formal/mlsgit.spthy
publication-proof mls-proof:
	@set -e; log=$$(mktemp); trap 'rm -f "$$log"' EXIT; \
	  tamarin-prover +RTS -N2 -RTS --derivcheck-timeout=30 --prove $< > "$$log"; \
	  tail -18 "$$log"; test "$$(grep -c '): verified (' "$$log")" -eq "$$(grep -c '^lemma ' $<)"

tamarin: publication-proof mls-proof

lean:
	cd tcb && cargo hax into lean --charon-args="--start-from mlsgit_tcb::aead::parse_hex_32 --start-from mlsgit_tcb::aead::write_len_prefixed --start-from mlsgit_tcb::archive::validate_prev_key_bundle_bytes --start-from mlsgit_tcb::seal::is_valid_git_oid_bytes --start-from mlsgit_tcb::seal::merkle_leaf_preimage --start-from mlsgit_tcb::seal::merkle_node_preimage --start-from mlsgit_tcb::seal::find_commit_body_split --start-from mlsgit_tcb::seal::canonical_signed_commit_split --start-from mlsgit_tcb::seal::unindent_gpgsig_block --start-from mlsgit_tcb::delta::apply_ops_bytes --start-from mlsgit_tcb::delta::block_aad_bytes --start-from mlsgit_tcb::box_env::pad_plaintext_bytes --start-from mlsgit_tcb::box_env::unpad_plaintext_bytes --start-from mlsgit_tcb::box_env::box_aad_bytes --start-from mlsgit_tcb::protocol::bytes_eq_32 --start-from mlsgit_tcb::protocol::verify_commit_decision --start-from mlsgit_tcb::protocol::verify_epoch_chain_decision --start-from mlsgit_tcb::protocol::verify_unbox_decision --start-from mlsgit_tcb::protocol::unwrap_ladder_decision --start-from mlsgit_tcb::protocol::verify_join_decision --start-from mlsgit_tcb::protocol::validate_roster_unique --start-from mlsgit_tcb::protocol::publication_step --start-from mlsgit_tcb::protocol::verify_outgoing_epochs_decision --start-from mlsgit_tcb::protocol::merge_decryptable_epochs --start-from mlsgit_tcb::protocol::decide_recovery_action --start-from mlsgit_tcb::protocol::check_epoch_tree_canonical --start-from mlsgit_tcb::protocol::canonical_epoch_commit_bytes --start-from mlsgit_tcb::protocol::validate_key_never_resurrected"
	cd tcb/proofs/lean && lake build MlsgitTcb MlsgitTcb.Verification.PublicationBridge

verify-all: test tamarin lean

clean:
	cargo clean
