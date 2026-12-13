.PHONY: build install test clean tamarin lean verify-all

SIGN_CERT ?= mlsgit-dev

build:
	cargo build --release

install:
	cargo install --path cli --locked
	@if [ "$$(uname -s)" = "Darwin" ] && security find-certificate -c "$(SIGN_CERT)" >/dev/null 2>&1; then \
		echo "Signing ~/.cargo/bin/mlsgit and git-remote-mlsgit with $(SIGN_CERT)..."; \
		codesign -s "$(SIGN_CERT)" -i "com.mlsgit.cli" -f "$$HOME/.cargo/bin/mlsgit"; \
		[ -x "$$HOME/.cargo/bin/git-remote-mlsgit" ] && codesign -s "$(SIGN_CERT)" -i "com.mlsgit.remote" -f "$$HOME/.cargo/bin/git-remote-mlsgit" || true; \
	fi

test:
	cargo test --all-targets

tamarin:
	tamarin-prover +RTS -N2 -RTS -c=2 --prove formal/mlsgit.spthy
	tamarin-prover +RTS -N2 -RTS --prove formal/mlsgit_box.spthy
	tamarin-prover +RTS -N2 -RTS --prove formal/mlsgit_ladder.spthy

lean:
	cd tcb && cargo hax into lean --charon-args="--start-from mlsgit_tcb::aead::parse_hex_32 --start-from mlsgit_tcb::aead::write_len_prefixed --start-from mlsgit_tcb::seal::is_valid_git_oid_bytes --start-from mlsgit_tcb::seal::merkle_leaf_preimage --start-from mlsgit_tcb::seal::merkle_node_preimage --start-from mlsgit_tcb::seal::find_commit_body_split --start-from mlsgit_tcb::delta::apply_ops_bytes --start-from mlsgit_tcb::protocol::bytes_eq_32 --start-from mlsgit_tcb::protocol::verify_commit_decision --start-from mlsgit_tcb::protocol::verify_epoch_chain_decision --start-from mlsgit_tcb::protocol::verify_collab_checkpoint_decision --start-from mlsgit_tcb::protocol::verify_unbox_decision --start-from mlsgit_tcb::protocol::unwrap_ladder_decision --start-from mlsgit_tcb::protocol::verify_join_decision"
	cd tcb/proofs/lean && lake build

verify-all: test tamarin lean

clean:
	cargo clean
