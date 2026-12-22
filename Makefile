.PHONY: floor-proof floor-negative bench-costs bench-mls-batch bench-mls test-long trace-recovery offboarding-proof offboarding-negative floor-proof floor-negative continuation-proof continuation-negative journal-proof journal-negative history-negative bench bench-epochs bench-history bench-merkle trace trace-stress trace-disk trace-mutations recovery-test faults faults-full history-proof publication-proof mls-proof build install test clean tamarin lean verify-all

APPLE_TEAM_ID ?= 95A98B2E76
SIGN_CERT ?= mlsgit-dev

build:
	cargo build --release

install:
	cargo install --path cli --locked
	cargo install --path recovery --locked
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		DEV_ID=$$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\(Developer ID Application:.*($(APPLE_TEAM_ID))\)".*/\1/p' | head -n 1); \
		if [ -n "$$DEV_ID" ]; then \
			set -- --options runtime --timestamp -s "$$DEV_ID"; \
		elif security find-certificate -c "$(SIGN_CERT)" >/dev/null 2>&1; then \
			set -- -s "$(SIGN_CERT)"; \
		else exit 0; fi; \
		for pair in mlsgit:cli git-remote-mlsgit:remote mlsgit-backup:backup mlsgit-recover:recover; do \
			codesign --force "$$@" -i "com.mlsgit.$${pair#*:}" "$$HOME/.cargo/bin/$${pair%:*}" || exit 1; \
		done; \
	fi

test:
	cargo test --all-targets

test-long:
	MLSGIT_DIFF_SEED=42 MLSGIT_DIFF_STEPS=200 MLSGIT_DIFF_ROUNDS=6 cargo test --locked -p mlsgit --test e2e -- differential::random_worktree differential::history_edits differential::diverged_clones --nocapture

bench:
	cargo build --locked --bins
	python3 -B tests/trace/bench.py $(ARGS)

bench-costs:
	python3 -B tests/trace/costs.py
	python3 -B tests/trace/batching.py $(or $(ARGS),edits)

bench-mls-batch:
	cargo test --locked --profile history -p mlsgit-core --lib -- --ignored --exact mls::scale::batches --nocapture

bench-mls:
	cargo test --locked --profile history -p mlsgit-core --lib -- --ignored --exact mls::scale::members --nocapture

bench-epochs:
	cargo build --profile history --locked --bins
	python3 -B tests/trace/epochs.py $(or $(ARGS),1 4 12)

FILES ?= 1000
DEPTH ?= 100
CASE ?= edit
REPEAT ?= 1
bench-history:
	cargo build --profile history --locked --bins
	CASE=$(CASE) REPEAT=$(REPEAT) FILES=$(FILES) DEPTH=$(DEPTH) cargo test --locked --profile history -p mlsgit-core --lib -- --ignored --exact ops::publication::scale::packed_history --nocapture

bench-merkle:
	cargo test --locked --profile history -p mlsgit-core --lib ops::publication::scale::merkle:: -- --include-ignored --nocapture

trace:
	cargo build --locked --bins
	python3 -B -m unittest discover -s tests/trace
	python3 -B tests/trace/wire.py
	python3 -B tests/trace/hostloss.py
	python3 -B tests/trace/run.py --compare
	python3 -B tests/trace/run.py --writers 3 --trace target/churn.jsonl --plan churn mixed rotate peer
	python3 -B tests/trace/scale.py

# Test-only independent implementation; run with Python cryptography (see tests/trace).
trace-recovery:
	cargo build --locked --bins --features fs-faults
	python3 -B tests/trace/restart.py
	python3 -B tests/trace/run.py --writers 3 --trace target/recovery.jsonl --plan edit interrupt merge batch churn peer gc

trace-stress:
	cargo build --locked --bins
	python3 -B tests/trace/run.py --writers 4 --trace target/writers.jsonl --plan race fanout mixed churn peer gc
	python3 -B tests/trace/run.py --trace target/membership.jsonl --plan edit rotate rotate rotate rotate churn edit rotate rotate rotate rotate churn peer rotate rotate rotate rotate edit gc

trace-disk:
	cargo build --locked --bins
	python3 -B tests/trace/disk.py

trace-mutations:
	python3 -B tests/trace/mutations.py

recovery-test:
	cargo build --locked --bins
	bash recovery/tests/restore.sh
	PYTHONPATH=tests/trace python3 -B recovery/tests/migrate.py

faults:
	cargo test -p mlsgit --features fs-faults --test e2e -- fs_faults:: rejoin_preserves_evicted_history differential::stash_and_conflict_recovery differential::filter_death_mid_add --nocapture
	cargo test -p mlsgit --features fs-faults --test adversarial attack_poisoned_prev_key

faults-full: faults
	cargo test -p mlsgit --features fs-faults --test e2e fs_faults:: -- --ignored --nocapture

history-proof: formal/history.spthy
publication-proof: formal/publication.spthy
mls-proof: formal/mlsgit.spthy
journal-proof: formal/journal.spthy
continuation-proof: formal/continuation.spthy
offboarding-proof: formal/offboarding.spthy
floor-proof: formal/floor.spthy
history-proof publication-proof mls-proof journal-proof continuation-proof offboarding-proof floor-proof:
	@set -e; log=$$(mktemp); trap 'rm -f "$$log"' EXIT; \
	  tamarin-prover +RTS -N2 -RTS --derivcheck-timeout=30 --prove $< > "$$log"; \
	  tail -18 "$$log"; test "$$(grep -c '): verified (' "$$log")" -eq "$$(grep -c '^lemma ' $<)"

# If the archive used a disclosed key, both secrecy claims must fail independently.
history-negative: formal/history.spthy
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	  sed -e 's/senc(~s,v)/senc(~s,old)/' -e 's/use_induction, reuse/use_induction/' $< > "$$dir/broken.spthy"; \
	  tamarin-prover +RTS -N2 -RTS --derivcheck-timeout=30 --prove "$$dir/broken.spthy" > "$$dir/log"; \
	  grep -q 'protected_key (all-traces): falsified' "$$dir/log"; \
	  grep -q 'protected_content (all-traces): falsified' "$$dir/log"

# Removing epoch, path or commitment binding must break the corresponding claim.
journal-negative: formal/journal.spthy
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	  sed -E "s/'slot',~?(epoch|e),/'slot',/g" $< > "$$dir/slot_origin.spthy"; \
	  sed "s/'file',g,e,p,s/'file',g,e,s/g" $< > "$$dir/content_origin.spthy"; \
	  sed 's/!Commitment(g,e,h(<g,e,s>))/!Location(g,e)/' $< > "$$dir/recovery_binding.spthy"; \
	  for name in slot_origin content_origin recovery_binding; do \
	    tamarin-prover +RTS -N2 -RTS --derivcheck-timeout=30 --prove=$${name} "$$dir/$$name.spthy" > "$$dir/log"; \
	    grep "$${name} (all-traces): falsified" "$$dir/log"; \
	  done

# If a continuation reuses the old export or signing key the corresponding claim must fail.
continuation-negative: formal/continuation.spthy
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	  sed 's/, Fr(~key)//;s/~key/old/g' $< > "$$dir/confidentiality.spthy"; \
	  sed 's/, Fr(~writer)//;s/~writer/previous/g' $< > "$$dir/authority.spthy"; \
	  for name in confidentiality authority; do \
	    tamarin-prover +RTS -N2 -RTS --derivcheck-timeout=30 --prove=independent_$${name} "$$dir/$$name.spthy" > "$$dir/log"; \
	    grep "independent_$${name} (all-traces): falsified" "$$dir/log"; \
	  done

# Deliberately leave a device receiving the supposedly post-removal exporter.
offboarding-negative: formal/offboarding.spthy
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	  sed -e 's/!Live(g,~s), Out/!Live(g,~s), Out(~s), Out/' -e 's/use_induction,reuse/use_induction/' $< > "$$dir/broken.spthy"; \
	  tamarin-prover +RTS -N2 -RTS --derivcheck-timeout=30 --prove "$$dir/broken.spthy" > "$$dir/log"; \
	  grep 'exporter_exclusion (all-traces): falsified' "$$dir/log"; \
	  grep 'new_content_exclusion (all-traces): falsified' "$$dir/log"


# Relaxing one epoch below the floor (accepting a pre-exclusion key) must falsify secrecy.
floor-negative: formal/floor.spthy
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	  sed -e 's/!Safe(g,k), Fr(~m)/!Pre(g,k), Fr(~m)/' -e 's/use_induction,reuse/use_induction/' $< > "$$dir/broken.spthy"; \
	  tamarin-prover +RTS -N2 -RTS --derivcheck-timeout=30 --prove=floor_content_exclusion "$$dir/broken.spthy" > "$$dir/log"; \
	  grep 'floor_content_exclusion (all-traces): falsified' "$$dir/log"

tamarin: history-proof history-negative publication-proof mls-proof journal-proof journal-negative continuation-proof continuation-negative offboarding-proof offboarding-negative floor-proof floor-negative

lean:
	cd tcb && cargo hax into lean --charon-args="--start-from mlsgit_tcb::aead::parse_hex_32 --start-from mlsgit_tcb::aead::write_len_prefixed --start-from mlsgit_tcb::archive::validate_prev_key_bundle_bytes --start-from mlsgit_tcb::seal::is_valid_git_oid_bytes --start-from mlsgit_tcb::seal::merkle_leaf_preimage --start-from mlsgit_tcb::seal::merkle_node_preimage --start-from mlsgit_tcb::seal::find_commit_body_split --start-from mlsgit_tcb::seal::canonical_signed_commit_split --start-from mlsgit_tcb::seal::unindent_gpgsig_block --start-from mlsgit_tcb::delta::apply_ops_bytes --start-from mlsgit_tcb::delta::block_aad_bytes --start-from mlsgit_tcb::box_env::pad_plaintext_bytes --start-from mlsgit_tcb::box_env::unpad_plaintext_bytes --start-from mlsgit_tcb::box_env::box_aad_bytes --start-from mlsgit_tcb::protocol::bytes_eq_32 --start-from mlsgit_tcb::protocol::verify_commit_decision --start-from mlsgit_tcb::protocol::verify_epoch_chain_decision --start-from mlsgit_tcb::protocol::verify_unbox_decision --start-from mlsgit_tcb::protocol::verify_box_chain_decision --start-from mlsgit_tcb::protocol::unwrap_ladder_decision --start-from mlsgit_tcb::protocol::verify_join_decision --start-from mlsgit_tcb::protocol::validate_roster_unique --start-from mlsgit_tcb::protocol::publication_step --start-from mlsgit_tcb::protocol::verify_outgoing_epochs_decision --start-from mlsgit_tcb::protocol::merge_decryptable_epochs --start-from mlsgit_tcb::protocol::decide_recovery_action --start-from mlsgit_tcb::protocol::check_epoch_tree_canonical --start-from mlsgit_tcb::protocol::canonical_epoch_commit_bytes --start-from mlsgit_tcb::protocol::validate_key_never_resurrected --start-from mlsgit_tcb::protocol::walk_import --start-from mlsgit_tcb::protocol::same_bytes --start-from mlsgit_tcb::protocol::valid_translation --start-from mlsgit_tcb::protocol::common_prefix --start-from mlsgit_tcb::protocol::archive_offset --start-from mlsgit_tcb::protocol::worktree_action --start-from mlsgit_tcb::protocol::append_new_epochs --start-from mlsgit_tcb::protocol::append_archive_key --start-from mlsgit_tcb::protocol::checked_epoch --start-from mlsgit_tcb::protocol::publication_evidence --start-from mlsgit_tcb::protocol::finalize --start-from mlsgit_tcb::protocol::merge_choice --start-from mlsgit_tcb::protocol::push_plan --start-from mlsgit_tcb::protocol::reuse_content --start-from mlsgit_tcb::protocol::radix_slot --start-from mlsgit_tcb::protocol::untouched --start-from mlsgit_tcb::protocol::catch_up --start-from mlsgit_tcb::protocol::next_freshness_floor --start-from mlsgit_tcb::protocol::first_line_span --start-from mlsgit_tcb::protocol::is_valid_member_id_bytes --start-from mlsgit_tcb::protocol::is_valid_member_name_bytes --start-from mlsgit_tcb::protocol::sanitize_terminal_line"
	cd tcb/proofs/lean && lake build MlsgitTcb MlsgitTcb.Verification.PublicationBridge

verify-all: test tamarin lean

clean:
	cargo clean
