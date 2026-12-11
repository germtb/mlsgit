.PHONY: build test clean tamarin cryptoverif lean verify-all

build:
	cargo build --release

test:
	cargo test --all-targets

tamarin:
	tamarin-prover -c=2 --prove formal/mlsgit.spthy

cryptoverif:
	cryptoverif formal/mlsgit.ocv

lean:
	cd tcb && cargo hax into lean --charon-args="--start-from mlsgit_tcb::aead::parse_hex_32 --start-from mlsgit_tcb::aead::write_len_prefixed --start-from mlsgit_tcb::archive::EpochKeyArchive::header_epoch_checked --start-from mlsgit_tcb::seal::is_valid_git_oid_bytes --start-from mlsgit_tcb::delta::apply_ops_bytes"
	cd tcb/proofs/lean && lake build

verify-all: test tamarin cryptoverif lean

clean:
	cargo clean
