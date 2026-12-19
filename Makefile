.PHONY: fmt clippy test cover cover-branch dogfood check

fmt:
	cargo fmt --check

clippy:
	cargo clippy --all-targets -- -D warnings

test:
	cargo test --locked

cover:
	cargo llvm-cov --locked --json --output-path target/llvm-cov.json
	cargo run --locked -- check --fail-on-warn --coverage target/llvm-cov.json .

cover-branch:
	cargo +nightly llvm-cov --branch --locked --json --output-path target/llvm-cov.json
	cargo run --locked -- check --fail-on-warn --coverage target/llvm-cov.json .

dogfood:
	cargo run --locked -- check --fail-on-warn .

check: fmt clippy test dogfood
