.PHONY: fmt clippy test dogfood check

fmt:
	cargo fmt --check

clippy:
	cargo clippy --all-targets -- -D warnings

test:
	cargo test --locked

dogfood:
	cargo run --locked -- check --fail-on-warn .

check: fmt clippy test dogfood
