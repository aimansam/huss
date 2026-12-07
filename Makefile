.PHONY: build release install clean

build:
	cargo build

release:
	cargo build --release

install: release
	cp target/release/huss /usr/local/bin/huss
	@echo "huss installed to /usr/local/bin/huss"

clean:
	cargo clean
