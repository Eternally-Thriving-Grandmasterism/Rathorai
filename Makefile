.PHONY: demo verify offline-bundle adapter-conformance bench fuzz sbom dogfood

demo:
	./scripts/demo-all.sh

verify:
	./scripts/verify.sh

offline-bundle:
	./scripts/build-offline-demo-bundle.sh

adapter-conformance:
	node tools/adapter-sdk/cli.js policy lint tools/foundry-adapter/policies/default-governance.json
	node tools/adapter-sdk/cli.js policy test tools/foundry-adapter/policies/default-governance.json tools/adapter-sdk/fixtures/default-policy-fixtures.json
	node tools/adapter-sdk/cli.js conformance tools/adapter-sdk/samples/mcp-host-adapter.js
	node tools/adapter-sdk/cli.js conformance tools/adapter-sdk/samples/http-loopback-adapter.js
	node tools/adapter-sdk/cli.js conformance tools/adapter-sdk/samples/batch-file-adapter.js

bench:
	node tools/bench/run-bench.js --with-rust

fuzz:
	node tools/fuzz/run-fuzz.js
	cargo test -p mercy-security --test fuzz_regression_corpus --locked

sbom:
	node tools/sbom/generate-sbom.js --out /tmp/rathorai-sbom.cdx.json --check-vendored-sync --strict-extra

dogfood:
	./scripts/dogfood.sh
