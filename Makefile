.PHONY: demo verify offline-bundle

demo:
	./scripts/demo-all.sh

verify:
	./scripts/verify.sh

offline-bundle:
	./scripts/build-offline-demo-bundle.sh
