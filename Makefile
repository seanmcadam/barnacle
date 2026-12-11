# Local CI. Docker Engine, Compose v2, and buildx. The host does not need Go.
.PHONY: test lint fmt vet unit docker integration

test:
	scripts/test.sh

lint fmt vet unit docker integration:
	scripts/test.sh $@
