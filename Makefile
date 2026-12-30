# The version stamped into builds: the nearest git tag (plus commits and
# -dirty when not exactly on one), or "dev" without git.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build run vet test lint vuln fmt lint-workflows live-test migrate docker-build dev

build:
	./scripts/build.sh

run: build
	./bin/voidgrid-secrets

vet:
	./scripts/vet.sh

test:
	./scripts/test.sh

lint:
	./scripts/lint.sh

vuln:
	./scripts/vuln.sh

fmt:
	./scripts/fmt.sh

lint-workflows:
	./scripts/actionlint.sh

live-test:
	./scripts/live-test.sh

migrate:
	@echo "migrations run automatically on server startup; no separate step needed"

# The alpine image: the hardened one needs `docker login dhi.io`, then --target hardened.
docker-build:
	docker build --target alpine --build-arg VERSION=$(VERSION) -t voidgrid-secrets:$(VERSION) -t voidgrid-secrets:latest -f deploy/docker/Dockerfile .

dev:
	./scripts/dev.sh
