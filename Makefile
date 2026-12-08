.PHONY: test test-cli test-policy build-cli website

# -count=1 matters for test-policy: the policy files live outside the Go
# module, so Go's test cache does not notice when they change.
test: test-cli test-policy

test-cli:
	cd cli && go vet ./... && go test -count=1 ./...

test-policy:
	cd policy/tests/celcheck && go vet ./... && go test -count=1 ./...

build-cli:
	cd cli && go build -trimpath -ldflags "-s -w -X main.version=$$(git describe --tags --always --dirty 2>/dev/null || echo dev)" -o ../bin/pqc-check ./pqc-check

website:
	cd website && pnpm install --frozen-lockfile && pnpm lint && pnpm build
