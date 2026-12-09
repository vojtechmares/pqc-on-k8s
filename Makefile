.PHONY: test test-cli test-policy test-skill build-cli website handbooks

# -count=1 matters for test-policy: the policy files live outside the Go
# module, so Go's test cache does not notice when they change.
test: test-cli test-policy

test-cli:
	cd cli && go vet ./... && go test -count=1 ./...

test-policy:
	cd policy/tests/celcheck && go vet ./... && go test -count=1 ./...

# The agent skill's jq rules against pqc-check on the fixtures. Needs jq, openssl, and yq or
# python3 with PyYAML, so it is not part of test.
test-skill: build-cli
	sh skills/compare-with-cli.sh

# The CLI version from its release tags, which start with cli/ as the module lives in cli/:
# cli/v0.1.0 gives v0.1.0, the same version go install reports. Without git, dev.
CLI_VERSION = $(shell git describe --tags --match 'cli/v*' --always --dirty 2>/dev/null | sed 's|^cli/||')

build-cli:
	cd cli && go build -trimpath -ldflags "-s -w -X main.version=$(or $(CLI_VERSION),dev)" -o ../bin/pqc-check ./pqc-check

website:
	cd website && pnpm install --frozen-lockfile && pnpm lint && pnpm build

# The PDF handbooks, built in a container. See handbooks/README.md.
handbooks:
	$(MAKE) -C handbooks
