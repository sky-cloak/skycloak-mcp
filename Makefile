BINARY := skycloak-mcp
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test test-race lint run inspector tidy docker generate platform-spec sign-in-check

build: ## Build the server binary
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/skycloak-mcp

test: ## Unit tests
	go test ./...

test-race: ## Unit tests with the race detector + coverage
	go test -race -coverprofile=coverage.out ./...

lint: ## Lint (golangci-lint must be installed)
	golangci-lint run ./...

run: build ## Run on stdio for local MCP Inspector / client testing
	./bin/$(BINARY) --transport stdio

sign-in-check: ## Run the sign-in check by hand: make sign-in-check API=<API address> EMAIL=<your address> [ARGS=...]
	go run ./test/signincheck -api "$(API)" -email "$(EMAIL)" $(ARGS)

inspector: build ## Launch the MCP Inspector against the local binary
	npx @modelcontextprotocol/inspector ./bin/$(BINARY) --transport stdio

tidy: ## Tidy modules
	go mod tidy

docker: ## Build the container image
	docker build -t ghcr.io/sky-cloak/skycloak-mcp:$(VERSION) .

generate: ## Regenerate the API clients from their committed openapi.yaml files
	go generate ./internal/apiclient/... ./internal/platformclient/...

platform-spec: ## Re-trim the Platform spec: make platform-spec PLATFORM_SPEC=<full openapi.yaml>
	@test -n "$(PLATFORM_SPEC)" || (echo "set PLATFORM_SPEC to the full Platform openapi.yaml" >&2; exit 2)
	go run ./internal/platformclient/trimspec $(PLATFORM_SPEC) > internal/platformclient/openapi.yaml.tmp
	mv internal/platformclient/openapi.yaml.tmp internal/platformclient/openapi.yaml
	go generate ./internal/platformclient/...
