# Integration Tests

Tests that verify interactions between multiple components.

## Structure
- `go/` - Go service integration tests (auth, review-api, health, inference)
- `python/` - Python/ML integration tests
- `api/` - API contract and end-to-end flow tests

Full-stack Go system tests live in `Tests/system/go/`.

## How to Run
The Go suites use build tags, and the API suites expect a running stack.

```bash
# Python ML integration tests (no stack required)
pytest Tests/integration/python -v

# Go integration tests (stack running with test ports published)
go test -tags integration ./Tests/integration/go -v

# Go system tests (stack running with test ports published)
go test -tags system ./Tests/system/go -v

# Python API integration tests (stack running with test ports published)
pytest Tests/integration -v
```

Start the stack with the test port override before running suites that hit
`localhost`:

```bash
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.test.yml down --remove-orphans
```

See `Tests/readme.md` for prerequisites, wait steps, and all test commands.
