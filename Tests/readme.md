# ModIntel Test Commands

This document contains the commands to run the unit, integration, and system (end-to-end) tests for the ModIntel repository. Run them from the repository root.

## 1. Unit Tests

Unit tests focus on individual components and functions.

### Go Services

Each Go service has its own module:

```bash
for svc in auth-service health-aggregator log-collector review-api waf-blocker; do
  (cd "services/$svc" && go test -v -race ./...)
done
```

### Python Services

**Inference Engine:**
```bash
(cd services/inference-engine && pytest -v tests/)
```

**ML Pipeline:**
```bash
(cd ml-pipeline && pytest -v tests/)
```

---

## 2. Integration Tests

Integration tests verify interactions between multiple components and are located under `Tests/integration`.

**All Python Integration Tests (API and ML):**
```bash
python -m pip install -r services/inference-engine/requirements.txt pytest pytest-asyncio httpx matplotlib
pytest Tests/integration -v
```

The ML integration test (`Tests/integration/python`) runs without Docker. The API tests use the composition below.

**Go Integration Tests:**
```bash
go test -tags integration ./Tests/integration/go -v
```

---

## 3. System / End-to-End Tests

System testing verifies the entire application stack by bringing up the services via Docker Compose and running test suites against them.

**Step 1: Configure the Environment**
Create an `.env` file in the repository root:
```bash
cp .env.example .env
```

For local test runs, raise `RATE_LIMIT_AUTH` (for example `100`) and keep the bootstrap admin credentials set to `admin@modintel.local` / `ChangeMe123!` (the defaults in `.env.example`).

**Step 2: Build and Start Services**
The base Compose file publishes ports `8080`, `3000`, and `27018`. The test override publishes the internal service ports (`8081`, `8082`, `8083`, `8084`, `8090`) on localhost so the tests can reach them directly.

```bash
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --build
```

Wait until MongoDB, the WAF gateway, and the direct health endpoints are responding:

```bash
for url in \
  http://localhost:8081/health \
  http://localhost:8082/health \
  http://localhost:8083/health \
  http://localhost:8084/health \
  http://localhost:8090/health \
  http://localhost:3000/health; do
  until curl -fsS "$url" >/dev/null; do sleep 2; done
done
```

**Step 3: Run the Tests**
```bash
# Go integration tests
go test -tags integration ./Tests/integration/go -v

# Go system / end-to-end tests
go test -tags system ./Tests/system/go -v

# Python API and ML integration tests
pytest Tests/integration -v
```

The Go integration suite runs in the root module; there is no `go.mod` under `Tests/`.

**Step 4: Cleanup**
Stop the stack and remove containers and networks started by Compose:
```bash
docker compose -f docker-compose.yml -f docker-compose.test.yml down --remove-orphans
```
