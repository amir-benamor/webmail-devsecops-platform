PYTHON ?= python
K6_PROFILE ?= normal

.PHONY: help up down logs test lint validate smoke scan scan-dast load scenarios clean

help:
	@echo "Targets:"
	@echo "  up         Build and start the full stack (waits for healthchecks)"
	@echo "  down       Stop the stack (keeps volumes)"
	@echo "  logs       Follow webmail application logs"
	@echo "  test       Run all unit and integration tests with coverage"
	@echo "  lint       Run Ruff lint and format checks"
	@echo "  validate   Validate dashboards, YAML configs, Compose file and shell scripts"
	@echo "  smoke      Run functional smoke tests against the running stack"
	@echo "  scan       Run local SAST/SCA/secret/image scans and policy gate"
	@echo "  scan-dast  Run scans plus live OWASP ZAP DAST and combined policy gate"
	@echo "  load       Run k6 load test (K6_PROFILE=normal|increased|stress|sustained)"
	@echo "  scenarios  Run the demonstration scenarios (SCENARIO=sast|sca|secrets|dast|perf|incident)"

up:
	docker compose up -d --build --wait

down:
	docker compose down

logs:
	docker compose logs -f webmail

test:
	$(PYTHON) -m pytest -v --cov=application/webmail/app --cov-report=term-missing application/tests

lint:
	ruff check application scripts monitoring/exporters
	ruff format --check application scripts monitoring/exporters

validate:
	$(PYTHON) scripts/ci/validate_repository.py
	docker compose config -q
	bash -n scripts/security/run_local_scans.sh
	bash -n scripts/demo/run_scenarios.sh
	bash -n scripts/deploy/smoke_test.sh

smoke:
	bash scripts/deploy/smoke_test.sh

scan:
	bash scripts/security/run_local_scans.sh

scan-dast:
	bash scripts/security/run_local_scans.sh --with-dast

load:
	K6_PROFILE=$(K6_PROFILE) docker compose --profile loadtest run --rm k6

scenarios:
	bash scripts/demo/run_scenarios.sh $(or $(SCENARIO),sca)

clean:
	rm -rf .pytest_cache .ruff_cache .coverage coverage.xml htmlcov
