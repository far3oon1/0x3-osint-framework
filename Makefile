.PHONY: install test lint format build docker clean run-api run-portal run-cli

install:
	pip install -e ".[dev]"

test:
	pytest -v --cov=src/osint_framework --cov-report=term-missing

lint:
	ruff check src tests
	mypy src/osint_framework
	bandit -r src/osint_framework

format:
	ruff format src tests

build:
	python -m build

docker:
	docker-compose build

clean:
	rm -rf build/ dist/ *.egg-info .cache/ .pytest_cache/ htmlcov/
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete

run-api:
	uvicorn osint_framework.api.server:app --host 0.0.0.0 --port 8443 --reload

run-portal:
	uvicorn osint_framework.portal.server:app --host 0.0.0.0 --port 8000 --reload

run-cli:
	0x3-osint --help
