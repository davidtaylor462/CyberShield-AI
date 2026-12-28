.PHONY: env up up-wazuh wazuh-attack down migrate dev-api dev-dashboard test lint eval eval-one eval-fake

env:
	python3 scripts/make_env.py

up: env
	docker compose up --build -d

# Adds Wazuh and Kafka. With LLM_MODE=real, serious alerts are then investigated
# (and paid for) without anyone asking, up to INTAKE_PER_HOUR and INTAKE_PER_DAY.
up-wazuh: env
	KAFKA_BOOTSTRAP=kafka:9092 docker compose --profile wazuh up --build -d

# Ten failed SSH logins and one success, in the file the Wazuh manager watches.
wazuh-attack:
	docker compose --profile wazuh exec -T wazuh sh -s < scripts/wazuh_attack.sh

down:
	docker compose --profile wazuh down

migrate:
	set -a && . ./.env && set +a && uv run python -m database.migrate

dev-api: migrate
	set -a && . ./.env && set +a && uv run uvicorn --factory apps.api.main:create_app --host 127.0.0.1 --port 8000

dev-dashboard:
	cd apps/dashboard && npm run dev

test:
	uv run pytest -q
	cd apps/dashboard && npm test

lint:
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy

# Calls the Claude API and costs money.
eval: migrate
	set -a && . ./.env && set +a && uv run python -m evaluation.run --runs 3

# One paid investigation, to check the credential and timings before `make eval`.
eval-one: migrate
	set -a && . ./.env && set +a && uv run python -m evaluation.run --runs 1 --scenario compromised_account

eval-fake: migrate
	set -a && . ./.env && set +a && uv run python -m evaluation.run --fake --runs 1
