.PHONY: test lint convert coverage clean

test:
	python -m pytest tests/ -v

lint:
	python scripts/lint_rules.py

convert:
	python scripts/convert_rules.py

coverage:
	python scripts/generate_attack_coverage.py

all: lint test convert coverage

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	rm -rf .pytest_cache dist/

docker:
	docker build -t rumaiiis/detection-as-code .

docs:
	mkdocs serve

docs-deploy:
	mkdocs gh-deploy --force
