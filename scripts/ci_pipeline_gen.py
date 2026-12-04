#!/usr/bin/env python3
"""
Generate CI pipeline YAML for detection rule validation and deployment.

Produces GitHub Actions and GitLab CI pipeline configurations that:
  - Lint all Sigma rules on every push/PR
  - Run automated tests against detection logic
  - Convert rules to target SIEM formats
  - Deploy rules to staging/production environments

Usage:
    python scripts/ci_pipeline_gen.py [--platform github|gitlab] [--output-dir .github/]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


GITHUB_ACTIONS_TEMPLATE = """\
name: Detection Rule Pipeline

on:
  push:
    branches: [main]
    paths: ['rules/**']
  pull_request:
    branches: [main]
    paths: ['rules/**']
  workflow_dispatch:

permissions:
  contents: read

jobs:
  lint:
    name: Lint Sigma Rules
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'
          cache: pip

      - name: Install dependencies
        run: pip install -r requirements.txt

      - name: Lint rules
        run: python scripts/lint_rules.py --rules-dir rules/ --output-format json > lint-results.json

      - name: Upload lint results
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: lint-results
          path: lint-results.json

  test:
    name: Test Detection Logic
    runs-on: ubuntu-latest
    needs: lint
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'
          cache: pip

      - name: Install dependencies
        run: pip install -r requirements.txt

      - name: Run detection tests
        run: python -m pytest tests/ -v --tb=short

  convert:
    name: Convert to SIEM Formats
    runs-on: ubuntu-latest
    needs: test
    strategy:
      matrix:
        backend: [kql, spl, lucene]
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'
          cache: pip

      - name: Install dependencies
        run: pip install -r requirements.txt

      - name: Convert rules (${{{{ matrix.backend }}}})
        run: python scripts/convert_rules.py --rules-dir rules/ --output-dir dist/

      - name: Upload converted rules
        uses: actions/upload-artifact@v4
        with:
          name: rules-${{{{ matrix.backend }}}}
          path: dist/${{{{ matrix.backend }}}}/

  coverage:
    name: ATT&CK Coverage Report
    runs-on: ubuntu-latest
    needs: lint
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'
          cache: pip

      - name: Install dependencies
        run: pip install -r requirements.txt

      - name: Generate coverage report
        run: python scripts/generate_attack_coverage.py --rules-dir rules/ --output-dir dist/

      - name: Upload coverage report
        uses: actions/upload-artifact@v4
        with:
          name: attack-coverage
          path: dist/
"""


GITLAB_CI_TEMPLATE = """\
stages:
  - lint
  - test
  - convert
  - coverage

variables:
  PIP_CACHE_DIR: "$CI_PROJECT_DIR/.pip-cache"

cache:
  paths:
    - .pip-cache/

lint-rules:
  stage: lint
  image: python:3.11-slim
  script:
    - pip install -r requirements.txt
    - python scripts/lint_rules.py --rules-dir rules/ --output-format json > lint-results.json
  artifacts:
    paths:
      - lint-results.json
    when: always
  rules:
    - changes:
        - rules/**/*

test-detections:
  stage: test
  image: python:3.11-slim
  needs: [lint-rules]
  script:
    - pip install -r requirements.txt
    - python -m pytest tests/ -v --tb=short
  rules:
    - changes:
        - rules/**/*
        - tests/**/*

convert-kql:
  stage: convert
  image: python:3.11-slim
  needs: [test-detections]
  script:
    - pip install -r requirements.txt
    - python scripts/convert_rules.py --rules-dir rules/ --output-dir dist/
  artifacts:
    paths:
      - dist/kql/
  rules:
    - changes:
        - rules/**/*

convert-spl:
  stage: convert
  image: python:3.11-slim
  needs: [test-detections]
  script:
    - pip install -r requirements.txt
    - python scripts/convert_rules.py --rules-dir rules/ --output-dir dist/
  artifacts:
    paths:
      - dist/spl/
  rules:
    - changes:
        - rules/**/*

attack-coverage:
  stage: coverage
  image: python:3.11-slim
  needs: [lint-rules]
  script:
    - pip install -r requirements.txt
    - python scripts/generate_attack_coverage.py --rules-dir rules/ --output-dir dist/
  artifacts:
    paths:
      - dist/
  rules:
    - changes:
        - rules/**/*
"""


def generate_pipeline(platform: str) -> str:
    if platform == "github":
        return GITHUB_ACTIONS_TEMPLATE
    elif platform == "gitlab":
        return GITLAB_CI_TEMPLATE
    else:
        raise ValueError(f"Unknown platform: {platform}")


def write_pipeline(platform: str, output_dir: Path) -> Path:
    content = generate_pipeline(platform)

    if platform == "github":
        path = output_dir / ".github" / "workflows" / "detection-pipeline.yml"
    else:
        path = output_dir / ".gitlab-ci.yml"

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate CI pipeline for detection rule validation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python scripts/ci_pipeline_gen.py --platform github\n"
            "  python scripts/ci_pipeline_gen.py --platform gitlab --output-dir .\n"
            "  python scripts/ci_pipeline_gen.py --dry-run\n"
        ),
    )
    parser.add_argument(
        "--platform",
        choices=["github", "gitlab"],
        default="github",
        help="CI platform (default: github)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("."),
        help="Root output directory (default: current directory)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print pipeline YAML without writing",
    )

    args = parser.parse_args()

    content = generate_pipeline(args.platform)

    if args.dry_run:
        print(content)
        return 0

    path = write_pipeline(args.platform, args.output_dir)
    print(f"Pipeline written to {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
