.PHONY: setup ingest transform train export-ioc export-pages dashboard test lint typecheck all

PYTHON ?= python3

setup:
	$(PYTHON) -m pip install -e ".[dev]"

ingest:
	$(PYTHON) -m hk_scam_intel.cli ingest --source all

transform:
	$(PYTHON) -m hk_scam_intel.cli transform

train:
	$(PYTHON) -m hk_scam_intel.cli train

export-ioc:
	$(PYTHON) -m hk_scam_intel.cli export-ioc

export-pages:
	$(PYTHON) -m hk_scam_intel.cli export-pages

dashboard:
	streamlit run app/streamlit_app.py

test:
	pytest -v

lint:
	ruff check src tests app

typecheck:
	mypy src

all: ingest transform train export-ioc export-pages
