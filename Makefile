VENV ?= .venv
PY   ?= $(VENV)/bin/python

.PHONY: help setup objectives sim test record detect clean

help:
	@echo "make setup       create .venv and install pymavlink + pytest"
	@echo "make objectives  list the objectives"
	@echo "make sim         start the target aircraft on udp 14550"
	@echo "make listen      record its telemetry downlink to telemetry.pcap"
	@echo "make record      re-record every implemented attack into pcaps/"
	@echo "make detect      run the detections over every committed capture"
	@echo "make test        the full suite, including the live range test"

setup:
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install -r requirements.txt

objectives:
	$(PY) ctf.py objectives --hints

sim:
	$(PY) ctf.py sim

listen:
	$(PY) ctf.py listen

record:
	$(PY) ctf.py record mid-air-disarm
	$(PY) ctf.py record benign-flight

detect:
	$(PY) ctf.py detect pcaps/*.pcap

test:
	$(PY) -m pytest -v

clean:
	rm -rf .pytest_cache **/__pycache__
