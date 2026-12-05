.PHONY: run test bench docker-build docker-run

run:
	python -m pytest -q
	python -m src.cli

test:
	python -m pytest -v

bench:
	python -m src.cli --calls 100000 --workers 4

docker-build:
	docker build -t yubi-voice-guard .

docker-run: docker-build
	docker run --rm yubi-voice-guard
