IMAGE ?= ghcr.io/sira-labs/khandaq-adapter-guardrail-replay:1.0.0
.PHONY: build contract-test
build:
	docker build -t $(IMAGE) .
contract-test:
	pip install -q jsonschema pytest PyYAML && pytest --import-mode=importlib tests -q
