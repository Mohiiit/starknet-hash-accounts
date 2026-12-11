.PHONY: all bench profile report clean test check-eff ratchet

# Full pipeline: measure -> profile -> render the HTML report.
all: bench profile report

# Efficiency ratchet: fail on any cost regression vs efficiency_baseline.json.
check-eff:
	python3 scripts/check_efficiency.py

# Lock measured improvements into the baseline (never raises an entry).
ratchet:
	python3 scripts/check_efficiency.py --update

bench:
	python3 scripts/run_bench.py

profile:
	python3 scripts/profile.py

report:
	python3 scripts/gen_report.py

test:
	snforge test

clean:
	rm -rf target snfoundry_trace crates/*/snfoundry_trace

# Companion measurements are opt-in. Initialize the corresponding benchmark submodule first.
.PHONY: bench-argent bench-grandpa bench-babe
ARGENT_CAMPAIGN ?= dec08
ARGENT_SCHEME ?= argent

bench-argent:
	python3 benchmarks/argent/offline/replay.py $(ARGENT_CAMPAIGN) $(ARGENT_SCHEME)

bench-grandpa:
	python3 scripts/check_leanvm_bench.py grandpa

bench-babe:
	python3 scripts/check_leanvm_bench.py babe
