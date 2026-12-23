SHELL := /bin/bash

COMPOSE = docker compose -f lab/docker-compose.yml
FTP_POLICY ?= baseline

# v2 (explicit TLS data+control) needs these flags; baseline uses none.
CLIENT_TLS_FLAGS =
BENCH_TLS_FLAGS =
ifeq ($(FTP_POLICY),v2)
CLIENT_TLS_FLAGS = --tls --prot-p --insecure
BENCH_TLS_FLAGS = --tls --prot-p --insecure
endif

.PHONY: help build lab-up lab-down logs test test-interop \
	exp-e1 exp-e2 exp-e3 exp-baseline exp-v2 exp-all \
	bench bench-baseline bench-v2 report clean

help:
	@echo "Targets (FTP_POLICY=baseline|v2, default baseline):"
	@echo "  make lab-up          build + start lab, wait for server :2121 + victim :9999"
	@echo "  make lab-down        stop lab (down -v)"
	@echo "  make test            host unit tests (python3 -m pytest -q tests/)"
	@echo "  make test-interop    interop tests inside ftp_client -> results/interop_<policy>.txt"
	@echo "  make exp-e1|e2|e3    run one experiment against the running lab"
	@echo "  make exp-baseline    reset lab as baseline, run E1+E2+E3 + interop"
	@echo "  make exp-v2          reset lab as v2, run E1+E2+E3 + interop"
	@echo "  make bench           benchmark against the running lab"
	@echo "  make bench-baseline|bench-v2  reset lab with policy, then benchmark"
	@echo "  make exp-all         exp-baseline + exp-v2 + bench-baseline + bench-v2 + report"
	@echo "  make report          python3 scripts/report.py -> results/report.md"
	@echo "Individual targets use FTP_POLICY (e.g. FTP_POLICY=v2 make exp-e1)."

build:
	FTP_POLICY=$(FTP_POLICY) $(COMPOSE) build

lab-up: build
	FTP_POLICY=$(FTP_POLICY) $(COMPOSE) up -d
	@echo "Waiting for FTP server (172.28.0.10:2121) and victim (172.28.0.30:9999) ..."
	@for i in $$(seq 1 30); do \
		if docker exec ftp_attacker python -c "import socket; s=socket.socket(); s.settimeout(1); s.connect(('172.28.0.10', 2121)); s.close(); v=socket.socket(); v.settimeout(1); v.connect(('172.28.0.30', 9999)); v.close()" 2>/dev/null; then \
			echo "Server and victim ready."; exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "Server (172.28.0.10:2121) and/or victim (172.28.0.30:9999) did not become ready within 30s:" >&2; \
	echo "--- ftp_server logs ---" >&2; docker logs ftp_server >&2 || true; \
	echo "--- ftp_victim logs ---" >&2; docker logs ftp_victim >&2 || true; exit 1
	@echo "Lab is up. Useful shells:"
	@echo "  docker exec -it ftp_client bash"
	@echo "  docker exec -it ftp_attacker bash"
	@echo "  docker exec -it ftp_tap bash"

lab-down:
	FTP_POLICY=$(FTP_POLICY) $(COMPOSE) down -v

logs:
	$(COMPOSE) logs -f server

test:
	python3 -m pytest -q tests/

# Run inside client container (tests/test_interop.py needs a live lab);
# env must be passed explicitly because docker exec does not inherit host env.
test-interop:
	mkdir -p results
	set -o pipefail; docker exec -e FTP_HOST=172.28.0.10 -e FTP_POLICY=$(FTP_POLICY) ftp_client python -m pytest -q tests/test_interop.py 2>&1 | tee results/interop_$(FTP_POLICY).txt

# --- experiments against the currently-running lab (FTP_POLICY selects output/flags) ---

# Wait for the pcap header to appear (tcpdump ready) instead of a fixed
# sleep: on a cold tap container tcpdump may take >1s to start capturing.
exp-e1:
	mkdir -p results
	rm -f results/e1_$(FTP_POLICY).pcap
	docker exec -d ftp_tap sh -c 'rm -f /app/results/e1_$(FTP_POLICY).pcap; exec bash /app/attacks/e1_sniff/capture.sh eth0 /app/results/e1_$(FTP_POLICY).pcap 2121'
	@for i in $$(seq 1 10); do test -s results/e1_$(FTP_POLICY).pcap && break; sleep 1; done; test -s results/e1_$(FTP_POLICY).pcap
	printf 'login alice lab-secret-1\nmode pasv\nget greeting.txt /tmp/e1_out.txt\nquit\n' | docker exec -i ftp_client python -m client.cli 172.28.0.10 2121 $(CLIENT_TLS_FLAGS)
	docker exec ftp_client sh -c 'sha256sum /tmp/e1_out.txt /app/sample/greeting.txt || true'
	# Let tcpdump drain libpcap's buffer before SIGINT: an immediate
	# pkill discards buffered packets and leaves a header-only pcap.
	sleep 3
	docker exec ftp_tap pkill -INT -x tcpdump || true
	sleep 2
	test -s results/e1_$(FTP_POLICY).pcap
	docker exec ftp_attacker python /app/attacks/e1_sniff/analyze.py --pcap /app/results/e1_$(FTP_POLICY).pcap --expected-file /app/sample/greeting.txt --out /app/results/e1_$(FTP_POLICY).json

exp-e2:
	mkdir -p results
	docker exec ftp_attacker python /app/attacks/e2_bruteforce/bruteforce.py --host 172.28.0.10 --user alice --wordlist /app/attacks/e2_bruteforce/wordlist.txt --out /app/results/e2_$(FTP_POLICY).jsonl --summary /app/results/e2_$(FTP_POLICY).json --label $(FTP_POLICY) --max-attempts 500 --max-seconds 30

exp-e3:
	mkdir -p results
	: > results/victim.jsonl
	docker exec ftp_attacker python /app/attacks/e3_bounce/bounce.py --host 172.28.0.10 --user alice --password lab-secret-1 --victim-host 172.28.0.30 --victim-ports 9999,9998 --out /app/results/e3_$(FTP_POLICY).json --label $(FTP_POLICY); st=$$?; cp results/victim.jsonl results/e3_$(FTP_POLICY)_victim.jsonl 2>/dev/null || true; : > results/victim.jsonl; exit $$st

bench:
	mkdir -p results
	docker exec ftp_attacker python /app/scripts/benchmark.py --host 172.28.0.10 --port 2121 --user alice --password lab-secret-1 --sizes 1024,1048576,104857600 --out /app/results/perf_$(FTP_POLICY).json --label $(FTP_POLICY) $(BENCH_TLS_FLAGS)

# --- composite, one-command reproducible runs (each resets the lab) ---

exp-baseline:
	$(MAKE) FTP_POLICY=baseline lab-down
	$(MAKE) FTP_POLICY=baseline lab-up
	$(MAKE) FTP_POLICY=baseline exp-e1
	$(MAKE) FTP_POLICY=baseline exp-e2
	$(MAKE) FTP_POLICY=baseline exp-e3
	$(MAKE) FTP_POLICY=baseline test-interop

exp-v2:
	$(MAKE) FTP_POLICY=v2 lab-down
	$(MAKE) FTP_POLICY=v2 lab-up
	$(MAKE) FTP_POLICY=v2 exp-e1
	$(MAKE) FTP_POLICY=v2 exp-e2
	$(MAKE) FTP_POLICY=v2 exp-e3
	$(MAKE) FTP_POLICY=v2 test-interop

bench-baseline:
	$(MAKE) FTP_POLICY=baseline lab-down
	$(MAKE) FTP_POLICY=baseline lab-up
	$(MAKE) FTP_POLICY=baseline bench

bench-v2:
	$(MAKE) FTP_POLICY=v2 lab-down
	$(MAKE) FTP_POLICY=v2 lab-up
	$(MAKE) FTP_POLICY=v2 bench

exp-all:
	$(MAKE) exp-baseline
	$(MAKE) exp-v2
	$(MAKE) bench-baseline
	$(MAKE) bench-v2
	$(MAKE) report

report:
	mkdir -p results
	python3 scripts/report.py --results results --out results/report.md

clean:
	rm -f results/*.pcap results/*.jsonl results/*.json results/*.log results/*.bin results/interop_*.txt
