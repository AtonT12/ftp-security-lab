.PHONY: build lab-up lab-down logs test exp-e1 exp-e2 exp-e3 exp-all clean

COMPOSE = docker compose -f lab/docker-compose.yml

build:
	$(COMPOSE) build

lab-up: build
	$(COMPOSE) up -d
	@echo "Lab is up. Useful shells:"
	@echo "  docker exec -it ftp_client bash"
	@echo "  docker exec -it ftp_attacker bash"
	@echo "  docker exec -it ftp_tap bash"

lab-down:
	$(COMPOSE) down -v

logs:
	$(COMPOSE) logs -f server

test:
	pytest -q tests/

exp-e1:
	docker exec ftp_tap bash /app/attacks/e1_sniff/capture.sh eth0 /app/results/e1_capture.pcap

exp-e2:
	docker exec ftp_attacker python attacks/e2_bruteforce/bruteforce.py \
		--host 172.28.0.10 --user alice --wordlist attacks/e2_bruteforce/wordlist.txt

exp-e3:
	docker exec ftp_attacker python attacks/e3_bounce/bounce.py \
		--host 172.28.0.10 --user alice --password lab-secret-1 \
		--victim-host 172.28.0.30 --victim-port 9999

exp-all: exp-e1 exp-e2 exp-e3

clean:
	rm -f results/*.pcap results/*.jsonl
