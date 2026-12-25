#!/bin/bash
# Records 25 minutes of the training lab, on Linux: record.sh recording.pcap
# Afterwards: python -m training.dataset own recording.pcap --log /tmp/training-lab/attacks.jsonl
set -e
cd "$(dirname "$0")"
mkdir -p /tmp/training-lab && rm -f /tmp/training-lab/attacks.jsonl
docker build -t detector-lab-kali ../../lab/kali
docker compose build
docker compose up -d server-a server-b orders
sudo tcpdump -i training0 -n -s 128 -B 65536 -w "$1" &
sleep 5
docker compose up -d
sleep $((25 * 60 + 20))
sudo pkill -INT -f 'tcpdump -i training0'
docker compose down
