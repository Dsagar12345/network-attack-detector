#!/bin/bash
# Records 30 minutes of the training lab, on Linux: record.sh folder
# Afterwards: python -m training.dataset own lab --recordings folder
set -e
folder=$(realpath "$1")
cd "$(dirname "$0")"
docker build -t detector-lab-kali ../../lab/kali
docker compose build
mkdir -p /tmp/training-lab && rm -f /tmp/training-lab/attacks.jsonl
docker compose up -d server-a server-b orders far
# What goes through far.py is there twice, before the long way and after it. The sensor is next to
# the servers, so it sees the second copy. But for the bots it is on their own side, and sees the first.
sudo tcpdump -i training0 -n -s 128 -B 65536 -w "$folder/lab.pcap" \
    'not (ether dst 02:00:00:00:00:02 and not dst host 10.30.0.250) and not (ether src 02:00:00:00:00:02 and dst host 10.30.0.250)' &
sleep 5
docker compose up -d
sleep $((30 * 60 + 20))
sudo pkill -INT -f 'tcpdump -i training0'
docker compose down -t 2
cp /tmp/training-lab/attacks.jsonl "$folder/lab.jsonl"
