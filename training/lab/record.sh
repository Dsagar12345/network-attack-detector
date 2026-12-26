#!/bin/bash
# Records the training lab twice, for 25 minutes each, on Linux: record.sh folder
# near.pcap: everybody is close together. far.pcap: people, bots and attackers are far away.
# Afterwards: python -m training.dataset own folder
set -e
folder=$(realpath "$1")
cd "$(dirname "$0")"
docker build -t detector-lab-kali ../../lab/kali
docker compose build
for where in near far; do
    [ $where = far ] && export FAR=yes
    mkdir -p /tmp/training-lab && rm -f /tmp/training-lab/attacks.jsonl
    docker compose up -d server-a server-b orders far
    # What goes to and from far.py is there twice. The copy on the server's side is the right one,
    # but for the bots it is the one on their own side: there, the sensor is next to them.
    sudo tcpdump -i training0 -n -s 128 -B 65536 -w "$folder/$where.pcap" \
        'not (ether dst 02:00:00:00:00:02 and not dst host 10.30.0.250) and not (ether src 02:00:00:00:00:02 and dst host 10.30.0.250)' &
    sleep 5
    docker compose up -d
    sleep $((25 * 60 + 20))
    sudo pkill -INT -f 'tcpdump -i training0'
    docker compose down -t 2
    cp /tmp/training-lab/attacks.jsonl "$folder/$where.jsonl"
done
