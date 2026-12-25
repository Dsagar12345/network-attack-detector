# Attack 1: Port scan (T1046)
# Knocks on 10,000 doors of the server to see which ones open. This finds FTP, SSH and a website.
set -x
nmap -sS -n -T4 -p 1-10000 server
