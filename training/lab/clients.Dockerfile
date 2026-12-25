# Everybody who uses or attacks the two servers.
FROM detector-lab-kali
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dirb ffuf hping3 iproute2 lftp masscan medusa ncrack netcat-traditional nikto patator python3-aiohttp redis-tools rsync siege slowloris sqlmap wget wrk \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /train
