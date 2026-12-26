# Everybody who uses or attacks the two servers.
FROM detector-lab-kali
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends apache2-utils dirb ethtool ffuf hping3 iperf3 iproute2 lftp masscan medusa netcat-traditional nikto python3-aiohttp redis-tools rsync siege slowloris sqlmap wget wrk \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /train
