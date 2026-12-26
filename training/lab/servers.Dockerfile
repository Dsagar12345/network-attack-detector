# Two servers with ordinary services. "serve a" and "serve b" say which ones.
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends apache2 apache2-utils dnsmasq iperf3 nginx-light openssh-server openssl redis-server rsync vsftpd \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd /var/run/vsftpd/empty /srv/www/a /srv/www/p /srv/www/api /srv/www/big \
 && for name in admin backup deploy; do useradd --create-home --shell /bin/bash $name && echo "$name:$name-Tr4in!ng-2026" | chpasswd; done \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=lab -keyout /etc/ssl/lab.key -out /etc/ssl/lab.crt 2> /dev/null
COPY serve /usr/local/bin/serve
RUN chmod +x /usr/local/bin/serve && serve fill
CMD ["serve", "a"]
