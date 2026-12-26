# The server that gets attacked. It has a website, SSH and FTP, and Rohan has an easy password.
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends apache2 curl openssh-server vsftpd \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --shell /bin/bash rohan && echo 'rohan:Winter@2026' | chpasswd \
 && useradd --create-home --shell /bin/bash asha && echo 'asha:kT7-pLz4-wQx' | chpasswd \
 && mkdir -p /run/sshd /var/run/vsftpd/empty

# New versions of SSH make people wait after a few wrong passwords. Many servers are older than
# that, so it is off here. Apache may serve 150 visitors at the same time, which is its default.
RUN printf 'PerSourcePenalties no\nPasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/lab.conf \
 && printf 'listen=YES\nlisten_ipv6=NO\nlocal_enable=YES\nwrite_enable=YES\nsecure_chroot_dir=/var/run/vsftpd/empty\npam_service_name=vsftpd\npasv_min_port=40000\npasv_max_port=40050\n' > /etc/vsftpd.conf \
 && echo 'ServerName server' > /etc/apache2/conf-enabled/name.conf \
 && cd /var/www/html && for page in index prices contact login; do echo "<h1>$page</h1><img src=picture1.jpg><img src=picture2.jpg><script src=page.js></script>" > $page.html; done \
 && mkdir backup && printf 'Asha Verma    asha    IT\nRohan Mehta   rohan   Sales\n' > backup/staff.txt && echo '<a href=staff.txt>staff.txt</a>' > backup/index.html \
 && head -c 180000 /dev/urandom > picture1.jpg && head -c 60000 /dev/urandom > picture2.jpg && head -c 25000 /dev/urandom > page.js && head -c 40000000 /dev/urandom > catalogue.pdf

CMD ["sh", "-c", "/usr/sbin/sshd && (vsftpd &) && exec apache2ctl -D FOREGROUND"]
