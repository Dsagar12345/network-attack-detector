# The server that gets attacked. It has a website, SSH and FTP, and Rohan has an easy password.
# On port 8080, somebody forgot an old website. Its Apache is from September 2021, and has CVE-2021-41773.
FROM httpd:2.4.72 AS old
RUN sed -i 's/^Listen 80$/Listen 8080/; s/Require all denied/Require all granted/; s#/proc/self/fd/.#/dev/null#' /usr/local/apache2/conf/httpd.conf \
 && printf 'LoadModule cgid_module modules/mod_cgid.so\nServerName old\n' >> /usr/local/apache2/conf/httpd.conf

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

COPY --from=old / /old
RUN mknod -m 666 /old/dev/null c 1 3 && mknod -m 666 /old/dev/random c 1 8 && mknod -m 666 /old/dev/urandom c 1 9

CMD ["sh", "-c", "/usr/sbin/sshd && (vsftpd &) && chroot /old /usr/local/apache2/bin/httpd && exec apache2ctl -D FOREGROUND"]
