# The detector. The sensor and the page both run from this image, each with only the rights that it needs.
FROM python:3.14-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump libcap2-bin \
 && setcap cap_net_raw=ep "$(command -v tcpdump)" \
 && apt-get purge -y --auto-remove libcap2-bin && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore -r requirements.txt
COPY detector detector
COPY model model
COPY rules rules
RUN mkdir /data && chown 10001:10001 /data
USER 10001
VOLUME /data
CMD ["python", "-m", "detector.page", "--database", "/data/detector.db", "--host", "0.0.0.0"]
