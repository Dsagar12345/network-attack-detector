# The detector. The sensor and the page both run from the last image, each with only the rights that it needs.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS base
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore -r requirements.txt \
 && mkdir /data && chown 10001:10001 /data
VOLUME /data

# This one learns from what people decide. Only it needs scikit-learn, so the others don't have to come with it.
FROM base AS learn
COPY requirements-learning.txt .
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore -r requirements-learning.txt \
 && pip uninstall --yes --root-user-action=ignore pip
COPY detector detector
COPY model model
USER 10001
CMD ["python", "-m", "detector.learn", "--database", "/data/detector.db"]

FROM base AS detector
RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump libcap2-bin \
 && setcap cap_net_raw=ep "$(command -v tcpdump)" \
 && apt-get purge -y --auto-remove libcap2-bin && rm -rf /var/lib/apt/lists/* \
 && pip uninstall --yes --root-user-action=ignore pip
COPY detector detector
COPY model model
COPY rules rules
USER 10001
CMD ["python", "-m", "detector.page", "--database", "/data/detector.db", "--host", "0.0.0.0"]
