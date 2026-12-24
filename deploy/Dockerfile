# LibreControlCenter by itself, without Home Assistant. Built from the
# repository root: docker build -f deploy/Dockerfile -t librecontrolcenter .
FROM docker.io/library/python:3.13-alpine3.22

# What it is built on may be weeks old: everything known to be faulty since is replaced.
RUN apk upgrade --no-cache && apk add --no-cache git openssh-client tini \
 && adduser -D -u 8740 -h /home/lcc lcc && install -d -o lcc -g lcc -m 700 /data /backups
COPY pyproject.toml README.md LICENSE requirements.txt requirements.yml /src/
RUN mkdir -p /src/src/lcc && echo '__version__ = "0"' > /src/src/lcc/__init__.py \
 && pip install --no-cache-dir -c /src/requirements.txt "/src[server]" && pip uninstall -y librecontrolcenter \
 && { n=0; until ansible-galaxy collection install -p /usr/share/ansible/collections -r /src/requirements.yml; do \
        n=$((n + 1)); [ $n -lt 4 ] || exit 1; rm -rf /root/.ansible; sleep 10; done; } \
 && rm -rf /root/.cache /src/src /src/build
COPY src /src/src
RUN pip install --no-cache-dir --no-deps /src && pip check
USER lcc
ENV PYTHONDONTWRITEBYTECODE=1
VOLUME ["/data"]
EXPOSE 8740
HEALTHCHECK --interval=60s --timeout=10s --start-period=60s CMD ["python3", "-c", "import ssl, urllib.request as u; u.urlopen('https://127.0.0.1:8740/api/health', timeout=8, context=ssl._create_unverified_context())"]
ENTRYPOINT ["/sbin/tini", "--", "lcc"]
CMD ["start", "/data"]
