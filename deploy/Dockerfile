# LibreControlCenter by itself, without Home Assistant. Built from the
# repository root: docker build -f deploy/Dockerfile -t librecontrolcenter .
FROM docker.io/library/python:3.13-alpine3.22

# What it is built on may be weeks old: everything known to be faulty since is replaced.
RUN apk upgrade --no-cache && apk add --no-cache git openssh-client tini \
 && adduser -D -u 8740 -h /home/lcc lcc && install -d -o lcc -g lcc -m 700 /data /backups
COPY pyproject.toml README.md LICENSE requirements.txt requirements-build.txt requirements.yml /src/
# Each file has to be the one that was tested, also what it is built with.
RUN pip install --no-cache-dir --no-deps --require-hashes -r /src/requirements.txt \
 && pip install --no-cache-dir --no-deps --require-hashes --target /opt/build -r /src/requirements-build.txt \
 && v=$(sed -n 's/.*version: "\(.*\)"/\1/p' /src/requirements.yml) && c=/tmp/community-openwrt-$v.tar.gz \
 && { n=0; until wget -q -O "$c" "https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/artifacts/community-openwrt-$v.tar.gz"; do \
        n=$((n + 1)); [ $n -lt 4 ] || exit 1; sleep 10; done; } \
 && echo "$(sed -n 's/.*# sha256 //p' /src/requirements.yml)  $c" | sha256sum -c - \
 && ansible-galaxy collection install -p /usr/share/ansible/collections "$c" && rm -rf "$c" /root/.cache /root/.ansible
COPY src /src/src
RUN PYTHONPATH=/opt/build pip install --no-cache-dir --no-deps --no-build-isolation /src && rm -rf /opt/build /src/build && pip check
USER lcc
ENV PYTHONDONTWRITEBYTECODE=1
VOLUME ["/data"]
EXPOSE 8740
HEALTHCHECK --interval=60s --timeout=10s --start-period=60s CMD ["python3", "-c", "import ssl, urllib.request as u; u.urlopen('https://127.0.0.1:8740/api/health', timeout=8, context=ssl._create_unverified_context())"]
ENTRYPOINT ["/sbin/tini", "--", "lcc"]
CMD ["start", "/data"]
