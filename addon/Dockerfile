# Built from the repository root: podman build -f addon/Dockerfile .
ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base-python:3.13-alpine3.22
FROM ${BUILD_FROM}

# What it is built on may be weeks old: everything known to be faulty since is
# replaced. tools/watch.py says whether something was missed.
RUN apk upgrade --no-cache && apk add --no-cache git openssh-client jq
COPY pyproject.toml README.md LICENSE requirements.txt requirements.yml /src/
# What it needs comes before its own code, so that a change to the code does not
# install all of it again: for another kind of processor that takes minutes.
RUN mkdir -p /src/src/lcc && echo '__version__ = "0"' > /src/src/lcc/__init__.py \
 && pip install --no-cache-dir -c /src/requirements.txt "/src[server]" && pip uninstall -y librecontrolcenter \
 && { n=0; until ansible-galaxy collection install -p /usr/share/ansible/collections -r /src/requirements.yml; do \
        n=$((n + 1)); [ $n -lt 4 ] || exit 1; rm -rf /root/.ansible; sleep 10; done; } \
 && rm -rf /root/.cache /src/src /src/build
COPY src /src/src
RUN pip install --no-cache-dir --no-deps /src && pip check
COPY addon/run.sh /run.sh
RUN chmod +x /run.sh
CMD ["/run.sh"]
