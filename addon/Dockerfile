# Built from the repository root: podman build -f addon/Dockerfile .
ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base-python:3.13-alpine3.22
FROM ${BUILD_FROM}

# What it is built on may be weeks old: everything known to be faulty since is
# replaced. tools/watch.py says whether something was missed.
RUN apk upgrade --no-cache && apk add --no-cache git openssh-client jq
COPY pyproject.toml README.md LICENSE requirements.txt requirements-build.txt requirements.yml /src/
# What it needs comes before its own code, so that a change to the code does not
# install all of it again: for another kind of processor that takes minutes.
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
COPY addon/run.sh /run.sh
RUN chmod +x /run.sh
CMD ["/run.sh"]
