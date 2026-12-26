# Built from the repository root: podman build -f addon/Dockerfile .
ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base-python:3.13-alpine3.22
FROM ${BUILD_FROM}

# What it is built on may be weeks old: everything known to be faulty since is
# replaced. tools/watch.py says whether something was missed.
RUN apk upgrade --no-cache && apk add --no-cache git openssh-client jq
COPY pyproject.toml README.md LICENSE requirements.txt requirements-build.txt requirements.yml /src/
COPY tools/collection.sh /src/tools/
# What it needs comes before its own code, so that a change to the code does not
# install all of it again: for another kind of processor that takes minutes.
# Each file has to be the one that was tested, also what it is built with.
RUN pip install --no-cache-dir --no-deps --require-hashes -r /src/requirements.txt \
 && pip install --no-cache-dir --no-deps --require-hashes --target /opt/build -r /src/requirements-build.txt \
 && sh /src/tools/collection.sh /src/requirements.yml /usr/share/ansible/collections && rm -rf /root/.cache /root/.ansible
COPY src /src/src
RUN PYTHONPATH=/opt/build pip install --no-cache-dir --no-deps --no-build-isolation /src && rm -rf /opt/build /src/build && pip check
COPY addon/run.sh /run.sh
RUN chmod +x /run.sh
CMD ["/run.sh"]
