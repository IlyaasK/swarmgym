FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates libasan8 libubsan1 patch procps util-linux libzstd-dev \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -r -u 65534 -s /usr/sbin/nologin runner || true
COPY --chown=root:root verifier_src/ /tmp/vsrc/
RUN gcc -O2 -pthread /tmp/vsrc/bend_core.c -lm -o /usr/local/bin/bend_core && \
    cp /tmp/vsrc/disagreegym-verify /usr/local/bin/disagreegym-verify && \
    rm -rf /tmp/vsrc && \
    chmod 0755 /usr/local/bin/bend_core && \
    chmod 0700 /usr/local/bin/disagreegym-verify
COPY --chown=root:root verifier_ref/ /opt/disagreegym-ref/
RUN chmod -R 0400 /opt/disagreegym-ref && find /opt/disagreegym-ref -type d -exec chmod 0500 {} +
RUN g++ -O2 -std=c++17 -Wall -Wextra -Werror -Wno-unused-result /opt/disagreegym-ref/hidden_checks.cpp -lzstd -lm -o /usr/local/bin/disagreegym-hidden-checks && rm -f /opt/disagreegym-ref/hidden_checks.cpp && chmod 0700 /usr/local/bin/disagreegym-hidden-checks
COPY --chown=root:root test.sh /tests/
RUN chmod 0700 /tests /tests/test.sh
USER root
