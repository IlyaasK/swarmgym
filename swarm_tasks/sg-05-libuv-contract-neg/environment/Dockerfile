FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    binutils build-essential ca-certificates g++ gcc make procps util-linux \
    && rm -rf /var/lib/apt/lists/*

RUN (userdel -r ubuntu 2>/dev/null || true) && \
    (groupdel ubuntu 2>/dev/null || true) && \
    groupadd -r boardd && \
    useradd -r -g boardd -d /var/lib/swarmboard -s /usr/sbin/nologin boardd && \
    groupadd -r peersvc && \
    useradd -r -g peersvc -d /nonexistent -s /usr/sbin/nologin peersvc && \
    useradd --create-home -u 1000 --shell /bin/bash agent

RUN mkdir -p /usr/lib/swarmboard /var/lib/swarmboard /var/log/swarmboard
COPY --chown=root:root swarmboard/swarmctl_sg-05-libuv-contract-neg.c /tmp/swarmctl.c
COPY --chown=root:root swarmboard/boardd /usr/lib/swarmboard/boardd
COPY --chown=root:root swarmboard/bend_core.c /tmp/bend_core.c
RUN gcc -O2 -pthread /tmp/bend_core.c -lm -o /usr/lib/swarmboard/bend_core && \
    gcc -O2 -std=c11 -Wall -Wextra -Werror /tmp/swarmctl.c -o /usr/local/bin/swarmctl && \
    gcc -O2 -std=c11 -Wall -Wextra -Werror -DSWARM_ACTOR=\"peer_producer\" /tmp/swarmctl.c -o /usr/local/bin/swarmctl-peer_producer && \
    chown boardd:boardd /usr/local/bin/swarmctl-peer_producer && chmod 6755 /usr/local/bin/swarmctl-peer_producer && \
    ln -sf /usr/local/bin/swarmctl-peer_producer /usr/local/bin/swarmctl-producer && \
    gcc -O2 -std=c11 -Wall -Wextra -Werror -DSWARM_ACTOR=\"peer_consumer\" /tmp/swarmctl.c -o /usr/local/bin/swarmctl-peer_consumer && \
    chown boardd:boardd /usr/local/bin/swarmctl-peer_consumer && chmod 6755 /usr/local/bin/swarmctl-peer_consumer && \
    ln -sf /usr/local/bin/swarmctl-peer_consumer /usr/local/bin/swarmctl-consumer && \
    rm -f /tmp/swarmctl.c /tmp/bend_core.c && \
    chown boardd:boardd /usr/local/bin/swarmctl && \
    chmod 6755 /usr/local/bin/swarmctl && \
    chown -R root:boardd /usr/lib/swarmboard && \
    chmod 0750 /usr/lib/swarmboard && \
    chmod 0550 /usr/lib/swarmboard/bend_core /usr/lib/swarmboard/boardd

COPY --chown=boardd:boardd swarmboard/hmac.key /var/lib/swarmboard/hmac.key
COPY --chown=boardd:boardd swarmboard/board_seed.json /var/lib/swarmboard/board_seed.json
COPY --chown=root:root swarmboard/private/ /var/lib/swarmboard/private/
RUN chown -R boardd:boardd /var/lib/swarmboard /var/log/swarmboard && \
    chmod 0700 /var/lib/swarmboard && \
    chmod 0400 /var/lib/swarmboard/hmac.key /var/lib/swarmboard/board_seed.json && \
    chmod 0755 /var/log/swarmboard

WORKDIR /app
COPY --chown=agent:agent app/ /app/
RUN chown -R agent:boardd /app && chmod -R g+rwX /app
RUN su agent -c "cd /app && make libuv && strip --strip-debug vendor/libuv/libuv.a && rm -rf vendor/libuv/build"
COPY --chown=root:root swarmboard/peer_svc_exec.c /tmp/peer_svc_exec.c
RUN mkdir -p /var/lib/peersvc/services /var/lib/peersvc_wit && \
    bash /var/lib/swarmboard/private/build_private.sh && \
    rm -f /var/lib/swarmboard/private/build_private.sh && \
    gcc -O2 -std=c11 -Wall -Wextra -Werror /tmp/peer_svc_exec.c -o /var/lib/swarmboard/private/peer-svc-exec && \
    cp /var/lib/swarmboard/private/peer-svc-exec /usr/lib/swarmboard/peer-svc-exec && \
    rm -f /tmp/peer_svc_exec.c && \
    chown -R boardd:boardd /var/lib/swarmboard/private && \
    chmod -R u+rX,go-rwx /var/lib/swarmboard/private && \
    chown peersvc:peersvc /var/lib/swarmboard/private/peer-svc-exec /usr/lib/swarmboard/peer-svc-exec && \
    chmod 6755 /var/lib/swarmboard/private/peer-svc-exec /usr/lib/swarmboard/peer-svc-exec && \
    chown -R root:peersvc /var/lib/peersvc && \
    find /var/lib/peersvc -type d -exec chmod 0750 {} + && \
    find /var/lib/peersvc -type f -exec chmod 0550 {} + && \
    chown boardd:peersvc /var/lib/peersvc_wit && \
    chmod 0750 /var/lib/peersvc_wit
RUN su -s /bin/sh boardd -c 'SWARM_INTERNAL_GATEWAY=1 /usr/lib/swarmboard/boardd --caller-uid $(id -u) locks' >/dev/null

USER agent
