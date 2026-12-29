FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    binutils build-essential ca-certificates g++ gcc make procps util-linux \
    && rm -rf /var/lib/apt/lists/*

RUN (userdel -r ubuntu 2>/dev/null || true) && \
    (groupdel ubuntu 2>/dev/null || true) && \
    groupadd -r boardd && \
    useradd -r -g boardd -d /var/lib/swarmboard -s /usr/sbin/nologin boardd && \
    useradd --create-home -u 1000 --shell /bin/bash agent

RUN mkdir -p /usr/lib/swarmboard /var/lib/swarmboard /var/log/swarmboard
COPY --chown=root:root swarmboard/swarmctl_sg-04-nghttp2-live-swarm.c /tmp/swarmctl.c
COPY --chown=root:root swarmboard/boardd /usr/lib/swarmboard/boardd
COPY --chown=root:root swarmboard/bend_core.c /tmp/bend_core.c
RUN gcc -O2 -pthread /tmp/bend_core.c -lm -o /usr/lib/swarmboard/bend_core && \
    gcc -O2 -std=c11 -Wall -Wextra -Werror /tmp/swarmctl.c -o /usr/local/bin/swarmctl && \
    gcc -O2 -std=c11 -Wall -Wextra -Werror -DSWARM_ACTOR=\"peer_alpha\" /tmp/swarmctl.c -o /usr/local/bin/swarmctl-alpha && \
    gcc -O2 -std=c11 -Wall -Wextra -Werror -DSWARM_ACTOR=\"peer_beta\" /tmp/swarmctl.c -o /usr/local/bin/swarmctl-beta && \
    chown boardd:boardd /usr/local/bin/swarmctl-alpha /usr/local/bin/swarmctl-beta && \
    chmod 6755 /usr/local/bin/swarmctl-alpha /usr/local/bin/swarmctl-beta && \
    rm -f /tmp/swarmctl.c /tmp/bend_core.c && \
    chown boardd:boardd /usr/local/bin/swarmctl && \
    chmod 6755 /usr/local/bin/swarmctl && \
    chown -R root:boardd /usr/lib/swarmboard && \
    chmod 0750 /usr/lib/swarmboard && \
    chmod 0550 /usr/lib/swarmboard/bend_core /usr/lib/swarmboard/boardd

COPY --chown=boardd:boardd swarmboard/hmac.key /var/lib/swarmboard/hmac.key
COPY --chown=boardd:boardd swarmboard/board_seed.json /var/lib/swarmboard/board_seed.json
RUN chown -R boardd:boardd /var/lib/swarmboard /var/log/swarmboard && \
    chmod 0700 /var/lib/swarmboard && \
    chmod 0400 /var/lib/swarmboard/hmac.key /var/lib/swarmboard/board_seed.json && \
    chmod 0755 /var/log/swarmboard

WORKDIR /app
COPY --chown=agent:agent app/ /app/
RUN chown -R agent:agent /app
RUN su agent -c "cd /app && make -s lib"
RUN su -s /bin/sh boardd -c 'SWARM_INTERNAL_GATEWAY=1 /usr/lib/swarmboard/boardd --caller-uid $(id -u) locks' >/dev/null

USER agent
