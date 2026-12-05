# Disposable acceptance environment only; never mount a host home, bus or cgroup tree.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV container=docker
RUN apt-get update && apt-get install -y --no-install-recommends \
    systemd systemd-sysv dbus-user-session python3 ca-certificates coreutils util-linux strace \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 17321 --create-home --shell /bin/sh agmi-systemd-fixture \
    && chmod 0700 /home/agmi-systemd-fixture \
    && printf '%s\n' agmi-isolated-systemd-acceptance > /etc/agmi-systemd-fixture
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
