# Wulfwall remote-lab image.
#
# A disposable Ubuntu host that behaves like a real server: OpenSSH with password
# authentication, a non-root account in sudo, and the firewall tooling a managed node
# is expected to have. Nothing from the host is mounted, and the container has its own
# network namespace, so testing against it cannot touch the machine running the tests.
FROM ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        openssh-server sudo nftables iptables iproute2 procps wireguard-tools \
        coreutils util-linux findutils ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# An ordinary account with sudo, like an operator's server login. The password is a
# fixture, never a secret: this container only listens on 127.0.0.1 of the host.
RUN useradd --create-home --shell /bin/bash --groups sudo lab \
 && echo 'lab:labpass' | chpasswd

# Host keys are generated at build time, so a test run sees a stable identity and can
# compare it with what ssh-keyscan reports.
RUN ssh-keygen -A && mkdir -p /run/sshd

RUN printf '%s\n' \
    'PasswordAuthentication yes' \
    'PubkeyAuthentication yes' \
    'PermitRootLogin no' \
    'KbdInteractiveAuthentication no' \
    'UsePAM no' \
    'AllowAgentForwarding no' \
    'AllowTcpForwarding no' \
    'X11Forwarding no' \
    'PrintMotd no' \
    'MaxStartups 10:30:60' \
    > /etc/ssh/sshd_config.d/wulfwall-lab.conf

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
