#!/usr/bin/env bash
# Wulfwall — disposable SSH lab for the remote transport tests.
#
# Builds the image, starts the container on 127.0.0.1:2222 and waits until sshd
# answers. Nothing is published outside the loopback interface, and the container is
# removed when it is stopped.
#
# Usage:
#   lab.sh up             start, then print the host key fingerprint
#   lab.sh down           stop and remove
#   lab.sh exec <cmd...>  run a command inside the container
#   lab.sh ssh            print the connection coordinates
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
image="wulfwall-lab:latest"
container="wulfwall-lab"
port="${WULFWALL_LAB_PORT:-2222}"

docker_available() {
    command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1
}

# Wait for the listener with a plain TCP connect. ssh-keyscan would work too, but
# OpenSSH 9.8+ penalises sources that connect without authenticating
# (PerSourcePenalties), so a test harness that scans for readiness gets itself
# dropped. The host key is read from inside the container instead.
wait_for_ssh() {
    for _ in $(seq 1 60); do
        if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
            exec 3<&- 2>/dev/null
            return 0
        fi
        sleep 1
    done
    return 1
}

case "${1:-up}" in
up)
    docker_available || { echo "docker is not available" >&2; exit 77; }
    docker build -q -t "$image" "$here" >/dev/null || { echo "image build failed" >&2; exit 1; }
    docker rm -f "$container" >/dev/null 2>&1 || true
    # NET_ADMIN lets the container manage *its own* firewall, which is the point of the
    # lab. It cannot reach the host: a container has its own network namespace.
    docker run -d --name "$container" --cap-add=NET_ADMIN --cap-add=NET_RAW \
        -p "127.0.0.1:${port}:22" "$image" >/dev/null || exit 1
    if ! wait_for_ssh; then
        echo "sshd did not come up" >&2
        docker logs "$container" >&2 || true
        exit 1
    fi
    echo "lab ready on 127.0.0.1:${port} (user lab, password labpass)"
    docker exec "$container" ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null \
        | awk '{print "host key: "$2" ("$4")"}'
    ;;
down)
    docker rm -f "$container" >/dev/null 2>&1 || true
    echo "lab stopped"
    ;;
exec)
    shift
    exec docker exec "$container" "$@"
    ;;
ssh)
    echo "ssh -p ${port} lab@127.0.0.1   # password: labpass"
    ;;
*)
    echo "usage: lab.sh up|down|exec|ssh" >&2
    exit 64
    ;;
esac