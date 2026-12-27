#!/bin/bash
# Operating system updates on a systemd box, end to end in a container:
# the sandboxed mpvpn.service starts a planned update, the package manager
# runs outside the sandbox and survives, the result comes back, and the next
# window reboots. Needs docker and archive.ubuntu.com.
#   make build && tests/osupdate-systemd.sh [./mpvpn-pro]
set -u
BIN=$(readlink -f "${1:-./mpvpn-pro}"); SRC=$(cd "$(dirname "$0")/.." && pwd)
C=mpvpn-osu-$$; pass=0; fail=0
ok(){ if [ "$1" = 0 ]; then echo "PASS $2"; pass=$((pass+1)); else echo "FAIL $2"; fail=$((fail+1)); fi; }
in_c(){ docker exec "$C" bash -c "$1"; }
wait_for(){ for _ in $(seq "$1"); do in_c "$2" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
trap 'docker rm -f "$C" >/dev/null 2>&1' EXIT
docker build -q ${DOCKER_BUILD_ARGS:-} -t mpvpn-osu-test - >/dev/null <<'DF' || exit 1
FROM ubuntu:24.04
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends systemd systemd-sysv dbus iproute2 nftables procps ca-certificates >/dev/null
CMD ["/sbin/init"]
DF
docker run -d --name "$C" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp -v "$BIN:/opt/mpvpn-pro:ro" -v "$SRC/deploy:/opt/deploy:ro" mpvpn-osu-test >/dev/null || exit 1
wait_for 20 'systemctl is-system-running | grep -Eq "running|degraded"'
in_c 'MPVPN_RESOLVED=no /opt/deploy/install.sh /opt/mpvpn-pro' >/dev/null 2>&1; ok $? "install.sh"
in_c 'umask 077; cat > /etc/mpvpn/config.vault <<Y
tun: {name: mpvpn0, address: 10.99.0.1/24, mtu: 1420}
admin: {enabled: true, listen: "127.0.0.1:8443"}
uplinks:
  - name: test
    weight: 1
    local_ip: 10.77.0.2
    conf: |
      [Interface]
      PrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
      Address = 10.77.0.2/32
      [Peer]
      PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
      Endpoint = 192.0.2.1:51820
      AllowedIPs = 0.0.0.0/0
Y
systemctl start mpvpn'
wait_for 15 'journalctl -u mpvpn | grep -q "MPVPN running"'; ok $? "service runs"
in_c 'mpvpn-pro -os-update-plan "$(date -d "+1 min" "+%F %H:%M")"'; ok $? "one-off run planned from the shell"
before=$(in_c 'apt list --upgradable 2>/dev/null | grep -c upgradable')
wait_for 60 'grep -q "\"job\":\"install\".*\"finished\"" /run/mpvpn-osupdate.json'; ok $? "planned update ran"
in_c 'cat /run/mpvpn-osupdate.json' | grep -q '"error"'; [ $? = 1 ]; ok $? "no error"
after=$(in_c 'apt list --upgradable 2>/dev/null | grep -c upgradable')
echo "  waiting before: $before, after: $after"; [ "$after" -lt "$before" ]; ok $? "packages were upgraded"
in_c 'journalctl | grep -q "mpvpn-os-update-"'; ok $? "ran in a unit of its own"
wait_for 10 'grep -q "\"count\":" /etc/mpvpn/osupdate-last.json'; ok $? "result stored: $(in_c 'cat /etc/mpvpn/osupdate-last.json')"
in_c 'test ! -e /etc/mpvpn/osupdate-plan'; ok $? "plan used up"
in_c 'systemctl is-active -q mpvpn'; ok $? "MPVPN still runs"
# recurring window with reboot
in_c 'mpvpn-pro -config /etc/mpvpn/config.vault -set os_update=auto -set os_update_days=daily -set os_update_reboot=if-needed -set os_update_time=$(date -d "+1 min" +%H:%M)' ; ok $? "schedule set from the shell"
in_c 'touch /run/reboot-required'
stopped=1; for _ in $(seq 60); do [ "$(docker inspect -f '{{.State.Running}}' "$C")" = false ] && { stopped=0; break; }; sleep 2; done
ok $stopped "window rebooted the box"
[ $stopped = 0 ] || in_c 'journalctl -u mpvpn -n 20 --no-pager; cat /run/mpvpn-osupdate.json'
echo "RESULT: $pass passed, $fail failed"; [ $fail = 0 ]
