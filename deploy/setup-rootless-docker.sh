#!/usr/bin/env bash
# Sets up rootless Docker for a dedicated, unprivileged user, so that neither
# the Docker daemon nor the app runs as root on the host.
#
# For Ubuntu 24.04 or Debian 12 and newer, with Docker's apt repository already
# configured: https://docs.docker.com/engine/install/ubuntu/
#
#   sudo ./deploy/setup-rootless-docker.sh [username]
set -euo pipefail

user=${1:-pwshare}

die() { echo "error: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run this as root"
[[ $(stat -fc %T /sys/fs/cgroup) == cgroup2fs ]] ||
  die "cgroup v2 is required, otherwise rootless Docker silently ignores CPU and memory limits"

apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin \
  docker-compose-plugin docker-ce-rootless-extras uidmap dbus-user-session slirp4netns

# No password is set, so nobody can log in as this user with one.
id "$user" &>/dev/null || useradd --create-home --shell /bin/bash "$user"
passwd --lock "$user" >/dev/null
home=$(getent passwd "$user" | cut -d: -f6)
chmod 700 "$home"
{ grep -q "^$user:" /etc/subuid && grep -q "^$user:" /etc/subgid; } ||
  die "no subordinate id range for $user: add one to /etc/subuid and /etc/subgid"

# By default only memory and pids limits are delegated to unprivileged users.
install -d -m 755 /etc/systemd/system/user@.service.d
printf '[Service]\nDelegate=cpu cpuset io memory pids\n' \
  >/etc/systemd/system/user@.service.d/delegate.conf
systemctl daemon-reload

# Keep the user's daemon running without a login session, and start it at boot.
loginctl enable-linger "$user"
uid=$(id -u "$user")
systemctl start "user@$uid.service"

as_user() {
  runuser -u "$user" -- env HOME="$home" XDG_RUNTIME_DIR="/run/user/$uid" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" "$@"
}
cd / # the new user may not be able to read the current directory
as_user dockerd-rootless-setuptool.sh install
as_user systemctl --user enable --now docker.service

controllers=$(cat "/sys/fs/cgroup/user.slice/user-$uid.slice/user@$uid.service/cgroup.controllers")
[[ " $controllers " == *" cpu "* ]] ||
  echo "warning: CPU limits are not delegated yet. Reboot once before deploying." >&2

cat <<EOF

Rootless Docker is ready for user "$user". Deploy as that user:

  sudo -iu $user
  export DOCKER_HOST=unix:///run/user/$uid/docker.sock
  # copy or clone this project into the home directory, then:
  cd password-share && cp .env.example .env && docker compose up -d --build

If this host does not need the root Docker daemon for anything else, turn it
off:  sudo systemctl disable --now docker.service docker.socket
EOF
