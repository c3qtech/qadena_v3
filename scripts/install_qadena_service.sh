#!/bin/bash

set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
  echo "install_qadena_service.sh: Error: must be run with sudo." >&2
  exit 1
fi

if [ -z "${SUDO_USER:-}" ] || [ "${SUDO_USER}" = "root" ]; then
  echo "install_qadena_service.sh: Error: must be run via sudo from a non-root user (SUDO_USER is not set)." >&2
  exit 1
fi

DO_ENABLE=1
while [ $# -gt 0 ]; do
  case "$1" in
    --no-enable) DO_ENABLE=0; shift ;;
    -h|--help)
      echo "usage: sudo install_qadena_service.sh [--no-enable]" >&2
      echo "  Installs /etc/systemd/system/qadena.service and enables it for boot." >&2
      echo "  It does NOT start the node -- see the notes it prints." >&2
      echo "  --no-enable  install (or refresh) the unit file only, leave boot behaviour alone." >&2
      exit 0 ;;
    *) echo "install_qadena_service.sh: unknown argument '$1' -- try --help" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SKEL_FILE="${SCRIPT_DIR}/qadena.service-skel"

if [ ! -f "${SKEL_FILE}" ]; then
  echo "install_qadena_service.sh: Error: missing ${SKEL_FILE}" >&2
  exit 1
fi

USERNAME="${SUDO_USER}"

if ! id "${USERNAME}" >/dev/null 2>&1; then
  echo "install_qadena_service.sh: Error: user '${USERNAME}' not found" >&2
  exit 1
fi

SYSTEMD_DIR="/etc/systemd/system"
SERVICE_NAME="qadena.service"
DEST_FILE="${SYSTEMD_DIR}/${SERVICE_NAME}"

TMP_FILE="$(mktemp)"
trap 'rm -f "${TMP_FILE}"' EXIT

sed "s#<username>#${USERNAME}#g" "${SKEL_FILE}" > "${TMP_FILE}"
install -m 0644 "${TMP_FILE}" "${DEST_FILE}"

# The node home as the INSTALLED UNIT spells it, not as this script guesses it: read back the
# WorkingDirectory we just wrote, so every path printed below is the one systemd will actually use.
# It also has to be absolute -- these commands are run under sudo, where ~ is root's home, not yours.
NODE_HOME="$(sed -n 's#^WorkingDirectory=##p' "${DEST_FILE}" | head -1)"

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  echo "install_qadena_service.sh: Installed ${DEST_FILE} and reloaded systemd." >&2

  # ENABLE, BUT NEVER --now.  `enable` only writes the multi-user.target.wants symlink: it starts
  # nothing, so it cannot collide with a node already running by hand and cannot start a node whose
  # home or keys do not exist yet.  Every hazard in starting belongs to `--now`, which is why that
  # half stays a deliberate step below.
  #
  # `|| true` because set -e is on: a systemctl that refuses (a container, a masked unit) must not
  # abort a script that has already installed the file.
  if [ "${DO_ENABLE}" -eq 1 ]; then
    if systemctl enable "${SERVICE_NAME}" 2>&1 | sed "s/^/install_qadena_service.sh: /" >&2; then :; fi
    echo "install_qadena_service.sh: enabled for boot: $(systemctl is-enabled "${SERVICE_NAME}" 2>&1)" >&2
    echo "install_qadena_service.sh: NOT started -- nothing is running that was not running before." >&2
    # The one consequence of enabling that bites later rather than now: the first boot after this
    # starts the node under systemd, where the one-time registration prompt has nobody to answer it.
    if [ ! -f "${NODE_HOME}/.enclave-registered" ]; then
      echo "install_qadena_service.sh:" >&2
      echo "install_qadena_service.sh: WARNING: ${NODE_HOME}/.enclave-registered is absent, so this node" >&2
      echo "install_qadena_service.sh: may still owe its one-time enclave registration.  That needs the" >&2
      echo "install_qadena_service.sh: keyring passphrase on qadenad's own stdin, which systemd cannot" >&2
      echo "install_qadena_service.sh: supply -- a node started that way runs, serves RPC and looks" >&2
      echo "install_qadena_service.sh: healthy with an UNREGISTERED enclave.  Start it once through" >&2
      echo "install_qadena_service.sh: ${NODE_HOME}/scripts/run.sh in a terminal first." >&2
    fi
  else
    echo "install_qadena_service.sh: --no-enable: boot behaviour left alone ($(systemctl is-enabled "${SERVICE_NAME}" 2>&1))." >&2
    echo "install_qadena_service.sh: To enable later: sudo systemctl enable ${SERVICE_NAME}" >&2
  fi
  echo "install_qadena_service.sh:" >&2
  # STOP FIRST, and this is not politeness.  `enable --now` starts a node immediately, so a node
  # already started by hand becomes a SECOND one on the same home: the p2p/RPC ports clash, and on a
  # validator a second signer runs against the same consensus key.
  echo "install_qadena_service.sh: TO START IT NOW:" >&2
  echo "install_qadena_service.sh: 1. stop any node you started by hand:" >&2
  echo "install_qadena_service.sh:      ${NODE_HOME}/scripts/stop_qadena.sh" >&2
  echo "install_qadena_service.sh:      pgrep -x qadenad          # must print nothing before step 2" >&2
  echo "install_qadena_service.sh: 2. hand it to systemd:" >&2
  echo "install_qadena_service.sh:      sudo systemctl start ${SERVICE_NAME}" >&2
  echo "install_qadena_service.sh:      systemctl status ${SERVICE_NAME}" >&2
  echo "install_qadena_service.sh:" >&2
  # WHAT `enable` ACTUALLY BUYS, stated narrowly because it is easy to oversell: starting at boot.
  # Nothing else here needs it -- the unit FILE alone is what qadena_systemd_managed() tests, so
  # start_qadena.sh already hands off to systemctl and the node is supervised either way.
  echo "install_qadena_service.sh: ${NODE_HOME}/scripts/start_qadena.sh stays safe to use from here on --" >&2
  echo "install_qadena_service.sh: it sees this unit file and runs 'systemctl start qadena' rather than a" >&2
  echo "install_qadena_service.sh: second node beside it." >&2
else
  echo "install_qadena_service.sh: Installed ${DEST_FILE}. (systemctl not found; skipping daemon-reload)" >&2
fi
