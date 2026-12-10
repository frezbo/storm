#!/bin/sh
set -eu

state_dir=/var/mnt/talos-clusterserver

for arg; do
	case "${arg}" in
		--state-dir=*) state_dir="${arg#--state-dir=}" ;;
	esac
done

# The state volume is mounted noexec, and the server always looks for CNI
# plugins in <state-dir>/cni/bin: point it at the plugins on the image rootfs.
mkdir -p "${state_dir}/cni"
rm -rf "${state_dir}/cni/bin"
ln -s /opt/cni/bin "${state_dir}/cni/bin"

exec /usr/local/bin/talosctl remote-provision-launch "$@"
