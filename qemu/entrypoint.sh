#!/usr/bin/env bash
set -euo pipefail
umask 077
cd /state
source /src/qemu/guest-image.env
if [[ ! -s guest.qcow2 ]]; then
    curl -fL --retry 3 --connect-timeout 30 --max-time 1200 "$CPS_IMAGE_URL" -o base.qcow2.part
    printf '%s  %s\n' "$CPS_IMAGE_SHA512" base.qcow2.part | sha512sum --check
    qemu-img resize base.qcow2.part 16G
    mv base.qcow2.part guest.qcow2
fi
if [[ ! -s access_ed25519 ]]; then ssh-keygen -q -N '' -t ed25519 -f access_ed25519; fi
if [[ ! -s host_ed25519 ]]; then ssh-keygen -q -N '' -t ed25519 -f host_ed25519; fi
if [[ ! -s seed.img ]]; then
    public_key=$(<access_ed25519.pub)
    cat > user-data <<SEED
#cloud-config
users:
  - name: cpsvm
    groups: [sudo]
    shell: /bin/bash
    lock_passwd: true
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    ssh_authorized_keys:
      - $public_key
ssh_pwauth: false
disable_root: true
ssh_deletekeys: true
ssh_keys:
  ed25519_private: |
$(sed 's/^/    /' host_ed25519)
  ed25519_public: $(<host_ed25519.pub)
SEED
    printf 'instance-id: cps-qemu-v1\nlocal-hostname: cps-qemu\n' > meta-data
    cloud-localds seed.img.tmp user-data meta-data
    mv seed.img.tmp seed.img
    rm -f user-data meta-data
fi
printf '[127.0.0.1]:2222 %s\n' "$(cut -d' ' -f1-2 host_ed25519.pub)" > guest-known-hosts
if [[ ! -s UEFI-vars.fd ]]; then cp /usr/share/AAVMF/AAVMF_VARS.fd UEFI-vars.fd; fi
rm -f qmp.sock
qemu-system-aarch64 -machine virt,gic-version=3 -cpu cortex-a72 -accel tcg,thread=multi \
    -smp "${CPS_VM_CPUS:-4}" -m "${CPS_VM_RAM:-4096}" -display none -serial mon:stdio \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/AAVMF/AAVMF_CODE.fd \
    -drive if=pflash,format=raw,file=UEFI-vars.fd \
    -drive if=none,file=guest.qcow2,id=system,format=qcow2 \
    -device virtio-blk-pci,drive=system \
    -drive if=none,file=seed.img,id=seed,format=raw,readonly=on \
    -device virtio-blk-pci,drive=seed \
    -netdev user,id=network,hostfwd=tcp:0.0.0.0:2222-:22 \
    -device virtio-net-pci,netdev=network,romfile= \
    -device qemu-xhci,id=xhci \
    -device pcie-root-port,id=cpshotplug,slot=1,chassis=1 \
    -qmp unix:/state/qmp.sock,server=on,wait=off &
vm=$!
tunnel=
cleanup() {
    if [[ -n $tunnel ]]; then kill "$tunnel" 2>/dev/null || true; fi
    if kill -0 "$vm" 2>/dev/null; then
        python3 /src/qemu/qmp.py poweroff || true
        for _ in {1..30}; do kill -0 "$vm" 2>/dev/null || break; sleep 1; done
        kill "$vm" 2>/dev/null || true
        wait "$vm" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
guest=/src/qemu/ssh-guest.sh
deadline=$((SECONDS + 900))
until "$guest" -- true >/dev/null 2>&1; do
    kill -0 "$vm"
    if (( SECONDS >= deadline )); then echo 'Guest SSH timed out' >&2; exit 1; fi
    sleep 5
done
"$guest" -- 'timeout 600 cloud-init status --wait'
src_hash=$(tar -C /src -cf - include kernel userspace shared profiles policies deploy qemu/provision.sh frontend/dist | sha256sum | cut -d' ' -f1)
guest_hash=$("$guest" -- 'cat ~/cps-project/source.sha256 2>/dev/null || true')
if [[ $guest_hash != "$src_hash" ]] || ! "$guest" -- 'systemctl is-active --quiet cps-monitor.service'; then
    "$guest" -- 'mkdir -p ~/cps-project'
    tar -C /src -cf - include kernel userspace shared profiles policies deploy qemu/provision.sh frontend/dist |
        "$guest" -- 'tar -C ~/cps-project -xf -'
    "$guest" -- 'cd ~/cps-project && timeout 2700 bash qemu/provision.sh'
    printf '%s\n' "$src_hash" | "$guest" -- 'cat > ~/cps-project/source.sha256'
fi
"$guest" -T -N -o ExitOnForwardFailure=yes -L 0.0.0.0:8080:127.0.0.1:8080 &
tunnel=$!
deadline=$((SECONDS + 60))
until curl --fail --silent http://127.0.0.1:8080/api/health; do
    kill -0 "$tunnel"
    if (( SECONDS >= deadline )); then echo 'Guest API timed out' >&2; exit 1; fi
    sleep 2
done
echo 'CPS guest ready'
wait -n "$vm" "$tunnel"
