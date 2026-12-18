#!/bin/sh
# Prepare a diskless guest. All downloads happen at image build time.
set -eu
cd /opt/vm
# Ubuntu may ship a unified kernel image. QEMU needs its .linux
# section, decompressed for arm64 EFI zboot (Linux efi-zboot.h).
python3 - <<'PY'
from pathlib import Path
import struct
import subprocess

image = Path('/boot/vmlinuz').read_bytes()
section = image.find(b'.linux\0\0')
if section >= 0 and image[0x202:0x206] != b'HdrS':
    size, offset = struct.unpack_from('<II', image, section + 16)
    image = image[offset:offset+size]
if image.startswith(b'MZ\0\0zimg'):
    offset, size = struct.unpack_from('<II', image, 8)
    image = subprocess.check_output(['zstd', '-dq'], input=image[offset:offset+size])
if image[0x38:0x3c] != b'ARM\x64' and image[0x202:0x206] != b'HdrS':
    raise SystemExit('unsupported kernel image')
Path('kernel').write_bytes(image)
PY

mkdir -p root/applets root/bin root/dev root/etc root/proc root/run root/sys root/tmp root/lab
cp /bin/busybox root/bin/
cp init root/init
chmod +x root/init
# Include modules for 9p, the NIC models and the matrix's queue and packet filters.
version=$(ls /lib/modules)
for driver in virtio_pci virtio_net igb e1000e 9pnet_virtio 9p xsk_diag nf_tables sch_netem sch_ingress cls_u32 act_gact; do
    modprobe --show-depends -S "$version" "$driver" >> modules
done
awk '/^insmod/ && !seen[$2]++ {print $2}' modules | while read -r module; do
    name=/$(basename "$module" .zst)
    zstd -dqfc "$module" > "root$name"
    echo "insmod $name" >> root/modules
done
# Use the same shell as the netns backend. BusyBox sh prefers its built-in
# ip and tc applets even when iproute2 comes first in PATH.
for tool in sh ip curl ethtool nft tc ss; do
    cp "$(command -v "$tool")" root/bin/
    ldd "root/bin/$tool" >> libs
done
awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' libs | sort -u | xargs cp -L --parents -t root
cp -L --parents /lib/*/libgcc_s.so.1 root
echo '127.0.0.1 localhost' > root/etc/hosts
echo 'nameserver 192.0.2.1' > root/etc/resolv.conf
(cd root && find . | cpio -o -H newc) > initramfs
rm -r root
