# The image builder: pinned Debian tools that turn a root file system into the scro VM's raw disk image
# (image/build.sh). The root file system comes from this repo's own proxy and gate images (image/build-image.sh).
FROM debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

ENV DEBIAN_FRONTEND=noninteractive
ENV SOURCE_DATE_EPOCH=0

RUN apt-get update && apt-get install -y --no-install-recommends \
    grub-efi-amd64-bin=2.06-13+deb12u2 \
    grub-common=2.06-13+deb12u2 \
    syslinux=3:6.04~git20190206.bf6db5b4+dfsg1-3+b1 \
    syslinux-common=3:6.04~git20190206.bf6db5b4+dfsg1-3 \
    busybox-static=1:1.35.0-4+deb12u1+b1 \
    dosfstools=4.2-1 \
    mtools=4.0.33-1+really4.0.32-1 \
    gdisk=1.0.9-2.1 \
    fdisk=2.38.1-5+deb12u4 \
    squashfs-tools=1:4.5.1-1 \
    cryptsetup-bin=2:2.6.1-4~deb12u2 \
    cpio=2.13+dfsg-7.1 \
    gzip=1.12-1 \
    kmod=30+20221128-1 \
    e2fsprogs=1.47.0-2+b2 \
    systemd-boot-efi=252.39-1~deb12u2 \
    sbsigntool=0.9.4-3.1 \
    faketime=0.9.10-2.1 \
    binutils=2.40-2 \
    tpm2-tools=5.4-1 \
    libtss2-tcti-device0=3.2.1-3 \
 && echo 'deb http://deb.debian.org/debian bookworm-backports main' > /etc/apt/sources.list.d/backports.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends -t bookworm-backports \
    linux-image-6.12.95+deb12-cloud-amd64=6.12.95-1~bpo12+1 \
 && rm -f /etc/apt/sources.list.d/backports.list \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY build.sh initrd/init /build/
COPY rootfs /build/rootfs-overlay
ENTRYPOINT ["/build/build.sh"]
