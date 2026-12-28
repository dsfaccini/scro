# The image builder: pinned Debian tools that turn a root file system into the scro VM's raw disk image
# (image/build.sh). The root file system comes from this repo's own proxy and gate images (image/build-image.sh).
FROM --platform=linux/amd64 debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

ENV DEBIAN_FRONTEND=noninteractive
ENV SOURCE_DATE_EPOCH=0

# Every package comes from one dated snapshot of Debian's archive, so a pinned version stays installable after the
# archive drops it. apt checks its signatures. The slim base holds no CA certificates for HTTPS, so they come from
# distroless.
COPY --from=gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 \
    /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ARG DEBIAN_SNAPSHOT=20261227T000000Z
RUN rm -f /etc/apt/sources.list /etc/apt/sources.list.d/* \
 && echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80-retries \
 && printf '%s\n' \
    'deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian/'"$DEBIAN_SNAPSHOT"'/ bookworm main' \
    'deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian/'"$DEBIAN_SNAPSHOT"'/ bookworm-updates main' \
    'deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian-security/'"$DEBIAN_SNAPSHOT"'/ bookworm-security main' \
    'deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://snapshot.debian.org/archive/debian/'"$DEBIAN_SNAPSHOT"'/ bookworm-backports main' \
    > /etc/apt/sources.list.d/snapshot.list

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
 && apt-get install -y --no-install-recommends -t bookworm-backports \
    linux-image-6.12.95+deb12-cloud-amd64=6.12.95-1~bpo12+1 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY build.sh initrd/init /build/
COPY rootfs /build/rootfs-overlay
ENTRYPOINT ["/build/build.sh"]
