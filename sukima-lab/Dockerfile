# Tools the lab runs inside each case's namespaces. Binaries built on hosts with a glibc newer
# than this image's do not run in it.
FROM ubuntu:26.04 AS lab
# libatomic1 is a dependency of the official Node.js build that pnpm installs.
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    iproute2 nftables procps curl ca-certificates dnsmasq-base ethtool tcpdump libatomic1 \
    && rm -rf /var/lib/apt/lists/*
# JavaScript runtimes and tools, all installed through pnpm.
ENV PNPM_HOME=/opt/pnpm
ENV PATH=$PNPM_HOME/bin:$PATH
RUN curl -fsSL https://get.pnpm.io/install.sh | env PNPM_VERSION=12.26.0 PNPM_NO_MODIFY_PATH=1 sh - \
    && pnpm runtime set node 26.14.0 -g
# The origin's model API mock.
RUN pnpm add -g @copilotkit/aimock@1.49.1
# The opt-in recovery scenario runs pi against the local mock. Pi's Google provider pulls in
# protobufjs, whose install script pi does not need.
RUN pnpm add -g --allow-build='!protobufjs' @earendil-works/pi-coding-agent@1.10.0

# Only built with --target vm.
FROM lab AS vm
RUN set -eu; case "$(dpkg --print-architecture)" in \
        arm64) qemu=qemu-system-arm ;; \
        amd64) qemu=qemu-system-x86 ;; \
        *) exit 1 ;; \
    esac; \
    apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        "$qemu" linux-image-virtual cpio kmod busybox-static zstd python3-minimal \
    && rm -rf /var/lib/apt/lists/*
COPY vm/ /opt/vm/
RUN sh /opt/vm/build.sh
ENTRYPOINT ["sh", "/opt/vm/entrypoint"]

FROM lab
