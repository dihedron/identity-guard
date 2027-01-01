FROM debian:13
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
	cloud-image-utils openssh-client qemu-efi-aarch64 qemu-system-arm qemu-utils >/dev/null
