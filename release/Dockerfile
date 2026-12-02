FROM ubuntu:24.04 AS build

RUN DEBIAN_FRONTEND=noninteractive apt-get update && apt-get install -y \
	libnet-dev \
	libnl-route-3-dev \
	gcc \
	bsdmainutils \
	build-essential \
	git-core \
	iptables \
	libaio-dev \
	libbsd-dev \
	libcap-dev \
	liblz4-dev \
	libnl-3-dev \
	libnl-3-dev \
	libprotobuf-c-dev \
	libprotobuf-dev \
	libselinux-dev \
	libpcre2-dev \
	iproute2 \
	kmod \
	pkg-config \
	protobuf-c-compiler \
	protobuf-compiler \
	python3-minimal \
	python3-protobuf \
	uuid-dev \
	python3-yaml

COPY . /work
WORKDIR /work
RUN make -j $(nproc) mrproper
RUN make -j $(nproc) criu cuda_plugin
# CLM dumps with --compress, and criu builds without LZ4, with only a note,
# when it cannot find liblz4: fail the release instead. compression.o is
# built only with CONFIG_LZ4 (criu/Makefile.crtools).
RUN test -f criu/compression.o || { echo "criu was built without LZ4 compression" >&2; exit 1; }

FROM scratch
COPY --from=build /work/criu/criu .
COPY --from=build /work/plugins/cuda/cuda_plugin.so .
