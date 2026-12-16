# Copyright 2019 Google Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################

FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04

# Install packages we need to build dependencies
RUN apt-get update && \
    apt-get install -y \
    make \
    autoconf \
    automake \
    libtool \
    sudo \
    wget \
    gcc \
    g++ \
    python3 \
    cmake \
    ninja-build

# Boost 1.70 from source fails under clang 22 (boost/move nothrow traits); use the distro boost instead.
RUN apt-get install -y libboost-all-dev

# Build gflags/glog/gtest from source so we use libc++ and avoid incompatibilities with the std::string ABI breaking changes
RUN sudo apt-get purge -y libgflags-dev || true

RUN wget https://github.com/gflags/gflags/archive/v2.2.2.tar.gz && \
    tar xzf v2.2.2.tar.gz && \
    cd gflags-2.2.2 && \
    mkdir build && \
    cd build && \
    export CC=clang && \
    export CXX=clang++ && \
    export CXXFLAGS="-stdlib=libc++" && \
    cmake -DCMAKE_POSITION_INDEPENDENT_CODE=ON .. && \
    make -j$(nproc) && \
    sudo make install && \
    cd ../../ && \
    rm -rf gflags-2.2.2

RUN wget https://github.com/google/glog/archive/v0.4.0.tar.gz && \
    tar xzf v0.4.0.tar.gz && \
    cd glog-0.4.0 && \
    export CC=clang && \
    export CXX=clang++ && \
    export CXXFLAGS="-stdlib=libc++" && \
    mkdir build && \
    cd build && \
    cmake -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_VERBOSE_MAKEFILE=ON .. && \
    make -j$(nproc) && \
    sudo make install && \
    cd ../.. && \
    rm -rf glog-0.4.0

RUN wget https://github.com/google/googletest/archive/release-1.8.1.tar.gz && \
    tar xzf release-1.8.1.tar.gz && \
    cd googletest-release-1.8.1 && \
    export CC=clang && \
    export CXX=clang++ && \
    export CXXFLAGS="-stdlib=libc++" && \
    mkdir build && \
    cd build && \
    cmake -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_VERBOSE_MAKEFILE=ON .. && \
    make -j$(nproc) && \
    sudo make install && \
    cd ../.. && \
    rm -rf googletest-release-1.8.1

# Build and install zstd from source so we have it available for proxygen
RUN wget https://github.com/facebook/zstd/releases/download/v1.4.2/zstd-1.4.2.tar.gz && \
    tar xzf zstd-1.4.2.tar.gz && \
    cd zstd-1.4.2 && \
    export CC=clang && \
    export CXX=clang++ && \
    export CXXFLAGS="-stdlib=libc++" && \
    sudo make -j$(nproc) install && \
    cd .. && \
    rm -rf zstd-1.4.2

# Get double conversion
RUN git clone --single-branch https://github.com/google/double-conversion.git double-conversion && \
    cd double-conversion/double-conversion && \
    cmake -GNinja ../ && \
    ninja && \
    ninja install

# fmt 6.0.0 fails under clang 22 libc++ in every std mode tried (char8_t); use the distro fmt.
RUN apt-get install -y libfmt-dev

# Build and install `gperf` (>= 3.1)
RUN wget http://ftp.gnu.org/pub/gnu/gperf/gperf-3.1.tar.gz && \
    rm -rf gperf-3.1 | true && \
    tar xzvf gperf-3.1.tar.gz && \
    cd gperf-3.1 && \
    export CC=gcc && \
    export CXX=g++ && \
    export CXXFLAGS="" && \
    export CFLAGS_TMP="$CFLAGS" && \
    unset CFLAGS && \
    ./configure && \
    make -j1 V=s && \
    sudo make install && \
    export CFLAGS="$CFLAGS_TMP" && \
    unset CFLAGS_TMP && \
    cd .. && \
    rm -rf gperf-3.1

# Replicate `install-dependencies` from the proxygen `build.sh` script
RUN apt-get install -y \
    git \
    flex \
    bison \
    libkrb5-dev \
    libsasl2-dev \
    libnuma-dev \
    pkg-config \
    libssl-dev \
    libcap-dev \
    libevent-dev \
    libtool \
    libjemalloc-dev \
    unzip \
    libiberty-dev \
    liblzma-dev \
    zlib1g-dev \
    binutils-dev \
    libsodium-dev \
    libunwind8-dev \
    libc-ares-dev

# Install patchelf so we can fix path to libunwind
RUN apt-get install -y patchelf

# Upstream build uses USE_STATIC_DEPS_ON_UNIX, so FindCares needs libcares.a; Ubuntu ships only .so.
RUN git clone --depth 1 https://github.com/c-ares/c-ares.git /tmp/c-ares && \
    cmake -S /tmp/c-ares -B /tmp/c-ares/build -DCARES_STATIC=ON -DCARES_SHARED=OFF -DCARES_BUILD_TESTS=OFF -DCARES_BUILD_TOOLS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_INSTALL_PREFIX=/usr/local && \
    cmake --build /tmp/c-ares/build -j"$(nproc)" && \
    cmake --install /tmp/c-ares/build && ls -la /usr/local/lib/libcares* /usr/local/include/ares.h && rm -rf /tmp/c-ares

# Fetch source and copy over files
RUN git clone --depth 1 https://github.com/facebook/proxygen.git proxygen
WORKDIR proxygen
COPY build.sh $SRC/
COPY hpack_stateful_fuzz.cpp $SRC/
COPY hpack_roundtrip_fuzz.cpp $SRC/
