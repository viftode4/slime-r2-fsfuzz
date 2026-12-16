#!/bin/bash -eu
# Made by SLIME. OSS-Fuzz build for proxygen plus SLIME's stateful HPACK harness.
# Upstream proxygen/fuzzers ships only CMake helpers and no harness sources, so
# the harness is added here, as a fuzzer target that links the HPACK codec.
echo "" > ./proxygen/httpclient/samples/CMakeLists.txt
echo "" > ./proxygen/httpserver/tests/CMakeLists.txt
echo "" > ./proxygen/lib/http/structuredheaders/test/CMakeLists.txt
echo "" > ./proxygen/httpserver/filters/tests/CMakeLists.txt
echo "" > ./proxygen/lib/http/session/test/CMakeLists.txt
echo "" > ./proxygen/lib/http/codec/compress/test/CMakeLists.txt
echo "" > ./proxygen/lib/services/test/CMakeLists.txt

# Upstream HEAD (15 Dec) no longer ships build/deps/github_hashes/facebook/wangle-rev.txt, which
# build.sh reads unconditionally. Pin the last wangle commit recorded for it (3e1659d era).
mkdir -p build/deps/github_hashes/facebook
[ -f build/deps/github_hashes/facebook/wangle-rev.txt ] || echo "Subproject commit 8b0d5eac61fdf597ee96ff41e8b359766d5814ec" > build/deps/github_hashes/facebook/wangle-rev.txt

cd proxygen

export LDFLAGS="-lunwind"
mkdir -p $OUT/lib
cp /usr/lib/x86_64-linux-gnu/libunwind.so.8 $OUT/lib/

cp "$SRC/hpack_stateful_fuzz.cpp" ./fuzzers/hpack_stateful_fuzz.cpp
cat >> ./fuzzers/CMakeLists.txt <<'CMAKE_EOF'
proxygen_add_fuzzer(
  TARGET hpack_stateful_fuzz
  SOURCES hpack_stateful_fuzz.cpp
  DEPENDS proxygen_http_codec_compress_hpack
  INCLUDES ${CMAKE_SOURCE_DIR}
)
CMAKE_EOF

# FindCares uses find_library(cares) and find_path(ares.h); make both explicit for CMake.
export CMAKE_LIBRARY_PATH=/usr/local/lib:/usr/lib/x86_64-linux-gnu
export CMAKE_INCLUDE_PATH=/usr/include
{ ls -la /usr/local/lib/libcares.so /usr/lib/x86_64-linux-gnu/libcares.so* /usr/include/ares.h; dpkg -L libc-ares-dev | grep -E 'so|ares.h'; } 2>&1 | sed 's/^/CARESDIAG: /' || true

./build.sh -m --no-install-dependencies --build-for-fuzzing

find ./_build/proxygen/fuzzers -type f -executable -exec patchelf --set-rpath '$ORIGIN/lib' {} \;
find ./_build/proxygen/fuzzers -type f -executable -exec cp {} $OUT/ \;
