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
cp "$SRC/hpack_roundtrip_fuzz.cpp" ./fuzzers/hpack_roundtrip_fuzz.cpp
cat >> ./fuzzers/CMakeLists.txt <<'CMAKE_EOF'
proxygen_add_fuzzer(
  TARGET hpack_stateful_fuzz
  SOURCES hpack_stateful_fuzz.cpp
  DEPENDS proxygen_http_codec_compress_hpack
  INCLUDES ${CMAKE_SOURCE_DIR}
)
proxygen_add_fuzzer(
  TARGET hpack_roundtrip_fuzz
  SOURCES hpack_roundtrip_fuzz.cpp
  DEPENDS proxygen_http_codec_compress_hpack
  INCLUDES ${CMAKE_SOURCE_DIR}
)
CMAKE_EOF

# -t: skip unit tests. QmuxFramerTest fails to link (static libc++ vs folly exception tracer); fuzzers do not need it.
# The full build also tries to link the hq sample, which needs -lproxygencurl (not built here).
# The fuzzer does not depend on hq, so let the upstream build stop there and build only the fuzzer target.
./build.sh -m -t --no-install-dependencies --build-for-fuzzing || echo "upstream build exited early (hq sample link); building fuzzer target directly"
# Several CMake trees exist under _build (deps such as folly too); pick the one that knows the fuzzer target.
BUILD_DIR=""
for f in $(find _build -name CMakeCache.txt); do
  d=$(dirname "$f")
  if cmake --build "$d" --target help 2>/dev/null | grep -q hpack_roundtrip_fuzz; then BUILD_DIR="$d"; fi
done
if [ -z "$BUILD_DIR" ]; then echo "no CMake tree defines hpack_stateful_fuzz"; find _build -name CMakeCache.txt; exit 1; fi
echo "fuzzer build dir: $BUILD_DIR"
cmake --build "$BUILD_DIR" --target hpack_stateful_fuzz --target hpack_roundtrip_fuzz -j"$(nproc)"

find ./_build/proxygen/fuzzers -type f -executable -exec patchelf --set-rpath '$ORIGIN/lib' {} \;
find ./_build/proxygen/fuzzers -type f -executable -exec cp {} $OUT/ \;
