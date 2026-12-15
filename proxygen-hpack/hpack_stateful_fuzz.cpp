// Made by SLIME. libFuzzer harness for proxygen's HPACK decoder, multi-block
// and stateful: one input is a sequence of [len:2 bytes][block] records fed to
// the SAME HPACKDecoder, so dynamic-table state carries across blocks.
// Not in upstream proxygen (its fuzzers/ dir ships only the CMake helper).
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <folly/io/Cursor.h>
#include <folly/io/IOBuf.h>
#include <proxygen/lib/http/codec/compress/HPACKDecoder.h>
#include <proxygen/lib/http/codec/compress/HPACKStreamingCallback.h>

namespace {

struct NullCb : public proxygen::HPACK::StreamingCallback {
  uint64_t headers = 0;
  void onHeader(const proxygen::HPACKHeaderName&, const folly::fbstring&) override {
    ++headers;
  }
  void onHeadersComplete(proxygen::HTTPHeaderSize, bool) override {}
  void onDecodeError(proxygen::HPACK::DecodeError) override {}
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 3) return 0;
  // first byte: table size selector (small tables exercise eviction)
  uint32_t tableSize = (data[0] & 1) ? 64 : 4096;
  proxygen::HPACKDecoder decoder(tableSize);
  NullCb cb;
  size_t off = 1;
  while (off + 2 <= size) {
    uint32_t len = (static_cast<uint32_t>(data[off]) << 8) | data[off + 1];
    off += 2;
    if (len > size - off) len = static_cast<uint32_t>(size - off);
    if (len == 0) continue;
    auto buf = folly::IOBuf::copyBuffer(data + off, len);
    folly::io::Cursor cursor(buf.get());
    decoder.decodeStreaming(cursor, len, &cb);
    off += len;
  }
  return 0;
}
