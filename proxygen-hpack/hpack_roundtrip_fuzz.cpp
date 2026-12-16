// Made by SLIME. libFuzzer harness: HPACK encode->decode round trip, stateful.
// One HPACKEncoder and one HPACKDecoder live across the whole input, so the
// encoder's dynamic table and the decoder's must stay in step. The decoder
// path alone (hpack_stateful_fuzz) never reaches HPACKContext lookups or
// Huffman encoding; this harness does.
// Input: byte0 = flags (bit0 huffman, bit1 small table). Then records:
//   [nHeaders:1] then per header [nameLen:1][valLen:1][name][value].
// Each record is one header block. Mismatch between encoded and decoded
// headers aborts, so a logic bug shows up as a crash, not only memory errors.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include <folly/io/Cursor.h>
#include <folly/io/IOBuf.h>
#include <folly/io/IOBufQueue.h>
#include <proxygen/lib/http/codec/compress/HPACKDecoder.h>
#include <proxygen/lib/http/codec/compress/HPACKEncoder.h>
#include <proxygen/lib/http/codec/compress/HPACKHeader.h>
#include <proxygen/lib/http/codec/compress/HPACKStreamingCallback.h>

namespace {

struct Collect : public proxygen::HPACK::StreamingCallback {
  std::vector<std::pair<std::string, std::string>> got;
  void onHeader(const proxygen::HPACKHeaderName& name,
                const folly::fbstring& value) override {
    got.emplace_back(name.get(), std::string(value.data(), value.size()));
  }
  void onHeadersComplete(proxygen::HTTPHeaderSize, bool) override {}
  void onDecodeError(proxygen::HPACK::DecodeError) override { std::abort(); }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;
  bool huffman = data[0] & 1;
  uint32_t tableSize = (data[0] & 2) ? 128 : 4096;
  proxygen::HPACKEncoder encoder(huffman, tableSize);
  proxygen::HPACKDecoder decoder(tableSize);
  size_t off = 1;
  while (off < size) {
    uint8_t nh = data[off++] & 0x0f;
    if (nh == 0) continue;
    std::vector<proxygen::HPACKHeader> headers;
    std::vector<std::pair<std::string, std::string>> want;
    for (uint8_t i = 0; i < nh && off + 2 <= size; ++i) {
      size_t nl = data[off++];
      size_t vl = data[off++];
      if (off + nl + vl > size) break;
      std::string name(reinterpret_cast<const char*>(data + off), nl);
      off += nl;
      std::string value(reinterpret_cast<const char*>(data + off), vl);
      off += vl;
      // names must be non-empty lowercase tokens for a valid HTTP/2 header
      if (name.empty()) continue;
      for (auto& c : name) if (c >= 'A' && c <= 'Z') c = c - 'A' + 'a';
      headers.emplace_back(proxygen::HPACKHeaderName(name), std::string_view(value));
      want.emplace_back(name, value);
    }
    if (headers.empty()) continue;
    auto buf = encoder.encode(headers);
    folly::io::Cursor cursor(buf.get());
    Collect cb;
    decoder.decodeStreaming(cursor, buf->computeChainDataLength(), &cb);
    if (cb.got != want) std::abort();
  }
  return 0;
}
