#include "nfqueue/nft.h"

#include <nftables/libnftables.h>

#include <string>

#include "util/str.h"

namespace kestrel::nfq {

namespace {

std::string take_buffer(const char* buffer) {
  return buffer == nullptr ? std::string() : std::string(buffer);
}

}  // namespace

Result<std::string> nft_run(std::string_view commands, bool dry_run) {
  struct nft_ctx* context = nft_ctx_new(NFT_CTX_DEFAULT);
  if (context == nullptr) {
    return fail(Err::nft, "nftables: cannot allocate a context");
  }
  nft_ctx_set_dry_run(context, dry_run);
  if (nft_ctx_buffer_output(context) != 0 || nft_ctx_buffer_error(context) != 0) {
    nft_ctx_free(context);
    return fail(Err::nft, "nftables: cannot buffer command output");
  }

  const std::string script(commands);
  const int rc = nft_run_cmd_from_buffer(context, script.c_str());

  std::string output = take_buffer(nft_ctx_get_output_buffer(context));
  std::string error = take_buffer(nft_ctx_get_error_buffer(context));
  nft_ctx_free(context);

  if (rc != 0) {
    std::string message(str::trim(error));
    if (message.empty()) {
      message = "command failed with status " + str::from_u64(static_cast<std::uint64_t>(rc));
    }
    return fail(Err::nft, "nftables: " + message);
  }
  return output;
}

}  // namespace kestrel::nfq
