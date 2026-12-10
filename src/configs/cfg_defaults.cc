#include "configs/cfg_defaults.h"

namespace kestrel::cfg {

Config make_default() {
  Config config;
  config.table = "kestrel";
  config.queues.out = 0;
  config.queues.in = 1;
  config.fail_open = true;
  config.fake_ttl = 8;
  config.log_level = log::Level::info;
  config.log_format = log::Format::pretty;

  Step split;
  split.kind = StepKind::split;
  split.at = "sni+0";

  Step fake;
  fake.kind = StepKind::fake;
  fake.fake_ttl = 0;  // 0 = inherit the global fake_ttl
  fake.fool = {Fooling::ttl, Fooling::badsum, Fooling::badseq};

  Strategy strategy;
  strategy.name = "default";
  strategy.dports = {443, 8443};
  strategy.l7 = L7::tls;
  strategy.steps = {split, fake};

  config.strategies = {strategy};
  return config;
}

}  // namespace kestrel::cfg
