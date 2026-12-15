#pragma once

#include "verify.hpp"

namespace kmipkit::verify::checks {

void run_connection(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report);
void run_messages(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report);
void run_operations(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report);
void run_objects(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report);
void run_algorithms(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report);
void run_attributes(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report);
void run_versions(const Options& opts, std::size_t cfg_idx, const Config& cfg, RunReport& report);

} // namespace kmipkit::verify::checks
