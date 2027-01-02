#ifndef GPU_KERNEL_SOURCE_HPP
#define GPU_KERNEL_SOURCE_HPP

#include <string>

#include "gpu_backend.hpp"

// Source for the driver compiler: configuration macros (FPR_SHA256, the
// compiled pattern as FPR_MATCH) followed by ENTRY with its
// #include "gpu_search_core.h" replaced by that file. Used by the OpenCL
// and Metal backends.
std::string assemble_kernel_source(const std::string &entry, const std::string &patterns,
                                   FingerprintKind kind);

#endif
