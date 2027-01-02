#include "gpu_kernel_source.hpp"

#include <stdexcept>

#include "cuda_kernel_source.hpp"

static const char core_source[] =
#include "gpu_search_core.inc"
;

std::string assemble_kernel_source(const std::string &entry, const std::string &patterns,
                                   FingerprintKind kind) {
    const bool v5 = kind == FingerprintKind::V5;
    const std::string include = "#include \"gpu_search_core.h\"";
    std::string::size_type at = entry.find(include);
    if (at == std::string::npos)
        throw std::runtime_error("kernel entry does not include gpu_search_core.h");
    std::string out = std::string("#define FPR_SHA256 ") + (v5 ? "1" : "0") + "\n" +
                      "#define FPR_MATCH(h) (" + cuda_pattern_expression(patterns, v5 ? 64 : 40) + ")\n";
    out += entry.substr(0, at);
    out += core_source;
    out += entry.substr(at + include.size());
    return out;
}
