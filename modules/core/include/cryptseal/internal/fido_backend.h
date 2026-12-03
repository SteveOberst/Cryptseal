#pragma once

#include <cryptseal/internal/backend.h>
#include <string>

namespace cryptseal::fido {
Bytes devices();
NativeCapabilities probe(const std::string& path);
Bytes create(const std::string& path, View label, View pin, NativeCapabilities& capabilities);
void open(const std::string& path, View reference);
void evaluate(const std::string& path, View reference, View salt, View pin, Output key);
}
