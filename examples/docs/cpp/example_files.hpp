#pragma once
#include "../terminal_pin.h"
#include <array>
#include <cryptseal/cryptseal.hpp>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
namespace files {
inline cryptseal::ByteBuffer read(const char *path) {
    const auto size = std::filesystem::file_size(path);
    if (size > 1024 * 1024)
        throw std::runtime_error("Sample file > 1 MiB");
    std::ifstream input(path, std::ios::binary);
    cryptseal::ByteBuffer result(static_cast<size_t>(size));
    if (!input.read(reinterpret_cast<char *>(result.data()),
                    static_cast<std::streamsize>(size)))
        throw std::runtime_error("Cannot read sample file");
    return result;
}
inline void absent(const char *path) {
    if (std::filesystem::exists(path))
        throw std::runtime_error("File exists");
}
inline void save(const char *path, cryptseal::ByteView data) {
    auto *file = std::fopen(path, "wbx");
    if (!file)
        throw std::runtime_error("Cannot create sample file");
    const bool failed =
        std::fwrite(data.data(), 1, data.size(), file) != data.size();
    if (std::fclose(file) || failed)
        throw std::runtime_error("Cannot save file");
}
inline cryptseal::ByteBuffer bytes(std::string_view text) {
    return {text.begin(), text.end()};
}
inline cryptseal::ByteBuffer pin() {
    std::array<uint8_t, CS_MAX_PIN + 3> buffer{};
    read_pin(buffer.data(), buffer.size());
    auto result = bytes(reinterpret_cast<const char *>(buffer.data()));
    volatile uint8_t *data = buffer.data();
    for (size_t i = 0; i < buffer.size(); ++i)
        data[i] = 0;
    return result;
}
} // namespace files
