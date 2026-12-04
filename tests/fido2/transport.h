#pragma once
#include <cstdint>

void authenticator_fault(const char* socket_path, std::uint8_t mode);
void authenticator_discover(const char* socket_path);
