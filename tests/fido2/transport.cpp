#include "transport.h"

#include <fido.h>
#include <fido/err.h>
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>

namespace {
constexpr std::size_t max_message = 7609;
const char* discovery_path = nullptr;
struct Session {
    int socket = -1;
    ~Session() { if (socket >= 0) ::close(socket); }
};

bool transfer(const int socket, unsigned char* bytes, std::size_t size, const bool write,
              const int timeout = 5000) {
    while (size != 0) {
        pollfd event{socket, static_cast<short>(write ? POLLOUT : POLLIN), 0};
        if (::poll(&event, 1, timeout < 0 ? 5000 : std::min(timeout, 5000)) <= 0) return false;
        const auto count = write ? ::send(socket, bytes, size, MSG_NOSIGNAL) : ::recv(socket, bytes, size, 0);
        if (count <= 0) return false;
        bytes += count;
        size -= static_cast<std::size_t>(count);
    }
    return true;
}

void* open_socket(const char* const path) {
    if (path == nullptr) return nullptr;
    sockaddr_un address{};
    if (std::strlen(path) >= sizeof(address.sun_path)) return nullptr;
    address.sun_family = AF_UNIX;
    std::strcpy(address.sun_path, path);
    auto session = std::make_unique<Session>();
    session->socket = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (session->socket < 0 || ::connect(session->socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0)
        return nullptr;
    return session.release();
}

void close_socket(void* const handle) { delete static_cast<Session*>(handle); }
int unused_read(void*, unsigned char*, std::size_t, int) { return -1; }
int unused_write(void*, const unsigned char*, std::size_t) { return -1; }

int send_command(Session& session, const uint8_t command, const unsigned char* const bytes,
                 const std::size_t size) {
    if (size > max_message) return -1;
    std::array<unsigned char, 5> header{command};
    const auto length = htonl(static_cast<uint32_t>(size));
    std::memcpy(header.data() + 1, &length, sizeof(length));
    return transfer(session.socket, header.data(), header.size(), true) &&
        transfer(session.socket, const_cast<unsigned char*>(bytes), size, true) ? 0 : -1;
}

int receive_response(Session& session, unsigned char* const bytes, const std::size_t capacity,
                     const int timeout) {
    uint32_t length;
    if (!transfer(session.socket, reinterpret_cast<unsigned char*>(&length), sizeof(length), false, timeout)) return -1;
    const auto size = ntohl(length);
    if (size > max_message || size > capacity || size > static_cast<uint32_t>(std::numeric_limits<int>::max())) return -1;
    return transfer(session.socket, bytes, size, false, timeout) ? static_cast<int>(size) : -1;
}

int transmit(fido_dev_t* const device, const uint8_t command, const unsigned char* const bytes, const std::size_t size) {
    return send_command(*static_cast<Session*>(fido_dev_io_handle(device)), command, bytes, size);
}

int receive(fido_dev_t* const device, uint8_t, unsigned char* const bytes, const std::size_t size, const int timeout) {
    return receive_response(*static_cast<Session*>(fido_dev_io_handle(device)), bytes, size, timeout);
}
} // namespace

void authenticator_discover(const char* const path) { discovery_path = path; }

// Test-only device enumeration, at the same libfido2 boundary as transport I/O.
extern "C" int __wrap_fido_dev_info_manifest(fido_dev_info_t* const list,
                                              const size_t capacity,
                                              size_t* const count) {
    *count = 0;
    if (discovery_path == nullptr || capacity == 0) return FIDO_OK;
    const fido_dev_io_t io{open_socket, close_socket, unused_read, unused_write};
    const fido_dev_transport_t transport{receive, transmit};
    const auto status = fido_dev_info_set(list, 0, discovery_path,
                                         "Cryptseal test", "Virtual CTAP", &io, &transport);
    if (status == FIDO_OK) *count = 1;
    return status;
}

extern "C" fido_dev_t* __real_fido_dev_new();
extern "C" fido_dev_t* __wrap_fido_dev_new() {
    auto* const device = __real_fido_dev_new();
    if (device == nullptr) return nullptr;
    const fido_dev_io_t io{open_socket, close_socket, unused_read, unused_write};
    const fido_dev_transport_t transport{receive, transmit};
    if (fido_dev_set_io_functions(device, &io) != FIDO_OK ||
        fido_dev_set_transport_functions(device, &transport) != FIDO_OK) {
        auto* failed = device;
        fido_dev_free(&failed);
        return nullptr;
    }
    return device;
}

void authenticator_fault(const char* const path, const std::uint8_t mode) {
    const std::unique_ptr<Session> session(static_cast<Session*>(open_socket(path)));
    if (!session || send_command(*session, 0xf0, &mode, sizeof(mode)) != 0 ||
        receive_response(*session, nullptr, 0, 5000) != 0)
        throw std::runtime_error("Could not set test authenticator mode");
}
