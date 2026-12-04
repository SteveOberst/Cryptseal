#include <cryptseal/cryptseal.hpp>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <type_traits>
#include <utility>

#define CHECK(condition) do { if (!(condition)) { std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); std::abort(); } } while (false)

using namespace cryptseal;
static_assert(!std::is_copy_constructible_v<SecureKey>);
static_assert(!std::is_copy_constructible_v<SigningKey>);
static_assert(std::is_nothrow_move_constructible_v<SecureKey>);
static_assert(std::is_nothrow_move_assignable_v<SigningKey>);

template <class Function>
void expect(const Status status, Function operation) {
    try { operation(); }
    catch (const NativeError& error) { CHECK(error.status() == status); return; }
    CHECK(false);
}

int main() {
    const auto preflight = SecureKey::probe();
    CHECK(preflight.can_create());
    const auto report = preflight.capabilities;
    CHECK(report.availability == Availability::CANDIDATE);
    CHECK(report.satisfies({Capability::PERSISTENT_KEYS}));
    CHECK((report.unknown() & Capability::HARDWARE_BACKED) == Capability::HARDWARE_BACKED);
    auto unavailable_report = report;
    unavailable_report.availability = Availability::UNAVAILABLE;
    CHECK(!unavailable_report.satisfies({}));
    CHECK((!Preflight{{}, unavailable_report}.can_create()));
    CHECK(!SecureKey::probe({Capability::HARDWARE_BACKED}).can_create());
    CHECK(!SigningKey::probe({Capability::HARDWARE_BACKED}).can_create());
    const auto providers = KeyProvider::discover();
    CHECK(providers.size() == 1);
    CHECK(providers.front().display_name() == "System authentication");
    CHECK(!providers.front().accepts_pin_input());
    CHECK(SecureKey::probe({}, providers.front()).can_create());
    constexpr std::array<std::uint8_t, 4> pin{1, 2, 3, 4};
    const auto authentication = Authentication::pin(pin);
    expect(Status::INVALID_ARGUMENT, [&] {
        static_cast<void>(SecureKey::create({}, {}, providers.front(), authentication));
    });
    expect(Status::INVALID_ARGUMENT, [&] {
        static_cast<void>(SigningKey::create({}, {}, providers.front(), authentication));
    });
    expect(Status::INVALID_ARGUMENT, [] {
        static_cast<void>(SecureKey::probe({static_cast<Capability>(1u << 31)}));
    });
    try { static_cast<void>(Authentication::pin({})); CHECK(false); }
    catch (const std::invalid_argument&) {}
    expect(Status::SECURITY_POLICY, [] {
        static_cast<void>(SecureKey::create({}, {Capability::HARDWARE_BACKED}));
    });
    expect(Status::INVALID_ARGUMENT, [] { static_cast<void>(SecureKey::create("bad\nlabel")); });
    constexpr std::array<std::uint8_t, 4> plaintext{0, 1, 2, 255};
    constexpr std::array<std::uint8_t, 2> aad{3, 0};
    auto key = SecureKey::create("C++ test", {Capability::PERSISTENT_KEYS});
    const auto reference = key.reference();
    const auto encrypted = key.protect(plaintext, aad);
    CHECK(key.unprotect(encrypted, aad) == ByteBuffer(plaintext.begin(), plaintext.end()));
    CHECK(key.unprotect(key.protect({})).empty());
    auto moved = std::move(key);
    CHECK(!key.is_open() && moved.is_open());
    try { static_cast<void>(key.reference()); CHECK(false); }
    catch (const std::logic_error&) {}
    auto destination = SecureKey::create();
    destination = std::move(moved);
    CHECK(!moved.is_open() && destination.reference() == reference);
    destination.close();
    destination.close();
    auto reopened = SecureKey::open(reference);
    CHECK(reopened.unprotect(encrypted, aad) == ByteBuffer(plaintext.begin(), plaintext.end()));
    expect(Status::INVALID_CIPHERTEXT, [&] { static_cast<void>(reopened.unprotect(encrypted)); });
    expect(Status::UNSUPPORTED, [&] { reopened.delete_credential(); });
    CHECK(reopened.is_open());
    expect(Status::INVALID_REFERENCE, [&] { SigningKey::delete_reference(reference); });

    if (SigningKey::probe().can_create()) {
        auto signer = SigningKey::create("C++ signatures");
        const auto public_key = signer.public_key();
        CHECK(public_key.algorithm() == signer.algorithm());
        CHECK(SigningPublicKey::from_der(public_key.algorithm(), public_key.export_der()) == public_key);
        const auto signing_reference = signer.reference();
        expect(Status::INVALID_REFERENCE, [&] { SecureKey::delete_reference(signing_reference); });
        expect(Status::UNSUPPORTED, [&] { SigningKey::delete_reference(signing_reference); });
        const auto signature = signer.sign(plaintext);
        expect(Status::INVALID_ARGUMENT, [&] { static_cast<void>(signer.sign(plaintext, authentication)); });
        CHECK(public_key.verify(plaintext, signature));
        CHECK(!public_key.verify(aad, signature));
        CHECK(public_key.verify({}, signer.sign({})));
        auto transferred = std::move(signer);
        CHECK(!signer.is_open());
        auto signing_destination = SigningKey::create();
        signing_destination = std::move(transferred);
        CHECK(!transferred.is_open());
        signing_destination.close();
        signing_destination.close();
        try { static_cast<void>(signing_destination.sign(plaintext)); CHECK(false); }
        catch (const std::logic_error&) {}
        auto open_signer = SigningKey::open(signing_reference);
        CHECK(open_signer.public_key() == public_key);
        expect(Status::INVALID_REFERENCE, [&] { static_cast<void>(SigningKey::open(reference)); });
        expect(Status::INVALID_REFERENCE, [&] { static_cast<void>(SecureKey::open(signing_reference)); });
        expect(Status::SECURITY_POLICY, [] {
            static_cast<void>(SigningKey::create({}, {Capability::HARDWARE_BACKED}));
        });
    }
    std::puts("C++ ownership, policies, encryption, signing, and purpose isolation passed");
}
