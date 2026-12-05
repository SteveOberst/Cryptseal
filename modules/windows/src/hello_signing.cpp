#include "hello_signing.h"
#include <cryptseal/internal/operation.h>

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>
#include <tbs.h>
#include <roapi.h>
#include <winrt/base.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Security.Credentials.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Storage.Streams.h>

#include <cstring>
#include <future>
#include <mutex>
#include <condition_variable>
#include <deque>
#include <functional>
#include <thread>
#include <string>
#include <string_view>
#if defined(CRYPTSEAL_HELLO_TEST_TRACE)
#include <cstdio>
#define HELLO_TRACE(message) do { std::puts(message); std::fflush(stdout); } while (false)
#else
#define HELLO_TRACE(message) do {} while (false)
#endif

namespace cryptseal::hello {
namespace {
using namespace winrt::Windows::Security::Credentials;
using winrt::Windows::Security::Cryptography::CryptographicBuffer;
using winrt::Windows::Storage::Streams::IBuffer;
constexpr std::string_view prefix = "Cryptseal-";
constexpr std::string_view storage_prefix = "Cryptseal-Storage-";
constexpr std::string_view signing_prefix = "Cryptseal-Signing-";
constexpr std::string_view domain = "Cryptseal v1 Windows Hello signing key";
constexpr size_t rsa_signature_size = 256;
constexpr size_t max_public_key = 1024;
class Runtime;
std::mutex session_mutex;
std::condition_variable session_retired;
std::weak_ptr<Runtime> active_runtime;
bool runtime_exists = false;

struct Apartment {
    HRESULT result = RoInitialize(RO_INIT_MULTITHREADED);
    Apartment() { if (FAILED(result)) throw Error{CS_UNAVAILABLE, static_cast<uint32_t>(result)}; }
    ~Apartment() {
        // C++/WinRT caches activation factories. They must be released before
        // the final MTA apartment disappears, or the next call can reuse stale COM state.
        winrt::clear_factory_cache();
        RoUninitialize();
    }
};

class Runtime {
    std::mutex mutex{};
    std::condition_variable changed{};
    std::deque<std::function<void()>> tasks{};
    bool stopping = false;
    std::thread worker{};
public:
    Runtime() {
        const auto startup = std::make_shared<std::promise<void>>();
        auto ready = startup->get_future();
        worker = std::thread([this, startup] {
            std::unique_ptr<Apartment> apartment;
            try { apartment = std::make_unique<Apartment>(); }
            catch (...) { startup->set_exception(std::current_exception()); return; }
            startup->set_value();
            for (;;) {
                std::function<void()> task;
                {
                    std::unique_lock lock(mutex);
                    changed.wait(lock, [&] { return stopping || !tasks.empty(); });
                    if (tasks.empty() && stopping) break;
                    task = std::move(tasks.front());
                    tasks.pop_front();
                }
                // packaged_task captures exceptions for the calling thread.
                task();
            }
        });
        try { ready.get(); }
        catch (...) { worker.join(); throw; }
    }
    ~Runtime() {
        { const std::lock_guard lock(mutex); stopping = true; }
        changed.notify_one();
        worker.join();
        { const std::lock_guard lock(session_mutex); runtime_exists = false; }
        session_retired.notify_all();
    }
    void submit(std::function<void()> task) {
        { const std::lock_guard lock(mutex); tasks.push_back(std::move(task)); }
        changed.notify_one();
    }
};

std::shared_ptr<Runtime> acquire_runtime() {
    std::unique_lock lock(session_mutex);
    for (;;) {
        if (auto runtime = active_runtime.lock(); runtime != nullptr) return runtime;
        if (!runtime_exists) break;
        session_retired.wait(lock);
    }
    const auto runtime = std::make_shared<Runtime>();
    active_runtime = runtime;
    runtime_exists = true;
    return runtime;
}

template <class Function>
auto runtime(Function function) {
    // Key handles hold the MTA session across calls. No COM initialization is
    // required on a JVM, Python, or GUI caller thread. There is no global thread owner.
    const auto owner = acquire_runtime();
    using Result = std::invoke_result_t<Function>;
    const auto request = current_operation;
    const auto task = std::make_shared<std::packaged_task<Result()>>([function = std::move(function), request] {
        const OperationScope scope(request);
        try { return function(); }
        catch (const winrt::hresult_error& error) {
            const auto code = static_cast<uint32_t>(error.code().value);
            cs_status status = CS_PLATFORM_ERROR;
            if (code == 0x800704c7 || code == 0x80090036) status = CS_CANCELLED;
            else if (code == 0x8009000b || code == 0x80090016) status = CS_KEY_INACCESSIBLE;
            throw Error{status, code};
        }
    });
    auto future = task->get_future();
    owner->submit([task] { (*task)(); });
    return future.get();
}

void prepare_interaction() {
    checkpoint();
    if (current_operation == nullptr || current_operation->options->parent_window == 0) return;
    const auto parent = reinterpret_cast<HWND>(
        static_cast<uintptr_t>(current_operation->options->parent_window));
    DWORD process = 0;
    require(GetWindowThreadProcessId(parent, &process) != 0 &&
            process == GetCurrentProcessId(), CS_INVALID_ARGUMENT);
    // KeyCredentialManager has no HWND parameter. This can only activate
    // the owning application before Windows decides where to show the prompt.
    (void)SetForegroundWindow(parent);
}

template <class Async>
auto await_interaction(const Async& pending) {
    if (current_operation != nullptr) {
        while (pending.Status() == winrt::Windows::Foundation::AsyncStatus::Started) {
            if (current_operation->status() != CS_OK) {
                try { pending.Cancel(); } catch (const winrt::hresult_error&) {}
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }
    try {
        return pending.get();
    } catch (const winrt::hresult_error&) {
        checkpoint();
        throw;
    }
}

void check(const KeyCredentialStatus status) {
    if (status == KeyCredentialStatus::Success) return;
    cs_status code = CS_PLATFORM_ERROR;
    switch (status) {
        case KeyCredentialStatus::NotFound: code = CS_KEY_NOT_FOUND; break;
        case KeyCredentialStatus::UserCanceled: code = CS_CANCELLED; break;
        case KeyCredentialStatus::UserPrefersPassword: code = CS_AUTH_FAILED; break;
        case KeyCredentialStatus::SecurityDeviceLocked: code = CS_AUTHENTICATOR_LOCKED; break;
        case KeyCredentialStatus::CredentialAlreadyExists: code = CS_SECURITY_POLICY; break;
        default: break;
    }
    throw Error{code, static_cast<uint32_t>(status)};
}

struct CngKey {
    BCRYPT_KEY_HANDLE value{};
    CngKey() = default;
    CngKey(const CngKey&) = delete;
    ~CngKey() {
        if (value != nullptr) static_cast<void>(BCryptDestroyKey(value));
    }
};
struct NativeHandle {
    NCRYPT_HANDLE value{};
    NativeHandle() = default;
    NativeHandle(const NativeHandle&) = delete;
    ~NativeHandle() {
        if (value != 0) static_cast<void>(NCryptFreeObject(value));
    }
};
struct NativeBuffer {
    void* value{};
    ~NativeBuffer() {
        if (value != nullptr) NCryptFreeBuffer(value);
    }
};

Bytes copy(const IBuffer& buffer) {
    require(buffer && buffer.Length() <= max_public_key, CS_PLATFORM_ERROR);
    return {buffer.data(), buffer.data() + buffer.Length()};
}

struct Reference {
    std::string name;
    View public_key;
    explicit Reference(View data, const bool signing = false) {
        require(data.size() >= 5 && data[0] == 1, CS_INVALID_REFERENCE);
        const size_t size = (size_t(data[1]) << 8) | data[2];
        require(size > prefix.size() && size <= 180 && data.size() > 3 + size &&
            data.size() - 3 - size <= max_public_key, CS_INVALID_REFERENCE);
        name.assign(reinterpret_cast<const char*>(data.data() + 3), size);
        require(name.starts_with(signing ? signing_prefix : prefix) &&
            (signing || !name.starts_with(signing_prefix)) && std::ranges::none_of(name, [](unsigned char ch) {
            return ch < 0x20 || ch == 0x7f;
        }), CS_INVALID_REFERENCE);
        public_key = data.subspan(3 + size);
    }
};

void import_key(const View spki, CngKey& key) {
    CERT_PUBLIC_KEY_INFO* info{};
    DWORD size{};
    require(spki.size() <= max_public_key && CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
        spki.data(), static_cast<DWORD>(spki.size()), CRYPT_DECODE_ALLOC_FLAG, nullptr, &info, &size),
        CS_INVALID_REFERENCE);
    struct Release { CERT_PUBLIC_KEY_INFO* value; ~Release() { LocalFree(value); } } release{info};
    require(info != nullptr && info->Algorithm.pszObjId != nullptr &&
        std::strcmp(info->Algorithm.pszObjId, szOID_RSA_RSA) == 0 &&
        CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, info, 0, nullptr, &key.value), CS_INVALID_REFERENCE);
    DWORD bits{}, written{};
    require(BCryptGetProperty(key.value, BCRYPT_KEY_LENGTH, reinterpret_cast<PUCHAR>(&bits),
        sizeof(bits), &written, 0) == 0 && bits == 2048, CS_UNSUPPORTED);
}

Bytes public_blob(const View spki) {
    CngKey key;
    import_key(spki, key);
    DWORD size{};
    require(BCryptExportKey(key.value, nullptr, BCRYPT_RSAPUBLIC_BLOB, nullptr, 0, &size, 0) == 0 &&
        size <= max_public_key, CS_PLATFORM_ERROR);
    Bytes result(size);
    require(BCryptExportKey(key.value, nullptr, BCRYPT_RSAPUBLIC_BLOB, result.data(), size, &size, 0) == 0,
        CS_PLATFORM_ERROR);
    result.resize(size);
    return result;
}

KeyCredential credential(const Reference& reference, const bool interactive_call = false) {
    HELLO_TRACE("Opening exact Hello credential.");
    if (interactive_call) checkpoint();
    const auto pending = KeyCredentialManager::OpenAsync(winrt::to_hstring(reference.name));
    const auto result = interactive_call ? await_interaction(pending) : pending.get();
    if (interactive_call) checkpoint();
    check(result.Status());
    HELLO_TRACE("Opened Hello credential.");
    const auto key = result.Credential();
    const auto actual = copy(key.RetrievePublicKey());
    require(std::ranges::equal(reference.public_key, actual), CS_WRONG_KEY);
    HELLO_TRACE("Credential public key matches.");
    return key;
}

Bytes message(const View salt) {
    require(salt.size() == key_size, CS_INVALID_ARGUMENT);
    Bytes result(domain.begin(), domain.end());
    result.insert(result.end(), salt.begin(), salt.end());
    return result;
}

void verify(const View public_key, const View input, const View signature) {
    require(signature.size() == rsa_signature_size, CS_UNSUPPORTED);
    CngKey key;
    import_key(public_key, key);
    std::array<Byte, key_size> digest{};
    sha256(input, digest);
    BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
    // Accept only deterministic RSA-PKCS#1-v1.5/SHA-256, never PSS or a changed format.
    require(BCryptVerifySignature(key.value, &padding, digest.data(), static_cast<ULONG>(digest.size()),
        const_cast<PUCHAR>(signature.data()), static_cast<ULONG>(signature.size()), BCRYPT_PAD_PKCS1) == 0,
        CS_UNSUPPORTED);
}

struct NativeMatch {
    NativeHandle provider;
    NativeHandle key;
    explicit NativeMatch(View public_key) {
        const auto expected = public_blob(public_key);
        if (NCryptOpenStorageProvider(&provider.value, MS_NGC_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS) return;
        NativeBuffer state;
        for (size_t count = 0; count < 512; ++count) {
            NCryptKeyName* name{};
            const auto code = NCryptEnumKeys(provider.value, nullptr, &name, &state.value, NCRYPT_SILENT_FLAG);
            NativeBuffer release{name};
            if (code != ERROR_SUCCESS || name == nullptr) return;
            NativeHandle candidate;
            if (NCryptOpenKey(provider.value, &candidate.value, name->pszName, name->dwLegacyKeySpec,
                    NCRYPT_SILENT_FLAG) != ERROR_SUCCESS) continue;
            std::array<Byte, max_public_key> blob{};
            DWORD size{};
            if (NCryptExportKey(candidate.value, 0, BCRYPT_RSAPUBLIC_BLOB, nullptr, blob.data(),
                    static_cast<DWORD>(blob.size()), &size, NCRYPT_SILENT_FLAG) != ERROR_SUCCESS) continue;
            if (size <= blob.size() && std::ranges::equal(expected, View(blob).first(size))) {
                key.value = candidate.value;
                candidate.value = 0;
                return;
            }
        }
    }
};

std::string make_name(const View label, const bool signing = false, const View identifier = {}) {
    if (!label.empty()) require(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        reinterpret_cast<const char*>(label.data()), static_cast<int>(label.size()), nullptr, 0) > 0,
        CS_INVALID_ARGUMENT);
    std::array<Byte, 16> id{};
    if (identifier.empty()) random(id);
    else {
        require(identifier.size() == id.size() && !signing, CS_INVALID_ARGUMENT);
        std::ranges::copy(identifier, id.begin());
    }
    constexpr char digits[] = "0123456789abcdef";
    std::string name(signing ? signing_prefix : storage_prefix);
    if (!identifier.empty()) name += "TPM-";
    if (label.empty()) name += "Vault";
    else {
        for (const auto byte : label) {
            // Native key names must not contain filesystem separators or reserved punctuation.
            name += std::string_view("<>:\"/\\|?*").find(static_cast<char>(byte)) == std::string_view::npos
                ? static_cast<char>(byte) : '_';
        }
    }
    name += "-";
    for (Byte byte : id) { name += digits[byte >> 4]; name += digits[byte & 15]; }
    // Reject malformed UTF-8 before touching the credential store.
    (void)winrt::to_hstring(name);
    return name;
}

void inspect(const View public_key, NativeCapabilities& report) {
    // Export policy is a per-key OS policy. It does not establish hardware provenance.
    NativeMatch native(public_key);
    DWORD policy{}, written{};
    if (native.key.value != 0 && NCryptGetProperty(native.key.value, NCRYPT_EXPORT_POLICY_PROPERTY,
            reinterpret_cast<PBYTE>(&policy), sizeof(policy), &written, NCRYPT_SILENT_FLAG) == ERROR_SUCCESS &&
            written == sizeof(policy) && policy == 0)
        report.enforced |= CS_NON_EXPORTABLE_KEY;
}
}

std::shared_ptr<void> session() { return acquire_runtime(); }

NativeCapabilities probe() {
    NativeCapabilities report{
        .backend = CS_BACKEND_WINDOWS_HELLO,
        .availability = CS_AVAILABILITY_UNAVAILABLE,
        .reason = CS_UNAVAILABLE,
        .enforced = CS_PERSISTENT_KEYS | CS_USER_VERIFICATION_REQUESTED | CS_USER_VERIFICATION_REQUIRED |
            CS_DELETE_CREDENTIAL,
        .reported = 0,
        .unavailable = CS_ENCRYPTION_WITHOUT_AUTHENTICATION,
        .native_detail = 0,
    };
    DWORD container{}, written{};
    if (GetTokenInformation(GetCurrentProcessToken(), TokenIsAppContainer, &container, sizeof(container), &written)
            && container) {
        report.native_detail = 0x8007109c;
        return report;
    }
    TPM_DEVICE_INFO info{};
    if (Tbsi_GetDeviceInfo(sizeof(info), &info) == TBS_SUCCESS && info.tpmVersion == TPM_VERSION_20)
        report.reported |= CS_TPM_2_PRESENT;
    try {
        // Availability calls don't queue behind a pending credential prompt.
        // Keep this apartment scoped to the query without clearing shared
        // C++/WinRT caches while the interactive worker may still use them.
        auto query = std::async(std::launch::async, [] {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            struct Uninitialize { ~Uninitialize() { winrt::uninit_apartment(); } } uninitialize;
            using Manager = winrt::Windows::Security::Credentials::IKeyCredentialManagerStatics;
            auto manager = winrt::get_activation_factory<KeyCredentialManager, Manager>();
            return manager.IsSupportedAsync().get();
        });
        if (query.get()) {
            report.availability = CS_AVAILABILITY_CANDIDATE;
            report.reason = CS_OK;
        } else {
            report.reason = CS_HELLO_NOT_CONFIGURED;
        }
    } catch (const winrt::hresult_error& error) {
        report.native_detail = static_cast<uint32_t>(error.code().value);
    }
    return report;
}

Bytes create_storage(const View label, const View identifier) {
    return runtime([&] {
        const auto name = make_name(label, false, identifier);
        prepare_interaction();
        const auto result = await_interaction(KeyCredentialManager::RequestCreateAsync(
            winrt::to_hstring(name), KeyCredentialCreationOption::FailIfExists));
        if (result.Status() != KeyCredentialStatus::Success) checkpoint();
        check(result.Status());
        try {
            checkpoint();
            const auto public_key = copy(result.Credential().RetrievePublicKey());
            CngKey validation;
            import_key(public_key, validation);
            Bytes reference{1, static_cast<Byte>(name.size() >> 8), static_cast<Byte>(name.size())};
            reference.insert(reference.end(), name.begin(), name.end());
            reference.insert(reference.end(), public_key.begin(), public_key.end());
            return reference;
        } catch (...) {
            const auto failure = std::current_exception();
            try { KeyCredentialManager::DeleteAsync(winrt::to_hstring(name)).get(); }
            catch (const winrt::hresult_error& error) {
                throw Error{CS_PLATFORM_ERROR, static_cast<uint32_t>(error.code().value)};
            }
            std::rethrow_exception(failure);
        }
    });
}

Bytes create(const View label, NativeCapabilities& report) {
    const auto reference = create_storage(label);
    try {
        // Validate the signing format without exposing a signature or derived key.
        std::array<Byte, key_size> salt{};
        random(salt);
        Secret<key_size> key;
        derive(reference, salt, key.bytes);
        inspect(Reference(reference).public_key, report);
        report.reported |= CS_DEVICE_BOUND;
        return reference;
    } catch (...) {
        try { remove(reference); } catch (...) {}
        throw;
    }
}

void open(const View reference_bytes, NativeCapabilities& report) {
    const Reference reference(reference_bytes);
    runtime([&] { (void)credential(reference); });
    inspect(reference.public_key, report);
    report.reported |= CS_DEVICE_BOUND;
}

void derive(const View reference_bytes, const View salt, const Output key) {
    require(key.size() == key_size, CS_INVALID_ARGUMENT);
    const Reference reference(reference_bytes);
    const auto input = message(salt);
    runtime([&] {
        const auto native_key = credential(reference, true);
        prepare_interaction();
        HELLO_TRACE("Requesting Hello signature.");
        const auto operation = native_key.RequestSignAsync(CryptographicBuffer::CreateFromByteArray(input));
        HELLO_TRACE("Waiting for Hello signature.");
        const auto result = await_interaction(operation);
        if (result.Status() != KeyCredentialStatus::Success) checkpoint();
        check(result.Status());
        HELLO_TRACE("Received Hello signature.");
        const auto signature = result.Result();
        require(signature != nullptr, CS_UNSUPPORTED);
        // The WinRT buffer also contains secret material and is wiped on every exit path.
        struct Clear { Output bytes; ~Clear() { wipe(bytes); } } clear{{signature.data(), signature.Length()}};
        checkpoint();
        require(signature.Length() == rsa_signature_size, CS_UNSUPPORTED);
        const View signature_bytes(signature.data(), signature.Length());
        verify(reference.public_key, input, signature_bytes);
        HELLO_TRACE("Verified deterministic signature format.");
        sha256(signature_bytes, key);
        HELLO_TRACE("Derived envelope key.");
    });
}

cs_status gate(const View reference_bytes, uint32_t* const detail) {
    const Reference reference(reference_bytes);
    NativeMatch native(reference.public_key);
    if (native.key.value == 0) return CS_INCONCLUSIVE;
    std::array<Byte, key_size> salt{}, digest{};
    random(salt);
    const auto input = message(salt);
    sha256(input, digest);
    Secret<rsa_signature_size> signature;
    DWORD size{};
    BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
    const auto result = NCryptSignHash(native.key.value, &padding, digest.data(), static_cast<DWORD>(digest.size()),
        signature.bytes.data(), static_cast<DWORD>(signature.bytes.size()), &size,
        NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG);
    if (detail != nullptr) *detail = static_cast<uint32_t>(result);
    if (result == NTE_SILENT_CONTEXT) return CS_OK;
    if (result != ERROR_SUCCESS) return CS_INCONCLUSIVE;
    verify(reference.public_key, input, View(signature.bytes).first(std::min<size_t>(size, signature.bytes.size())));
    return CS_SECURITY_POLICY;
}

void remove(const View reference_bytes) {
    const Reference reference(reference_bytes);
    runtime([&] {
        const auto opened = KeyCredentialManager::OpenAsync(winrt::to_hstring(reference.name)).get();
        if (opened.Status() == KeyCredentialStatus::NotFound) return;
        check(opened.Status());
        (void)credential(reference);
        KeyCredentialManager::DeleteAsync(winrt::to_hstring(reference.name)).get();
    });
}

void validate_storage(const View bytes) {
    const Reference reference(bytes);
    require(reference.name.starts_with(storage_prefix), CS_INVALID_REFERENCE);
    CngKey validation;
    import_key(reference.public_key, validation);
}

bool exists_storage(const View bytes) {
    validate_storage(bytes);
    const Reference reference(bytes);
    return runtime([&] {
        const auto opened = KeyCredentialManager::OpenAsync(winrt::to_hstring(reference.name)).get();
        if (opened.Status() == KeyCredentialStatus::NotFound) return false;
        check(opened.Status());
        require(copy(opened.Credential().RetrievePublicKey()) ==
                Bytes(reference.public_key.begin(), reference.public_key.end()), CS_WRONG_KEY);
        return true;
    });
}

void validate_storage_tpm(const View bytes, const View identifier) {
    validate_storage(bytes);
    require(identifier.size() == 16, CS_INVALID_REFERENCE);
    const Reference reference(bytes);
    require(reference.name.starts_with("Cryptseal-Storage-TPM-") && reference.name.size() > 33 &&
            reference.name[reference.name.size() - 33] == '-', CS_INVALID_REFERENCE);
    const auto suffix = std::string_view(reference.name).substr(reference.name.size() - 32);
    constexpr char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < identifier.size(); ++i)
        require(suffix[i * 2] == digits[identifier[i] >> 4] &&
                suffix[i * 2 + 1] == digits[identifier[i] & 15], CS_INVALID_REFERENCE);
}

void derive_storage_tpm(const View bytes, const View reference_digest, const View salt, const Output key) {
    validate_storage(bytes);
    require(reference_digest.size() == key_size && salt.size() == key_size && key.size() == key_size,
            CS_INVALID_ARGUMENT);
    constexpr char input_domain[] = "Cryptseal/HelloTPM/hello-input/v1";
    constexpr char key_domain[] = "Cryptseal/HelloTPM/aes-key/v1";
    Bytes input(input_domain, input_domain + sizeof(input_domain)); // Includes one domain terminator.
    input.insert(input.end(), reference_digest.begin(), reference_digest.end());
    input.insert(input.end(), salt.begin(), salt.end());
    const Reference reference(bytes);
    runtime([&] {
        const auto native_key = credential(reference, true);
        prepare_interaction();
        const auto result = await_interaction(native_key.RequestSignAsync(
            CryptographicBuffer::CreateFromByteArray(input)));
        if (result.Status() != KeyCredentialStatus::Success) checkpoint();
        check(result.Status());
        const auto signature = result.Result();
        require(signature != nullptr, CS_UNSUPPORTED);
        struct Clear { Output bytes; ~Clear() { wipe(bytes); } } clear{{signature.data(), signature.Length()}};
        checkpoint();
        require(signature.Length() == rsa_signature_size, CS_UNSUPPORTED);
        const View signature_bytes(signature.data(), signature.Length());
        verify(reference.public_key, input, signature_bytes);
        Secret<sizeof(key_domain) + rsa_signature_size> material;
        std::ranges::copy(View(reinterpret_cast<const Byte*>(key_domain), sizeof(key_domain)), material.bytes.begin());
        std::ranges::copy(signature_bytes, material.bytes.begin() + sizeof(key_domain));
        sha256(material.bytes, key);
    });
}

Bytes create_signing(const View label, NativeCapabilities& report) {
    const auto reference = runtime([&] {
        const auto name = make_name(label, true);
        prepare_interaction();
        const auto result = await_interaction(KeyCredentialManager::RequestCreateAsync(
            winrt::to_hstring(name), KeyCredentialCreationOption::FailIfExists));
        if (result.Status() != KeyCredentialStatus::Success) checkpoint();
        check(result.Status());
        try {
            checkpoint();
            const auto public_key = copy(result.Credential().RetrievePublicKey());
            CngKey validation;
            import_key(public_key, validation);
            Bytes bytes{1, static_cast<Byte>(name.size() >> 8), static_cast<Byte>(name.size())};
            bytes.insert(bytes.end(), name.begin(), name.end());
            bytes.insert(bytes.end(), public_key.begin(), public_key.end());
            return bytes;
        } catch (...) {
            try { KeyCredentialManager::DeleteAsync(winrt::to_hstring(name)).get(); } catch (...) {}
            throw;
        }
    });
    try { inspect(Reference(reference, true).public_key, report); }
    catch (...) { try { remove_signing(reference); } catch (...) {} throw; }
    report.reported |= CS_DEVICE_BOUND;
    return reference;
}

void open_signing(const View bytes, NativeCapabilities& report) {
    const Reference reference(bytes, true);
    runtime([&] { (void)credential(reference); });
    inspect(reference.public_key, report);
    report.reported |= CS_DEVICE_BOUND;
}

Bytes signing_public_key(const View bytes) {
    const Reference reference(bytes, true);
    return {reference.public_key.begin(), reference.public_key.end()};
}

Bytes sign_message(const View bytes, const View input) {
    const Reference reference(bytes, true);
    return runtime([&] {
        const auto key = credential(reference, true);
        prepare_interaction();
        const auto operation = key.RequestSignAsync(CryptographicBuffer::CreateFromByteArray(input));
        const auto result = await_interaction(operation);
        checkpoint();
        check(result.Status());
        const auto signature = result.Result();
        require(signature != nullptr && signature.Length() == rsa_signature_size, CS_UNSUPPORTED);
        Bytes output(signature.data(), signature.data() + signature.Length());
        verify(reference.public_key, input, output);
        return output;
    });
}

void remove_signing(const View bytes) {
    const Reference reference(bytes, true);
    runtime([&] {
        const auto opened = KeyCredentialManager::OpenAsync(winrt::to_hstring(reference.name)).get();
        if (opened.Status() == KeyCredentialStatus::NotFound) return;
        check(opened.Status());
        (void)credential(reference);
        KeyCredentialManager::DeleteAsync(winrt::to_hstring(reference.name)).get();
    });
}

AttestationEvidence attestation(const View reference_bytes) {
    const Reference reference(reference_bytes);
    return runtime([&] {
        const auto result = credential(reference).GetAttestationAsync().get();
        const auto statement = result.AttestationBuffer();
        const auto chain = result.CertificateChainBuffer();
        return AttestationEvidence{static_cast<uint32_t>(result.Status()),
            statement ? statement.Length() : 0, chain ? chain.Length() : 0};
    });
}
}
