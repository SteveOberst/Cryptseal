#include "storage_tpm.h"
#include "../../core/src/policy.h"

#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>

#include <array>
#include <filesystem>
#include <memory>
#include <string_view>
#include <dlfcn.h>

namespace cryptseal {
namespace {
constexpr size_t rsa_bytes = 256;
constexpr size_t identifier_bytes = 16;
constexpr size_t name_bytes = 34;
constexpr size_t name_length_offset = 1 + identifier_bytes;
constexpr size_t name_offset = name_length_offset + 2;
constexpr size_t reference_bytes = name_offset + name_bytes;
constexpr Byte reference_version = 1;
constexpr uint32_t unsupported_properties = CS_USER_VERIFICATION_REQUIRED |
    CS_FRESH_USER_VERIFICATION | CS_USER_VERIFICATION_REQUESTED |
    CS_PIN_AUTHENTICATION | CS_BIOMETRIC_AUTHENTICATION |
    CS_PERSISTENT_KEYS | CS_DELETE_CREDENTIAL;
#if defined(CRYPTSEAL_TPM_TEST_TCTI)
constexpr std::string_view production_tcti = "swtpm:host=127.0.0.1,port=2321";
#else
constexpr std::string_view production_tcti = "device:/dev/tpmrm0";
#endif

bool device_present() {
#if defined(CRYPTSEAL_TPM_TEST_TCTI)
    return true;
#else
    return std::filesystem::exists("/dev/tpmrm0");
#endif
}

struct Context final {
    TSS2_TCTI_CONTEXT* tcti{};
    ESYS_CONTEXT* esys{};
    ~Context();
};

struct Api final {
    void* esys_library{};
    void* tcti_library{};
    decltype(&Esys_Initialize) esys_initialize{};
    decltype(&Esys_Finalize) esys_finalize{};
    decltype(&Esys_CreatePrimary) esys_create_primary{};
    decltype(&Esys_Free) esys_free{};
    decltype(&Esys_FlushContext) esys_flush_context{};
    decltype(&Esys_TR_GetName) esys_tr_get_name{};
    decltype(&Esys_GetCapability) esys_get_capability{};
    decltype(&Esys_RSA_Encrypt) esys_rsa_encrypt{};
    decltype(&Esys_RSA_Decrypt) esys_rsa_decrypt{};
    decltype(&Tss2_TctiLdr_Initialize) tcti_initialize{};
    decltype(&Tss2_TctiLdr_Finalize) tcti_finalize{};

    ~Api() {
        if (tcti_library) dlclose(tcti_library);
        if (esys_library) dlclose(esys_library);
    }

    template <typename T> static T symbol(void* library, const char* name) {
        auto* raw = dlsym(library, name);
        require(raw != nullptr, CS_TPM_PROVIDER_UNAVAILABLE);
        return reinterpret_cast<T>(raw);
    }
    Api() {
        using Library = std::unique_ptr<void, int (*)(void*)>;
        Library esys(dlopen("libtss2-esys.so.0", RTLD_NOW | RTLD_LOCAL), dlclose);
        Library tcti(dlopen("libtss2-tctildr.so.0", RTLD_NOW | RTLD_LOCAL), dlclose);
        require(esys != nullptr && tcti != nullptr, CS_TPM_PROVIDER_UNAVAILABLE);
        esys_initialize = symbol<decltype(esys_initialize)>(esys.get(), "Esys_Initialize");
        esys_finalize = symbol<decltype(esys_finalize)>(esys.get(), "Esys_Finalize");
        esys_create_primary = symbol<decltype(esys_create_primary)>(esys.get(), "Esys_CreatePrimary");
        esys_free = symbol<decltype(esys_free)>(esys.get(), "Esys_Free");
        esys_flush_context = symbol<decltype(esys_flush_context)>(esys.get(), "Esys_FlushContext");
        esys_tr_get_name = symbol<decltype(esys_tr_get_name)>(esys.get(), "Esys_TR_GetName");
        esys_get_capability = symbol<decltype(esys_get_capability)>(esys.get(), "Esys_GetCapability");
        esys_rsa_encrypt = symbol<decltype(esys_rsa_encrypt)>(esys.get(), "Esys_RSA_Encrypt");
        esys_rsa_decrypt = symbol<decltype(esys_rsa_decrypt)>(esys.get(), "Esys_RSA_Decrypt");
        tcti_initialize = symbol<decltype(tcti_initialize)>(tcti.get(), "Tss2_TctiLdr_Initialize");
        tcti_finalize = symbol<decltype(tcti_finalize)>(tcti.get(), "Tss2_TctiLdr_Finalize");
        esys_library = esys.release();
        tcti_library = tcti.release();
    }
};

Api& api() {
    static Api value;
    return value;
}

#define Esys_Initialize api().esys_initialize
#define Esys_Finalize api().esys_finalize
#define Esys_CreatePrimary api().esys_create_primary
#define Esys_Free api().esys_free
#define Esys_FlushContext api().esys_flush_context
#define Esys_TR_GetName api().esys_tr_get_name
#define Esys_GetCapability api().esys_get_capability
#define Esys_RSA_Encrypt api().esys_rsa_encrypt
#define Esys_RSA_Decrypt api().esys_rsa_decrypt
#define Tss2_TctiLdr_Initialize api().tcti_initialize
#define Tss2_TctiLdr_Finalize api().tcti_finalize

Context::~Context() {
    if (esys) Esys_Finalize(&esys);
    if (tcti) Tss2_TctiLdr_Finalize(&tcti);
}

template <typename T>
struct EsysOutput final {
    T* value{};
    ~EsysOutput() { if (value) Esys_Free(value); }
    T** out() { return &value; }
};

template <typename T>
struct EsysSecret final {
    T* value{};
    ~EsysSecret() {
        if (value) {
            wipe(Output{reinterpret_cast<Byte*>(value), sizeof(T)});
            Esys_Free(value);
        }
    }
    T** out() { return &value; }
};

template <typename T>
struct WipeOnExit final {
    T& value;
    ~WipeOnExit() { wipe(Output{reinterpret_cast<Byte*>(&value), sizeof(T)}); }
};

struct Primary final {
    ESYS_CONTEXT* esys{};
    ESYS_TR handle{ESYS_TR_NONE};
    Primary() = default;
    Primary(ESYS_CONTEXT* context, ESYS_TR value) : esys(context), handle(value) {}
    Primary(const Primary&) = delete;
    Primary& operator=(const Primary&) = delete;
    Primary(Primary&& other) noexcept : esys(other.esys), handle(other.handle) {
        other.handle = ESYS_TR_NONE;
    }
    Primary& operator=(Primary&& other) noexcept {
        if (this != &other) {
            reset();
            esys = other.esys;
            handle = other.handle;
            other.handle = ESYS_TR_NONE;
        }
        return *this;
    }
    ~Primary() { reset(); }
    ESYS_TR get() const { return handle; }
    void reset() {
        if (esys && handle != ESYS_TR_NONE) (void)Esys_FlushContext(esys, handle);
        handle = ESYS_TR_NONE;
    }
};

std::unique_ptr<Context> connect() {
    auto context = std::make_unique<Context>();
    const auto rc = Tss2_TctiLdr_Initialize(production_tcti.data(), &context->tcti);
    if (rc != TSS2_RC_SUCCESS) {
        const auto status = device_present() ? CS_TPM_PROVIDER_UNAVAILABLE : CS_TPM_MISSING;
        throw Error{status, rc};
    }
    const auto esys_rc = Esys_Initialize(&context->esys, context->tcti, nullptr);
    if (esys_rc != TSS2_RC_SUCCESS) throw Error{CS_UNAVAILABLE, esys_rc};
    return context;
}

TPM2B_PUBLIC primary_template() {
    TPM2B_PUBLIC result{};
    result.publicArea.type = TPM2_ALG_RSA;
    result.publicArea.nameAlg = TPM2_ALG_SHA256;
    result.publicArea.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_DECRYPT;
    result.publicArea.parameters.rsaDetail.symmetric.algorithm = TPM2_ALG_NULL;
    result.publicArea.parameters.rsaDetail.scheme.scheme = TPM2_ALG_OAEP;
    result.publicArea.parameters.rsaDetail.scheme.details.oaep.hashAlg = TPM2_ALG_SHA256;
    result.publicArea.parameters.rsaDetail.keyBits = 2048;
    result.publicArea.parameters.rsaDetail.exponent = 0;
    result.publicArea.unique.rsa.size = 0;
    return result;
}

Primary create_primary(ESYS_CONTEXT* esys) {
    TPM2B_SENSITIVE_CREATE sensitive{};
    TPM2B_DATA outside_info{};
    TPML_PCR_SELECTION pcrs{};
    ESYS_TR handle = ESYS_TR_NONE;
    EsysOutput<TPM2B_PUBLIC> public_area;
    EsysOutput<TPM2B_CREATION_DATA> creation_data;
    EsysOutput<TPM2B_DIGEST> creation_hash;
    EsysOutput<TPMT_TK_CREATION> ticket;
    const auto template_value = primary_template();
    const auto rc = Esys_CreatePrimary(esys, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD,
        ESYS_TR_NONE, ESYS_TR_NONE, &sensitive, &template_value, &outside_info, &pcrs,
        &handle, public_area.out(), creation_data.out(), creation_hash.out(), ticket.out());
    if (rc != TSS2_RC_SUCCESS) {
        if (handle != ESYS_TR_NONE) (void)Esys_FlushContext(esys, handle);
        throw Error{CS_UNAVAILABLE, rc};
    }
    return Primary{esys, handle};
}

std::array<Byte, name_bytes> name_for(ESYS_CONTEXT* esys, const ESYS_TR handle) {
    EsysOutput<TPM2B_NAME> name;
    const auto rc = Esys_TR_GetName(esys, handle, name.out());
    if (rc != TSS2_RC_SUCCESS || name.value == nullptr)
        throw Error{CS_UNAVAILABLE, rc};
    const auto size = name.value->size;
    std::array<Byte, name_bytes> result{};
    if (size == name_bytes)
        std::ranges::copy(View{name.value->name, size}, result.begin());
    if (size != name_bytes) throw Error{CS_PLATFORM_ERROR};
    return result;
}

struct Reference final { View identifier; View name; };

Reference decode_reference(const View reference) {
    require(reference.size() == reference_bytes && reference[0] == reference_version,
            CS_INVALID_REFERENCE);
    constexpr size_t encoded_name_size = name_bytes;
    const auto size = (size_t(reference[name_length_offset]) << 8) |
        reference[name_length_offset + 1];
    require(size == encoded_name_size, CS_INVALID_REFERENCE);
    return {reference.subspan(1, identifier_bytes), reference.subspan(name_offset, size)};
}

Primary verify_reference(const View reference, ESYS_CONTEXT* esys) {
    const auto stored = decode_reference(reference);
    auto primary = create_primary(esys);
    const auto current = name_for(esys, primary.get());
    require(std::ranges::equal(stored.name, current), CS_WRONG_KEY);
    return primary;
}

NativeCapabilities probe() {
    NativeCapabilities report{.backend = CS_BACKEND_LINUX_TPM,
        .availability = CS_AVAILABILITY_UNAVAILABLE, .reason = CS_UNAVAILABLE,
        .enforced = 0, .reported = 0,
        .unavailable = CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY |
            unsupported_properties,
        .native_detail = 0};
    if (!device_present()) {
        report.reason = CS_TPM_MISSING;
        return report;
    }
    try {
        auto context = connect();
        TPMI_YES_NO more_data{};
        EsysOutput<TPMS_CAPABILITY_DATA> capability;
        const auto rc = Esys_GetCapability(context->esys, ESYS_TR_NONE, ESYS_TR_NONE,
            ESYS_TR_NONE, TPM2_CAP_TPM_PROPERTIES, TPM2_PT_MANUFACTURER, 1,
            &more_data, capability.out());
        if (rc != TSS2_RC_SUCCESS) throw Error{CS_UNAVAILABLE, rc};
        require(capability.value != nullptr &&
                    capability.value->capability == TPM2_CAP_TPM_PROPERTIES &&
                    capability.value->data.tpmProperties.count != 0 &&
                    capability.value->data.tpmProperties.tpmProperty[0].property == TPM2_PT_MANUFACTURER,
                CS_UNAVAILABLE);
        report.availability = CS_AVAILABILITY_CANDIDATE;
        report.reason = CS_OK;
        report.enforced = CS_SILENT_OPERATIONS | CS_ENCRYPTION_WITHOUT_AUTHENTICATION;
        report.reported = CS_TPM_2_PRESENT;
        report.unavailable = unsupported_properties;
    } catch (const Error& error) {
        report.reason = error.status;
        report.native_detail = error.native_detail;
    }
    return report;
}

void protect(View reference, Output capsule, Output key);
void unprotect(View reference, View capsule, Output key);

void verify_round_trip(const View reference) {
    Secret<key_size> key, recovered;
    std::array<Byte, rsa_bytes> capsule{};
    random(key.bytes);
    protect(reference, capsule, key.bytes);
    unprotect(reference, capsule, recovered.bytes);
    require(key.bytes == recovered.bytes, CS_SECURITY_POLICY);
}

Bytes create(const View label, NativeCapabilities& report) {
    require_label(label);
    auto context = connect();
    auto primary = create_primary(context->esys);
    const auto name = name_for(context->esys, primary.get());
    Bytes reference{reference_version};
    std::array<Byte, identifier_bytes> identifier{};
    random(identifier);
    reference.insert(reference.end(), identifier.begin(), identifier.end());
    reference.push_back(static_cast<Byte>(name_bytes >> 8));
    reference.push_back(static_cast<Byte>(name_bytes));
    reference.insert(reference.end(), name.begin(), name.end());
    // Enrollment succeeds only after an encrypt/decrypt round trip on this TPM.
    verify_round_trip(reference);
    report.backend = CS_BACKEND_LINUX_TPM;
    report.enforced |= CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY;
    return reference;
}

void open(const View reference, NativeCapabilities& report) {
    auto context = connect();
    auto primary = verify_reference(reference, context->esys);
    primary.reset();
    verify_round_trip(reference);
    report.backend = CS_BACKEND_LINUX_TPM;
    report.enforced |= CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY;
}

void protect(const View reference, const Output capsule, const Output key) {
    require(capsule.size() == rsa_bytes && key.size() == key_size, CS_INVALID_ARGUMENT);
    auto context = connect();
    auto primary = verify_reference(reference, context->esys);
    random(key);
    TPM2B_PUBLIC_KEY_RSA plain{};
    WipeOnExit plain_wiper{plain};
    plain.size = static_cast<uint16_t>(key.size());
    std::ranges::copy(key, std::begin(plain.buffer));
    TPMT_RSA_DECRYPT scheme{};
    scheme.scheme = TPM2_ALG_OAEP;
    scheme.details.oaep.hashAlg = TPM2_ALG_SHA256;
    TPM2B_DATA label{};
    EsysOutput<TPM2B_PUBLIC_KEY_RSA> encrypted;
    const auto rc = Esys_RSA_Encrypt(context->esys, primary.get(), ESYS_TR_NONE, ESYS_TR_NONE,
        ESYS_TR_NONE, &plain, &scheme, &label, encrypted.out());
    if (rc != TSS2_RC_SUCCESS) throw Error{CS_PLATFORM_ERROR, rc};
    require(encrypted.value != nullptr && encrypted.value->size == capsule.size(), CS_PLATFORM_ERROR);
    std::ranges::copy(View{encrypted.value->buffer, encrypted.value->size}, capsule.begin());
}

void unprotect(const View reference, const View capsule, const Output key) {
    require(capsule.size() == rsa_bytes && key.size() == key_size, CS_INVALID_CIPHERTEXT);
    auto context = connect();
    auto primary = verify_reference(reference, context->esys);
    TPM2B_PUBLIC_KEY_RSA encrypted{};
    encrypted.size = static_cast<uint16_t>(capsule.size());
    std::ranges::copy(capsule, std::begin(encrypted.buffer));
    TPMT_RSA_DECRYPT scheme{};
    scheme.scheme = TPM2_ALG_OAEP;
    scheme.details.oaep.hashAlg = TPM2_ALG_SHA256;
    TPM2B_DATA label{};
    EsysSecret<TPM2B_PUBLIC_KEY_RSA> plain;
    const auto rc = Esys_RSA_Decrypt(context->esys, primary.get(), ESYS_TR_PASSWORD,
        ESYS_TR_NONE, ESYS_TR_NONE, &encrypted, &scheme, &label, plain.out());
    if (rc != TSS2_RC_SUCCESS) throw Error{CS_INVALID_CIPHERTEXT, rc};
    require(plain.value != nullptr && plain.value->size == key.size(), CS_INVALID_CIPHERTEXT);
    std::ranges::copy(View{plain.value->buffer, plain.value->size}, key.begin());
}

} // namespace

const Platform& silent_storage_platform() {
    static const Platform value{
        .backend = CS_BACKEND_LINUX_TPM,
        .capsule_size = rsa_bytes,
        .probe = probe,
        .create = create,
        .open = open,
        .protect_key = protect,
        .unprotect_key = unprotect,
        .check_gate = [](View) -> cs_status { return CS_UNSUPPORTED; },
        .delete_key = [](View) { throw Error{CS_UNSUPPORTED}; },
        .assessable_capabilities = CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY,
    };
    return value;
}
} // namespace cryptseal
