#include "storage_tpm.h"
#include "../../core/src/policy.h"

#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>

#include <array>
#include <cstring>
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
    decltype(&Esys_RSA_Encrypt) esys_rsa_encrypt{};
    decltype(&Esys_RSA_Decrypt) esys_rsa_decrypt{};
    decltype(&Tss2_TctiLdr_Initialize) tcti_initialize{};
    decltype(&Tss2_TctiLdr_Finalize) tcti_finalize{};

    template <typename T> static T symbol(void* library, const char* name) {
        auto* raw = dlsym(library, name);
        require(raw != nullptr, CS_TPM_PROVIDER_UNAVAILABLE);
        return reinterpret_cast<T>(raw);
    }
    Api() {
        esys_library = dlopen("libtss2-esys.so.0", RTLD_NOW | RTLD_LOCAL);
        tcti_library = dlopen("libtss2-tctildr.so.0", RTLD_NOW | RTLD_LOCAL);
        require(esys_library != nullptr && tcti_library != nullptr, CS_TPM_PROVIDER_UNAVAILABLE);
        esys_initialize = symbol<decltype(esys_initialize)>(esys_library, "Esys_Initialize");
        esys_finalize = symbol<decltype(esys_finalize)>(esys_library, "Esys_Finalize");
        esys_create_primary = symbol<decltype(esys_create_primary)>(esys_library, "Esys_CreatePrimary");
        esys_free = symbol<decltype(esys_free)>(esys_library, "Esys_Free");
        esys_flush_context = symbol<decltype(esys_flush_context)>(esys_library, "Esys_FlushContext");
        esys_tr_get_name = symbol<decltype(esys_tr_get_name)>(esys_library, "Esys_TR_GetName");
        esys_rsa_encrypt = symbol<decltype(esys_rsa_encrypt)>(esys_library, "Esys_RSA_Encrypt");
        esys_rsa_decrypt = symbol<decltype(esys_rsa_decrypt)>(esys_library, "Esys_RSA_Decrypt");
        tcti_initialize = symbol<decltype(tcti_initialize)>(tcti_library, "Tss2_TctiLdr_Initialize");
        tcti_finalize = symbol<decltype(tcti_finalize)>(tcti_library, "Tss2_TctiLdr_Finalize");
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
#define Esys_RSA_Encrypt api().esys_rsa_encrypt
#define Esys_RSA_Decrypt api().esys_rsa_decrypt
#define Tss2_TctiLdr_Initialize api().tcti_initialize
#define Tss2_TctiLdr_Finalize api().tcti_finalize

Context::~Context() {
    if (esys) Esys_Finalize(&esys);
    if (tcti) Tss2_TctiLdr_Finalize(&tcti);
}

std::unique_ptr<Context> connect() {
    auto context = std::make_unique<Context>();
    const auto rc = Tss2_TctiLdr_Initialize(production_tcti.data(), &context->tcti);
    if (rc != TSS2_RC_SUCCESS) {
        const auto status = device_present() ? CS_TPM_PROVIDER_UNAVAILABLE : CS_TPM_MISSING;
        throw Error{status, rc};
    }
    const auto esys_rc = Esys_Initialize(&context->esys, context->tcti, nullptr);
    require(esys_rc == TSS2_RC_SUCCESS, CS_UNAVAILABLE);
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

ESYS_TR create_primary(ESYS_CONTEXT* esys) {
    TPM2B_SENSITIVE_CREATE sensitive{};
    TPM2B_DATA outside_info{};
    TPML_PCR_SELECTION pcrs{};
    ESYS_TR handle = ESYS_TR_NONE;
    TPM2B_PUBLIC* public_area{};
    TPM2B_CREATION_DATA* creation_data{};
    TPM2B_DIGEST* creation_hash{};
    TPMT_TK_CREATION* ticket{};
    const auto template_value = primary_template();
    const auto rc = Esys_CreatePrimary(esys, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD,
        ESYS_TR_NONE, ESYS_TR_NONE, &sensitive, &template_value, &outside_info, &pcrs,
        &handle, &public_area, &creation_data, &creation_hash, &ticket);
    Esys_Free(public_area);
    Esys_Free(creation_data);
    Esys_Free(creation_hash);
    Esys_Free(ticket);
    require(rc == TSS2_RC_SUCCESS, CS_UNAVAILABLE);
    return handle;
}

std::array<Byte, name_bytes> name_for(ESYS_CONTEXT* esys, ESYS_TR handle) {
    TPM2B_NAME* name{};
    const auto rc = Esys_TR_GetName(esys, handle, &name);
    require(rc == TSS2_RC_SUCCESS && name != nullptr, CS_UNAVAILABLE);
    const auto size = name->size;
    std::array<Byte, name_bytes> result{};
    if (size == name_bytes)
        std::ranges::copy(View{name->name, size}, result.begin());
    Esys_Free(name);
    (void)Esys_FlushContext(esys, handle);
    require(size == name_bytes, CS_PLATFORM_ERROR);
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

std::array<Byte, name_bytes> current_name(ESYS_CONTEXT* esys) {
    return name_for(esys, create_primary(esys));
}

void verify_reference(const View reference, ESYS_CONTEXT* esys) {
    const auto stored = decode_reference(reference);
    const auto current = current_name(esys);
    require(std::ranges::equal(stored.name, current), CS_WRONG_KEY);
}

NativeCapabilities probe() {
    NativeCapabilities report{.backend = CS_BACKEND_LINUX_TPM,
        .availability = CS_AVAILABILITY_UNAVAILABLE, .reason = CS_UNAVAILABLE,
        .enforced = 0, .reported = 0,
        .unavailable = CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY,
        .native_detail = 0};
    if (!device_present()) {
        report.reason = CS_TPM_MISSING;
        return report;
    }
    try {
        auto context = connect();
        (void)current_name(context->esys);
        report.availability = CS_AVAILABILITY_CANDIDATE;
        report.reason = CS_OK;
        report.enforced = CS_SILENT_OPERATIONS | CS_ENCRYPTION_WITHOUT_AUTHENTICATION;
        report.reported = CS_TPM_2_PRESENT;
        report.unavailable = 0;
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
    const auto name = current_name(context->esys);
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
    verify_reference(reference, context->esys);
    verify_round_trip(reference);
    report.backend = CS_BACKEND_LINUX_TPM;
    report.enforced |= CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY;
}

void protect(const View reference, const Output capsule, const Output key) {
    require(capsule.size() == rsa_bytes && key.size() == key_size, CS_INVALID_ARGUMENT);
    auto context = connect();
    verify_reference(reference, context->esys);
    const auto primary = create_primary(context->esys);
    TPM2B_PUBLIC_KEY_RSA plain{};
    plain.size = static_cast<uint16_t>(key.size());
    std::ranges::copy(key, std::begin(plain.buffer));
    TPMT_RSA_DECRYPT scheme{};
    scheme.scheme = TPM2_ALG_OAEP;
    scheme.details.oaep.hashAlg = TPM2_ALG_SHA256;
    TPM2B_DATA label{};
    TPM2B_PUBLIC_KEY_RSA* encrypted{};
    const auto rc = Esys_RSA_Encrypt(context->esys, primary, ESYS_TR_NONE, ESYS_TR_NONE,
        ESYS_TR_NONE, &plain, &scheme, &label, &encrypted);
    if (rc != TSS2_RC_SUCCESS) {
        (void)Esys_FlushContext(context->esys, primary);
        throw Error{CS_PLATFORM_ERROR, rc};
    }
    if (encrypted->size != capsule.size()) {
        Esys_Free(encrypted);
        (void)Esys_FlushContext(context->esys, primary);
        throw Error{CS_PLATFORM_ERROR};
    }
    std::ranges::copy(View{encrypted->buffer, encrypted->size}, capsule.begin());
    Esys_Free(encrypted);
    (void)Esys_FlushContext(context->esys, primary);
}

void unprotect(const View reference, const View capsule, const Output key) {
    require(capsule.size() == rsa_bytes && key.size() == key_size, CS_INVALID_CIPHERTEXT);
    auto context = connect();
    verify_reference(reference, context->esys);
    const auto primary = create_primary(context->esys);
    TPM2B_PUBLIC_KEY_RSA encrypted{};
    encrypted.size = static_cast<uint16_t>(capsule.size());
    std::ranges::copy(capsule, std::begin(encrypted.buffer));
    TPMT_RSA_DECRYPT scheme{};
    scheme.scheme = TPM2_ALG_OAEP;
    scheme.details.oaep.hashAlg = TPM2_ALG_SHA256;
    TPM2B_DATA label{};
    TPM2B_PUBLIC_KEY_RSA* plain{};
    const auto rc = Esys_RSA_Decrypt(context->esys, primary, ESYS_TR_PASSWORD,
        ESYS_TR_NONE, ESYS_TR_NONE, &encrypted, &scheme, &label, &plain);
    (void)Esys_FlushContext(context->esys, primary);
    if (rc != TSS2_RC_SUCCESS) throw Error{CS_INVALID_CIPHERTEXT, rc};
    if (plain->size != key.size()) {
        Esys_Free(plain);
        throw Error{CS_INVALID_CIPHERTEXT};
    }
    std::ranges::copy(View{plain->buffer, plain->size}, key.begin());
    Esys_Free(plain);
}

void remove(const View reference) {
    // No persistent child is created. The reference contains only the owner
    // hierarchy primary's Name; deletion cannot revoke copies of that reference.
    auto context = connect();
    verify_reference(reference, context->esys);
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
        .delete_key = remove,
        .assessable_capabilities = CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY,
    };
    return value;
}
} // namespace cryptseal
