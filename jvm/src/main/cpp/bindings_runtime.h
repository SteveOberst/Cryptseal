#pragma once
#include <cryptseal/cryptseal.h>

#include "report_values.h"
#include <algorithm>
#include <exception>
#include <jni.h>
#include <new>
#include <span>
#include <string>
#include <vector>

namespace {

using Byte = uint8_t;
using Bytes = std::vector<Byte>;
struct Error final : std::exception {
    cs_status status;
    uint32_t native_detail;
    explicit Error(cs_status status, uint32_t detail = 0) : status(status), native_detail(detail) {}
};
void require(bool condition, cs_status status) {
    if (!condition)
        throw Error{status};
}
void wipe(std::span<Byte> bytes) noexcept {
    auto *data = static_cast<volatile Byte *>(bytes.data());
    for (size_t i = 0; i < bytes.size(); ++i)
        data[i] = 0;
}

void raise(JNIEnv *env, cs_status status, uint32_t native_detail = 0) {
    if (status == CS_OK || env->ExceptionCheck())
        return;
    auto error = env->FindClass("io/github/steveoberst/cryptseal/CryptsealException");
    if (!error)
        return;
    auto initializer = env->GetMethodID(error, "<init>", "(ILjava/lang/String;I)V");
    if (!initializer)
        return;
    auto message = env->NewStringUTF(cs_status_message(status));
    if (!message)
        return;
    auto exception = env->NewObject(error, initializer, static_cast<jint>(status), message,
                                    static_cast<jint>(native_detail));
    if (exception)
        env->Throw(static_cast<jthrowable>(exception));
}

void check(cs_status status) {
    if (status != CS_OK)
        throw Error{status, cs_last_native_detail()};
}

template <class Result, class Function> Result jni(JNIEnv *env, Function function) noexcept {
    try {
        return function();
    } catch (const Error &error) {
        raise(env, error.status, error.native_detail);
    } catch (const std::bad_alloc &) {
        raise(env, CS_OUT_OF_MEMORY);
    } catch (...) {
        raise(env, CS_PLATFORM_ERROR);
    }
    return {};
}

cs_key *key(jlong handle) { return reinterpret_cast<cs_key *>(static_cast<uintptr_t>(handle)); }

jlong handle(cs_key *key) { return static_cast<jlong>(reinterpret_cast<uintptr_t>(key)); }

std::string utf8(JNIEnv *env, jstring value) {
    require(value != nullptr, CS_INVALID_ARGUMENT);
    const auto length = env->GetStringLength(value);
    const auto *chars = env->GetStringChars(value, nullptr);
    require(chars != nullptr, CS_OUT_OF_MEMORY);
    std::string result;
    try {
        for (jsize i = 0; i < length; ++i) {
            uint32_t code = chars[i];
            if (code >= 0xD800 && code <= 0xDBFF) {
                require(i + 1 < length && chars[i + 1] >= 0xDC00 && chars[i + 1] <= 0xDFFF,
                        CS_INVALID_ARGUMENT);
                code = 0x10000 + ((code - 0xD800) << 10) + (chars[++i] - 0xDC00);
            } else {
                require(code < 0xDC00 || code > 0xDFFF, CS_INVALID_ARGUMENT);
            }
            if (code <= 0x7F)
                result.push_back(static_cast<char>(code));
            else if (code <= 0x7FF) {
                result.push_back(static_cast<char>(0xC0 | (code >> 6)));
                result.push_back(static_cast<char>(0x80 | (code & 0x3F)));
            } else if (code <= 0xFFFF) {
                result.push_back(static_cast<char>(0xE0 | (code >> 12)));
                result.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                result.push_back(static_cast<char>(0x80 | (code & 0x3F)));
            } else {
                result.push_back(static_cast<char>(0xF0 | (code >> 18)));
                result.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
                result.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                result.push_back(static_cast<char>(0x80 | (code & 0x3F)));
            }
        }
    } catch (...) {
        env->ReleaseStringChars(value, chars);
        throw;
    }
    env->ReleaseStringChars(value, chars);
    require(std::find(result.begin(), result.end(), '\0') == result.end(), CS_INVALID_ARGUMENT);
    return result;
}

jstring javaString(JNIEnv *env, const char *bytes, size_t size) {
    std::vector<jchar> chars;
    chars.reserve(size);
    for (size_t i = 0; i < size;) {
        const auto first = static_cast<uint8_t>(bytes[i++]);
        uint32_t code{};
        size_t continuation{};
        if (first < 0x80)
            code = first;
        else if ((first & 0xE0) == 0xC0) {
            code = first & 0x1F;
            continuation = 1;
        } else if ((first & 0xF0) == 0xE0) {
            code = first & 0x0F;
            continuation = 2;
        } else if ((first & 0xF8) == 0xF0) {
            code = first & 0x07;
            continuation = 3;
        } else
            throw Error{CS_INVALID_ARGUMENT};
        require(i + continuation <= size, CS_INVALID_ARGUMENT);
        for (size_t j = 0; j < continuation; ++j) {
            const auto next = static_cast<uint8_t>(bytes[i++]);
            require((next & 0xC0) == 0x80, CS_INVALID_ARGUMENT);
            code = (code << 6) | (next & 0x3F);
        }
        require(code <= 0x10FFFF && !(code >= 0xD800 && code <= 0xDFFF), CS_INVALID_ARGUMENT);
        if (code <= 0xFFFF)
            chars.push_back(static_cast<jchar>(code));
        else {
            code -= 0x10000;
            chars.push_back(static_cast<jchar>(0xD800 | (code >> 10)));
            chars.push_back(static_cast<jchar>(0xDC00 | (code & 0x3FF)));
        }
    }
    return env->NewString(chars.data(), static_cast<jsize>(chars.size()));
}

struct Input {
    Bytes bytes;
    bool sensitive;
    explicit Input(bool sensitive = false) : sensitive(sensitive) {}
    ~Input() {
        if (sensitive)
            wipe(bytes);
    }

    void read(JNIEnv *env, jbyteArray array, size_t limit) {
        require(array != nullptr, CS_INVALID_ARGUMENT);
        const auto size = env->GetArrayLength(array);
        require(static_cast<size_t>(size) <= limit, CS_LIMIT_EXCEEDED);
        bytes.resize(static_cast<size_t>(size));
        if (size != 0) {
            env->GetByteArrayRegion(array, 0, size, reinterpret_cast<jbyte *>(bytes.data()));
            require(!env->ExceptionCheck(), CS_PLATFORM_ERROR);
        }
    }
};

struct NativeBuffer {
    cs_buffer buffer{};
    ~NativeBuffer() { cs_buffer_free(&buffer); }
    jbyteArray java(JNIEnv *env) const {
        const auto size = static_cast<jsize>(buffer.size);
        auto result = env->NewByteArray(size);
        if (result && size != 0) {
            env->SetByteArrayRegion(result, 0, size, reinterpret_cast<const jbyte *>(buffer.data));
        }
        return result;
    }
};

jbyteArray transform(JNIEnv *env, jlong value, jbyteArray input, jbyteArray aad, bool protect) {
    return jni<jbyteArray>(env, [&] {
        Input context;
        context.read(env, aad, CS_MAX_AAD);
        Input data(protect);
        data.read(env, input, protect ? CS_MAX_PAYLOAD : CS_MAX_CIPHERTEXT);
        NativeBuffer buffer;
        const auto operation = protect ? cs_protect : cs_unprotect;
        check(operation(key(value), data.bytes.data(), data.bytes.size(), context.bytes.data(),
                        context.bytes.size(), &buffer.buffer));
        return buffer.java(env);
    });
}

jbyteArray transformWithPin(JNIEnv *env, jlong value, jbyteArray input, jbyteArray aad,
                            jbyteArray pin, bool protect) {
    return jni<jbyteArray>(env, [&] {
        Input context;
        context.read(env, aad, CS_MAX_AAD);
        Input data(protect);
        data.read(env, input, protect ? CS_MAX_PAYLOAD : CS_MAX_CIPHERTEXT);
        Input secret(true);
        secret.read(env, pin, CS_MAX_PIN);
        NativeBuffer buffer;
        const auto operation = protect ? cs_protect_with_pin : cs_unprotect_with_pin;
        check(operation(key(value), data.bytes.data(), data.bytes.size(), context.bytes.data(),
                        context.bytes.size(), secret.bytes.data(), secret.bytes.size(),
                        &buffer.buffer));
        return buffer.java(env);
    });
}

cs_operation* operationHandle(const jlong handle) noexcept {
    return reinterpret_cast<cs_operation*>(static_cast<uintptr_t>(handle));
}

jbyteArray transformWithOptions(JNIEnv* env, jlong value, jbyteArray input, jbyteArray aad,
                                jlong request, bool protect) {
    return jni<jbyteArray>(env, [&] {
        Input context;
        Input data(protect);
        context.read(env, aad, CS_MAX_AAD);
        data.read(env, input, protect ? CS_MAX_PAYLOAD : CS_MAX_CIPHERTEXT);
        NativeBuffer buffer;
        const auto transform = protect ? cs_protect_with_options : cs_unprotect_with_options;
        check(transform(key(value), data.bytes.data(), data.bytes.size(), context.bytes.data(),
                        context.bytes.size(), operationHandle(request), &buffer.buffer));
        return buffer.java(env);
    });
}

} // namespace
