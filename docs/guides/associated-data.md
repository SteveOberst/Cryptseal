# Bind records to their context

Use associated data (AAD) to authenticate a record identifier or format version
with the ciphertext. AAD stays readable. To bind a ciphertext to a record, derive
the expected identifier from the record your application requested. For example,
use the account ID and setting name from the lookup. If the application takes
the identifier from the stored record alone, replacing the whole record can also
replace the identifier it checks.

With an already open encryption key, pass the same bytes to both operations:

::: code-group

```c [C]
cs_buffer ciphertext = {0}, plaintext = {0};
const uint8_t aad[] = "settings:1:account-42";
const uint8_t data[] = {1, 2, 3};
cs_status status = cs_protect(key, data, sizeof(data),
        aad, sizeof(aad) - 1, &ciphertext);
if (status == CS_OK)
    status = cs_unprotect(key, ciphertext.data, ciphertext.size,
            aad, sizeof(aad) - 1, &plaintext);
/* Check status before using plaintext; release both ABI buffers. */
cs_buffer_free(&plaintext);
cs_buffer_free(&ciphertext);
```

```cpp [C++]
const cryptseal::ByteBuffer aad{'s', ':', '1'};
const cryptseal::ByteBuffer data{1, 2, 3};
const auto ciphertext = key.protect(data, aad);
const auto plaintext = key.unprotect(ciphertext, aad);
if (plaintext != data) throw std::runtime_error("Recovered bytes differ");
```

```python [Python]
aad = b"settings:1:account-42"
ciphertext = key.protect(b"private setting", aad=aad)
plaintext = key.unprotect(ciphertext, aad=aad)
assert plaintext == b"private setting"
```

```java [Java]
byte[] aad = "settings:1:account-42".getBytes(
        java.nio.charset.StandardCharsets.UTF_8);
byte[] ciphertext = key.protect(new byte[]{1, 2, 3}, aad);
byte[] plaintext = key.unprotect(ciphertext, aad);
if (!java.util.Arrays.equals(plaintext, new byte[]{1, 2, 3})) {
    throw new IllegalStateException("Recovered bytes differ");
}
```

```kotlin [Kotlin]
val aad = "settings:1:account-42".toByteArray()
val ciphertext = key.protect(byteArrayOf(1, 2, 3), aad)
val plaintext = key.unprotect(ciphertext, aad)
check(plaintext.contentEquals(byteArrayOf(1, 2, 3)))
```

:::

Confirm that decryption succeeds with the original AAD. Changing the AAD,
ciphertext, or authentication tag produces `INVALID_CIPHERTEXT`; the API does
not return unauthenticated plaintext. AAD is limited to 1 MiB per record.

For durable storage of the reference, ciphertext, and context, see
[Key lifecycle](key-lifecycle.md).
