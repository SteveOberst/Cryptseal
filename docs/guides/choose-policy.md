# Choose a security policy

Use capability evidence to decide which actions your application offers, then
pass its requirements to the actual create or open call. This guide describes
the decision flow; [Capabilities and policy](../capabilities.md) is the field
and mechanism reference.

## Decide what the interface can offer

1. Probe the selected mechanism for the intended policy without showing
   authentication UI. `SecureKey.probe(policy)`, C++ `SecureKey::probe(policy)`, or
   `cs_probe_for_policy()` checks whether the selected path can assess that
   policy before enrollment.
2. If it is unsupported, explain that the mechanism isn't available in this
   build or platform. If it is unavailable, explain `reason` and the available
   native diagnostic. Offer a retry when the environment can change.
3. If it is a candidate, offer an explicit enrollment or unlock attempt under
   your actual required policy.
4. Inspect the result of that operation. Preserve saved state on cancellation
   and don't silently drop a requirement after `SECURITY_POLICY`.

`reported` records provider statements. `unknown()` identifies properties the
report hasn't established or ruled out. Neither set satisfies a requirement.
For example, TPM presence doesn't prove that a particular key is
hardware-backed.
A policy probe can return `CANDIDATE` when the selected path can assess the
remaining requirements during create or open; that report doesn't prove that
`enforced` already covers them.

## Require a property when enrolling

This example requests hardware backing, device binding, and user verification.
It probes for that exact policy before creating a credential. It can display
native UI and saves its opaque reference as `policy.ref` on success. Use a new
sample directory and keep that reference for reopening or explicit cleanup:

::: code-group

<<< @/../examples/docs/c/policy.c{c} [C]

<<< @/../examples/docs/cpp/policy.cpp{cpp} [C++]

<<< @/../examples/docs/python/policy.py{python} [Python]

<<< @/../examples/docs/java/Policy.java{java} [Java]

<<< @/../examples/docs/kotlin/Policy.kt{kotlin} [Kotlin]

:::

After successful enrollment, confirm that `policy.ref` exists. If writing the
reference fails after native creation, the sample cannot complete persistence;
your production integration must handle that failure and credential cleanup.
See [Save and reopen secrets](key-lifecycle.md) for a complete storage flow.

The software fixture reports this composite policy as unavailable because it
cannot assess the strict requirements; each example prints the report and exits
successfully without creating a key. On Windows, a policy requiring
`HARDWARE_BACKED` or `DEVICE_BOUND` selects the Windows Hello plus TPM backend
(backend value 5). Policies without those requirements continue to select the
default Windows Hello backend (value 4). `CANDIDATE` allows enrollment-time
assessment; it does not prove that the resulting key satisfies the policy.
Inspect the key-specific report after creation. If creation returns
`SECURITY_POLICY`, keep the requested policy and don't silently weaken it.
Opening a saved reference always uses its recorded backend; it never upgrades
an existing key to the TPM backend and never falls back to another mechanism.

For existing data, use the same policy with `open`. Keep the original reference
if a stronger policy rejects it. Native interaction and reuse follow the
provider contract described in
[Native verification policy](../security.md#native-verification-policy).
For external FIDO2, require evidence from the selected device and key reports;
device discovery alone doesn't establish strict hardware provenance.

## Verify the application behavior

Test a candidate that succeeds, an unmet requirement, an unavailable provider,
and cancellation. Ensure that each state produces the intended action and that
saved references survive failed unlocks. Physical prompts and their cancellation
need a coordinated hardware test; the software fixture covers API refusal paths.

## Unlock a device-bound vault at startup

For silent unlock, require `SILENT_OPERATIONS`, `HARDWARE_BACKED`, `DEVICE_BOUND`,
and `NON_EXPORTABLE_KEY` in the same policy. Probe and use that policy for both
enrollment and reopen. A vault can pass its randomly generated 32-byte AES key
to `protect`, then store the resulting envelope and opaque reference together.
Use the same associated data on every `unprotect` call for that record. Keep the
recovered key for the session and encrypt the vault's records with your own
authenticated-encryption implementation.

Keep the original record when the selected mechanism is unavailable. An
interactive or password-based mode needs a separate, explicit enrollment or
migration. Keep application permissions in mind when choosing silent unlock:
local software with access to the same underlying provider can unlock silently.
See [Silent storage](../capabilities.md#silent-storage) and
[Retain the original key state](../errors.md#retain-the-original-key-state).
