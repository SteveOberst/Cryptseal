from cryptseal import (
    Capability,
    CryptsealError,
    KeyPolicy,
    SecureKey,
    Status,
)
from pathlib import Path

required = (
    Capability.HARDWARE_BACKED | Capability.DEVICE_BOUND |
    Capability.USER_VERIFICATION_REQUIRED
)
policy = KeyPolicy(required)
preflight = SecureKey.probe(policy)
report = preflight.capabilities
if not preflight.can_create():
    print("Explain unavailability:", report.reason, report.native_detail)
else:
    if Path("policy.ref").exists():
        raise FileExistsError("Keep policy.ref or use a new directory")
    # Reported and unknown properties don't satisfy this requirement.
    try:
        with SecureKey.create(label="Policy example", policy=policy) as key:
            with open("policy.ref", "xb") as output:
                output.write(key.reference())
            print("Enrollment succeeded:", key.capabilities())
    except CryptsealError as error:
        if error.status == Status.CANCELLED:
            print("Cancelled; leave existing application state intact")
        elif error.status == Status.SECURITY_POLICY:
            print("Required property wasn't established; keep the policy")
        else:
            raise
