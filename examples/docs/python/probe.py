from cryptseal import (
    FidoDevice,
    SecureKey,
)
print(SecureKey.probe().capabilities)
for device in FidoDevice.discover():
    print("FIDO2:", device.path, SecureKey.probe_fido(device).capabilities)
