from pathlib import Path

def require_absent(*paths):
    if any(Path(path).exists() for path in paths):
        raise FileExistsError("Use a separate empty directory for enrollment")

def read(path):
    with open(path, "rb") as file:
        data = file.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("Sample files are limited to 1 MiB")
    return data

def write_new(path, data):
    with open(path, "xb") as file:
        file.write(data)
