#!/usr/bin/env python3
"""Download validated public intel into evidence/. All writes stay inside decomp-workspace."""
import os
import urllib.request

OUT = r"G:\workspace\decomp-workspace\evidence"
os.makedirs(OUT, exist_ok=True)

SOURCES = {
    "console_platform_interface_spec.md":
        "https://gist.githubusercontent.com/19h/007f2c547eb7a720227a544d902c0a75/raw",
}


def main():
    for name, url in SOURCES.items():
        path = os.path.join(OUT, name)
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=120) as r:
            data = r.read()
        with open(path, "wb") as f:
            f.write(data)
        print(f"{name}: {len(data)} bytes -> {path}")


if __name__ == "__main__":
    main()
