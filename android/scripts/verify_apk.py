#!/usr/bin/env python3
"""Verify the packaging, signature and manifest of a Lunelle Route APK."""

import argparse
import re
import struct
import subprocess
import zipfile
from pathlib import Path

from build import (
    NATIVE_LIBRARIES,
    NATIVE_TARGETS,
    UNIVERSAL_ABIS,
    apksigner_command,
    build_tools,
    executable,
    run,
)


# ELF class, e_machine, file header and program header for each supported ABI.
ELF32 = (struct.Struct("<16sHHIIIIIHHHHHH"), struct.Struct("<IIIIIIII"))
ELF64 = (struct.Struct("<16sHHIQQQIHHHHHH"), struct.Struct("<IIQQQQQQ"))
ELF_FORMATS = {
    "arm64-v8a": (2, 183, ELF64),
    "armeabi-v7a": (1, 40, ELF32),
    "x86_64": (2, 62, ELF64),
}
LOCAL_HEADER = struct.Struct("<IHHHHHIIIHH")
ZIP_ALIGNMENT = 16384
PT_LOAD = 1
OFFICIAL_RELEASE_CERT_SHA256 = (
    "1089b2d8eca14c9371afcc86c01d1f9d75a22e5b58a8844d03520ebef412b418"
)


def verify_elf(binary, entry, abi):
    name = entry.filename
    elf_class, machine, (elf_header, program_header) = ELF_FORMATS[abi]
    header = binary.read(elf_header.size)
    if len(header) != elf_header.size or header[:7] != b"\x7fELF" + bytes((elf_class, 1, 1)):
        raise ValueError(f"{name}: expected a little-endian ELF for {abi}")
    _, elf_type, elf_machine, _, _, table, _, _, _, entry_size, count, _, _, _ = (
        elf_header.unpack(header)
    )
    if elf_type != 3 or elf_machine != machine:
        raise ValueError(f"{name}: wrong ELF type or machine for {abi}")
    if (entry_size != program_header.size or table < elf_header.size
            or table + count * entry_size > entry.file_size):
        raise ValueError(f"{name}: invalid ELF program header table")
    page_size = NATIVE_TARGETS[abi][1]
    binary.seek(table)
    load_count = 0
    for index in range(count):
        fields = program_header.unpack(binary.read(entry_size))
        if fields[0] != PT_LOAD:
            continue
        if elf_class == 2:
            _, _, offset, address, _, file_size, memory_size, alignment = fields
        else:
            _, offset, address, _, file_size, memory_size, _, alignment = fields
        if (
            alignment < page_size
            or (alignment & (alignment - 1)) != 0
            or (address - offset) % alignment != 0
        ):
            raise ValueError(
                f"{name}: PT_LOAD #{index} has p_align={alignment:#x}, "
                f"offset={offset:#x}, vaddr={address:#x}; expected power-of-two >= {page_size:#x}"
            )
        if file_size > memory_size or offset + file_size > entry.file_size:
            raise ValueError(f"{name}: PT_LOAD #{index} lies outside the ELF payload")
        load_count += 1
    if load_count == 0:
        raise ValueError(f"{name}: no PT_LOAD segments")
    return load_count, page_size


def verify_zip(path, expect_variant=None):
    with zipfile.ZipFile(path) as apk, path.open("rb") as raw:
        entries = apk.infolist()
        if len({entry.filename for entry in entries}) != len(entries):
            raise ValueError("Duplicate ZIP entry names")
        bad_entry = apk.testzip()
        if bad_entry is not None:
            raise ValueError(f"ZIP CRC failure: {bad_entry}")
        print("ZIP CRC: OK", flush=True)
        libraries = {}
        for entry in entries:
            name = entry.filename
            if not (name.startswith("lib/") and name.endswith(".so")):
                continue
            parts = name.split("/")
            if len(parts) != 3 or parts[1] not in ELF_FORMATS:
                raise ValueError(f"Unexpected native library path: {name}")
            _, abi, library = parts
            libraries.setdefault(abi, set()).add(library)
            raw.seek(entry.header_offset)
            header = raw.read(LOCAL_HEADER.size)
            if len(header) != LOCAL_HEADER.size:
                raise ValueError(f"{name}: incomplete ZIP local header")
            signature, _, _, method, *_, name_size, extra_size = LOCAL_HEADER.unpack(header)
            if signature != 0x04034B50:
                raise ValueError(f"{name}: invalid ZIP local header")
            if method != zipfile.ZIP_STORED or entry.compress_type != zipfile.ZIP_STORED:
                raise ValueError(f"{name}: native library must use ZIP_STORED")
            offset = entry.header_offset + LOCAL_HEADER.size + name_size + extra_size
            if offset % ZIP_ALIGNMENT:
                raise ValueError(f"{name}: ZIP data offset {offset:#x} is not 16 KB aligned")
            with apk.open(entry) as binary:
                loads, page_size = verify_elf(binary, entry, abi)
            print(f"{name}: {loads} PT_LOAD at {page_size:#x}, ZIP offset {offset:#x}", flush=True)

        abi_set = frozenset(libraries)
        supported = [frozenset((abi,)) for abi in NATIVE_TARGETS] + [frozenset(UNIVERSAL_ABIS)]
        if abi_set not in supported:
            raise ValueError(f"Unexpected APK ABI set: {', '.join(sorted(abi_set)) or '(none)'}")
        if expect_variant is not None:
            expected_set = (
                frozenset(UNIVERSAL_ABIS)
                if expect_variant == "universal"
                else frozenset((expect_variant,))
            )
            if abi_set != expected_set:
                raise ValueError(
                    f"Expected ABI set {sorted(expected_set)}, got {sorted(abi_set)}"
                )
        for abi, names in libraries.items():
            if names != set(NATIVE_LIBRARIES):
                raise ValueError(f"{abi}: expected {', '.join(NATIVE_LIBRARIES)}")


def verify_badging(tools, path):
    result = run(executable(tools, "aapt2"), "dump", "badging", path,
                 capture_output=True, encoding="utf-8", errors="replace")
    package = re.search(r"^package: (.+)$", result.stdout, re.MULTILINE)
    fields = dict(re.findall(r"(\w+)='([^']*)'", package[1])) if package else {}
    if fields.get("name") != "app.lunelle.route" or int(fields.get("versionCode", "0")) < 9:
        raise ValueError(f"Unexpected package name or versionCode: {fields}")
    sdk = dict(re.findall(r"^(\w+):'([^']*)'$", result.stdout, re.MULTILINE))
    minimum = sdk.get("minSdkVersion", sdk.get("sdkVersion", "(missing)"))
    target = sdk.get("targetSdkVersion", "(missing)")
    if minimum != "29" or target != "35":
        raise ValueError(f"Expected minSdk=29 and targetSdk=35, got minSdk={minimum}, targetSdk={target}")
    print(f"Manifest: {fields['name']} {fields.get('versionName', '')} "
          f"(versionCode={fields['versionCode']}, minSdk=29, targetSdk=35)", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument(
        "--expect-variant",
        choices=(*NATIVE_TARGETS, "universal"),
        help="require exact ABI set matching the named build variant",
    )
    parser.add_argument(
        "--release",
        action="store_true",
        help="require the official Lunelle Route release signing certificate SHA-256",
    )
    parser.add_argument(
        "--expected-cert-sha256",
        help="require a specific signer certificate SHA-256 fingerprint (64 hex chars)",
    )
    args = parser.parse_args()
    path = args.apk.resolve()
    expected_cert = (
        args.expected_cert_sha256.lower()
        if args.expected_cert_sha256
        else (OFFICIAL_RELEASE_CERT_SHA256 if args.release else None)
    )
    try:
        tools = build_tools()
        run(executable(tools, "zipalign"), "-c", "-P", "16", "4", path)
        print("zipalign -c -P 16 4: OK", flush=True)
        verify_zip(path, args.expect_variant)
        sig = run(
            *apksigner_command(tools),
            "verify",
            "--min-sdk-version",
            "29",
            "--max-sdk-version",
            "36",
            "--print-certs",
            path,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        print(sig.stdout.rstrip(), flush=True)
        if expected_cert:
            found = [
                m.lower()
                for m in re.findall(
                    r"certificate SHA-256 digest:\s*([0-9a-fA-F]{64})", sig.stdout
                )
            ]
            if found != [expected_cert]:
                raise ValueError(
                    f"Signer SHA-256 mismatch: expected [{expected_cert}], got {found}"
                )
            print(f"Signer SHA-256 match: OK ({expected_cert[:16]}...)", flush=True)
        verify_badging(tools, path)
    except (OSError, ValueError, RuntimeError, struct.error, subprocess.CalledProcessError,
            zipfile.BadZipFile) as error:
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            print(error.stderr.rstrip(), flush=True)
        parser.exit(1, f"APK verification failed: {error}\n")
    print(f"Verified {path}", flush=True)


if __name__ == "__main__":
    main()
