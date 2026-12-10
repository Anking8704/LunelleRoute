#!/usr/bin/env python3
"""Build Lunelle Route with the Android SDK/NDK, JDK 17+ and the pinned CMFA core."""

import argparse
import hashlib
import os
import platform
import re
import shutil
import subprocess
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "AndroidManifest.xml"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
CMFA_RELEASE = "2.11.37"
CMFA_URL = (
    "https://github.com/MetaCubeX/ClashMetaForAndroid/releases/download/"
    f"v{CMFA_RELEASE}"
)
CMFA_DIGESTS = {
    "arm64-v8a": "84be4f17a166a966828f1674a5e9a063211e855c6d066d660c72fc7489b053a4",
    "armeabi-v7a": "8ff060ec3a0905e4e42b6a8e2aa3ddfcda84cb147e5d2940096b3800d8665538",
    "x86_64": "816acdd7a5abcd397efc6ebac9b76c2a563e851565996795161f4c33233bf178",
}
NATIVE_TARGETS = {
    "arm64-v8a": ("aarch64-linux-android", 16384),
    "armeabi-v7a": ("armv7a-linux-androideabi", 4096),
    "x86_64": ("x86_64-linux-android", 16384),
}
UNIVERSAL_ABIS = ("arm64-v8a", "armeabi-v7a")
NATIVE_LIBRARIES = ("libclash.so", "liblunelle.so")
CMFA_ASSETS = ("geoip.metadb", "geosite.dat", "ASN.mmdb", "BundleMRS.7z")
MAVEN = "https://repo.maven.apache.org/maven2"
JAVA_DEPENDENCIES = (
    (
        "snakeyaml-2.3.jar",
        "org/yaml/snakeyaml/2.3",
        "63a76fe66b652360bd4c2c107e6f0258daa7d4bb492008ba8c26fcd230ff9146",
    ),
    (
        "okhttp-3.14.9.jar",
        "com/squareup/okhttp3/okhttp/3.14.9",
        "2570fab55515cbf881d7a4ceef49fc515490bc027057e666776a2832465aeca0",
    ),
    (
        "okio-1.17.2.jar",
        "com/squareup/okio/okio/1.17.2",
        "f80ce42d2ffac47ad4c47e1d6f980d604d247ceb1a886705cf4581ab0c9fe2b8",
    ),
)


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def executable(directory, name):
    return directory / (name + (".exe" if os.name == "nt" else ""))


def sdk_home():
    configured = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if configured:
        return Path(configured).expanduser()
    if os.name == "nt":
        local = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local"))
        default = local / "Android/Sdk"
    else:
        default = Path.home() / "Android/Sdk"
    if default.is_dir():
        return default
    raise ValueError("Set ANDROID_HOME or ANDROID_SDK_ROOT to the Android SDK directory.")


def build_tools():
    configured = os.environ.get("BUILD_TOOLS")
    return Path(configured) if configured else sdk_home() / "build-tools/35.0.0"


def java_tool(name):
    if os.environ.get("JAVA_HOME"):
        return executable(Path(os.environ["JAVA_HOME"]) / "bin", name)
    path = shutil.which(name)
    if path is None:
        raise ValueError(f"Set JAVA_HOME or add {name} to PATH.")
    return Path(path)


def ndk_clang(sdk):
    system = platform.system().lower()
    if system not in ("windows", "linux") or platform.machine().lower() not in ("amd64", "x86_64"):
        raise ValueError(f"Unsupported NDK host: {platform.system()} {platform.machine()}")
    configured = os.environ.get("ANDROID_NDK_HOME") or os.environ.get("ANDROID_NDK_ROOT")
    if configured:
        ndk = Path(configured).expanduser()
    else:
        versions = [
            path for path in (sdk / "ndk").glob("*")
            if path.is_dir() and re.fullmatch(r"\d+(?:\.\d+)*", path.name)
        ]
        ndk = max(versions, key=lambda path: tuple(map(int, path.name.split("."))),
                  default=sdk / "ndk-bundle")
    clang = executable(ndk / "toolchains/llvm/prebuilt" / f"{system}-x86_64/bin", "clang")
    if not clang.is_file():
        raise ValueError(f"NDK clang not found at {clang}. Set ANDROID_NDK_HOME.")
    return clang


def apksigner_command(tools):
    return java_tool("java"), "-jar", tools / "lib/apksigner.jar"


def check_digest(path, expected):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest() != expected:
        raise ValueError(f"Invalid SHA-256 for {path}: expected {expected}, got {digest.hexdigest()}")


def artifact(cache, name, url, expected):
    path = cache / name
    if path.is_file():
        check_digest(path, expected)
        return path
    with tempfile.TemporaryDirectory(dir=cache) as directory:
        download = Path(directory) / name
        with urllib.request.urlopen(url, timeout=180) as source, download.open("wb") as output:
            shutil.copyfileobj(source, output)
        check_digest(download, expected)
        download.replace(path)
    return path


def compile_native(clang, min_sdk, abi, upstream, directory):
    directory.mkdir(parents=True)
    with zipfile.ZipFile(upstream) as source:
        with source.open(f"lib/{abi}/libclash.so") as library:
            with (directory / "libclash.so").open("wb") as output:
                shutil.copyfileobj(library, output)
    target, page_size = NATIVE_TARGETS[abi]
    run(clang, f"--target={target}{min_sdk}", "-O2", "-Werror", "-Wall",
        "-D__BIONIC_NO_PAGE_SIZE_MACRO", "-shared", "-fPIC", ROOT / "native/core.c",
        "-L", directory, "-lclash", f"-Wl,-z,max-page-size={page_size}",
        f"-Wl,-z,common-page-size={page_size}", "-Wl,-z,defs", "-o",
        directory / "liblunelle.so")
    print(f"Compiled liblunelle.so for {abi}", flush=True)


def compile_app(work, tools, android, min_sdk, jars):
    generated = work / "gen"
    classes = work / "classes"
    dex = work / "dex"
    for directory in (generated, classes, dex):
        directory.mkdir()
    aapt2 = executable(tools, "aapt2")
    run(aapt2, "compile", "--dir", ROOT / "res", "-o", work / "res.zip")
    run(aapt2, "link", "-I", android, "--manifest", MANIFEST, "--java", generated,
        "-o", work / "app.apk", work / "res.zip")
    classpath = os.pathsep.join(str(path) for path in (android, *jars))
    run(java_tool("javac"), "-encoding", "UTF-8", "--release", "8",
        "-cp", classpath, "-d", classes, *sorted((ROOT / "src").rglob("*.java")),
        *sorted(generated.rglob("*.java")))
    run(java_tool("jar"), "cf", work / "classes.jar", "-C", classes, ".")
    run(java_tool("java"), "-cp", tools / "lib/d8.jar", "com.android.tools.r8.D8",
        "--release", "--min-api", min_sdk, "--lib", android, "--output", dex,
        work / "classes.jar", *jars)


def package_app(work, abis, upstream):
    with zipfile.ZipFile(work / "app.apk", "a") as apk, zipfile.ZipFile(upstream) as source:
        for dex in sorted((work / "dex").glob("classes*.dex")):
            apk.write(dex, dex.name, compress_type=zipfile.ZIP_DEFLATED)
        for abi in abis:
            for name in NATIVE_LIBRARIES:
                entry = f"lib/{abi}/{name}"
                apk.write(work / entry, entry, compress_type=zipfile.ZIP_STORED)
        for name in CMFA_ASSETS:
            entry = f"assets/{name}"
            apk.writestr(entry, source.read(entry), compress_type=zipfile.ZIP_DEFLATED)
        for path in (ROOT / "LICENSE", *sorted((ROOT / "licenses").glob("*"))):
            apk.write(path, f"assets/licenses/{path.name}", compress_type=zipfile.ZIP_DEFLATED)


def signing_key(cache, release_key):
    if release_key:
        return release_key, os.environ.get("ROUTE_ALIAS", "route"), "ROUTE_KS_PASS", os.environ
    key = cache / "dev-debug.p12"
    alias = "lunelle-route-dev"
    password_var = "ROUTE_DEV_KS_PASS"
    env = {**os.environ, password_var: "android"}
    if not key.is_file():
        with tempfile.TemporaryDirectory(dir=cache) as directory:
            generated_key = Path(directory) / key.name
            run(java_tool("keytool"), "-genkeypair", "-storetype", "PKCS12",
                "-keystore", generated_key, "-alias", alias, "-storepass:env", password_var,
                "-keyalg", "RSA", "-keysize", "2048", "-validity", "3650",
                "-dname", "CN=Lunelle Route Development", env=env)
            try:
                # Keep the first development key when two builds start together.
                os.link(generated_key, key)
            except FileExistsError:
                pass
    return key, alias, password_var, env


def build(variant, release_key):
    manifest = ET.parse(MANIFEST).getroot()
    version = manifest.attrib[ANDROID_NS + "versionName"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", version):
        raise ValueError(f"Manifest versionName is not safe for an APK filename: {version!r}")
    min_sdk = int(manifest.find("uses-sdk").attrib[ANDROID_NS + "minSdkVersion"])
    sdk = sdk_home()
    tools = build_tools()
    android = Path(os.environ.get("ANDROID_JAR", sdk / "platforms/android-35/android.jar"))
    clang = ndk_clang(sdk)
    cache = Path(os.environ.get("ROUTE_CACHE", ROOT / ".cache"))
    cache.mkdir(parents=True, exist_ok=True)
    output_dir = ROOT / "build" / variant
    output_dir.mkdir(parents=True, exist_ok=True)
    abis = UNIVERSAL_ABIS if variant == "universal" else (variant,)
    upstreams = {
        abi: artifact(cache, f"cmfa-{abi}.apk",
                      f"{CMFA_URL}/cmfa-{CMFA_RELEASE}-meta-{abi}-release.apk", CMFA_DIGESTS[abi])
        for abi in abis
    }
    jars = [artifact(cache, name, f"{MAVEN}/{maven_dir}/{name}", expected)
            for name, maven_dir, expected in JAVA_DEPENDENCIES]
    key, alias, password_var, env = signing_key(cache, release_key)
    suffix = "" if release_key else "-dev"
    output = output_dir / f"LunelleRoute-{version}-{variant}{suffix}.apk"
    with tempfile.TemporaryDirectory(dir=output_dir) as directory:
        work = Path(directory)
        for abi in abis:
            compile_native(clang, min_sdk, abi, upstreams[abi], work / "lib" / abi)
        compile_app(work, tools, android, min_sdk, jars)
        package_app(work, abis, upstreams[abis[0]])
        zipalign = executable(tools, "zipalign")
        signer = apksigner_command(tools)
        run(zipalign, "-P", "16", "-f", "4", work / "app.apk", work / "aligned.apk")
        run(*signer, "sign", "--v4-signing-enabled", "false", "--ks", key,
            "--ks-key-alias", alias, "--ks-pass", f"env:{password_var}", "--out",
            work / output.name, work / "aligned.apk", env=env)
        run(*signer, "verify", "--verbose", work / output.name)
        run(zipalign, "-c", "-P", "16", "4", work / output.name)
        (work / "classes.jar").replace(output_dir / "classes.jar")
        (work / output.name).replace(output)
    print(output, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("abi", nargs="?", default="arm64-v8a",
                        choices=(*NATIVE_TARGETS, "universal"))
    parser.add_argument("--dev-sign", action="store_true",
                        help="always use the local development key and -dev APK suffix")
    args = parser.parse_args()
    if args.dev_sign:
        release_key = None
    else:
        release_key = os.environ.get("ROUTE_KEYSTORE")
        if release_key and not os.environ.get("ROUTE_KS_PASS"):
            parser.error("Set ROUTE_KS_PASS for the configured ROUTE_KEYSTORE.")
        if not release_key and os.environ.get("ROUTE_DEV_SIGN") != "1":
            parser.error("Set ROUTE_KEYSTORE for release signing or opt in with --dev-sign.")
    try:
        build(args.abi, release_key)
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Build failed: {error}\n")


if __name__ == "__main__":
    main()
