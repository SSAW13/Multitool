"""Package an explicit allowlist. Run from the repository root with Python 3.11+."""
from argparse import ArgumentParser
import hashlib
from pathlib import Path
import tarfile
import tomllib
import zipfile


def package(platform, build_dir, tag):
    version = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    if tag and tag != f"v{version}":
        raise SystemExit(f"Tag {tag} does not match Cargo.toml version {version}")
    windows = platform == "windows"
    exe = ".exe" if windows else ""
    files = {f"{name}{exe}": build_dir / f"{name}{exe}" for name in ("multitool", "mt-capture")}
    files.update({name: Path(name) for name in (
        "README.md", "CHANGELOG.md", "fixtures/demo.pcap", "fixtures/demo.pcapng",
    )})
    if not windows:
        files["scripts/check-loopback.py"] = Path("scripts/check-loopback.py")
    if any(not v.is_file() or v.is_symlink() for v in files.values()):
        raise SystemExit("Missing or linked distribution file")
    dest = Path("dist")
    dest.mkdir(exist_ok=True)
    name = f"multitool-{version}-{platform}-x64"
    archive = dest / (name + (".zip" if windows else ".tar.gz"))
    if windows:
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as out:
            for path, src in files.items():
                out.write(src, name + "/" + path)
    else:
        with tarfile.open(archive, "w:gz", format=tarfile.GNU_FORMAT) as out:
            for path, src in files.items():
                info = out.gettarinfo(str(src), arcname=name + "/" + path)
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                info.mode = 0o755 if path in ("multitool", "mt-capture", "scripts/check-loopback.py") else 0o644
                with src.open("rb") as stream:
                    out.addfile(info, stream)
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    (dest / (archive.name + ".sha256")).write_bytes(f"{checksum}  {archive.name}\n".encode())
    print(archive, checksum)


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("platform", choices=("linux", "windows"))
    parser.add_argument("--build-dir", type=Path, default=Path("target/release"))
    parser.add_argument("--tag")
    package(**vars(parser.parse_args()))
