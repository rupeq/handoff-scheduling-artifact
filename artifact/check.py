"""Offline checks for the 10+4 numerical artifact."""
import argparse
import os
import platform
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent


def inventory():
    manifest = ROOT / "SHA256SUMS"
    files = []
    for path in sorted(ROOT.rglob("*")):
        name = path.relative_to(ROOT)
        if path.is_symlink():
            raise ValueError(f"Unexpected symlink {name}")
        if path.is_dir() or path == manifest or "__pycache__" in name.parts:
            continue
        files.append(f"{sha256(path.read_bytes()).hexdigest()}  {name.as_posix()}\n")
    expected = manifest.read_text(encoding="ascii").splitlines(keepends=True)
    if files != expected:
        raise ValueError("File list or SHA-256 mismatch\n" + "".join(sorted(set(expected) ^ set(files))))
    print(f"PASS integrity of {len(files)} files", flush=True)


def math_examples(out):
    result = subprocess.check_output([sys.executable, "-IBS", str(ROOT / "math/verify.py")])
    if result != (ROOT / "math/expected.txt").read_bytes():
        raise ValueError("Unexpected output for the finite theorem examples")
    if out:
        (out / "theorems.txt").write_bytes(result)
    print("Theorem examples: deletion thresholds, 8,970,390 triple-case tests, "
          "padded control and independent windows OK", flush=True)


def check_byte_model(out):
    # glibc selects its libm routines at process startup. Pin only the byte
    # reconstruction child, keeping the caller and all other checks unchanged.
    if sys.platform == "linux" and platform.machine() == "x86_64":
        env = os.environ.copy()
        setting = "glibc.cpu.hwcaps="
        fields = [f for f in env.get("GLIBC_TUNABLES", "").split(":") if f]
        masks = [f[len(setting):] for f in fields if f.startswith(setting)]
        other = [f for f in fields if not f.startswith(setting)]
        env["GLIBC_TUNABLES"] = ":".join(other + [setting + ",".join(masks + ["-FMA"])])
        print("Byte model: requesting glibc.cpu.hwcaps=-FMA in child", flush=True)
        args = [sys.executable, "-IB", str(ROOT / "src" / "byte_model.py")]
        if out is not None:
            args.append(str(out))
        subprocess.run(args, env=env, check=True)
    else:
        import byte_model
        byte_model.check(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="save results to a new directory outside the package")
    parser.add_argument("--tex", type=Path, help="also check four local source files against a pinned version")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--inventory", action="store_true", help="integrity and optional source check only")
    mode.add_argument("--tables-only", action="store_true", help="skip the NumPy byte model")
    mode.add_argument("--raw", type=Path, help="only verify the two optional local v1 ZIPs and their projections")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Enable assertions by removing -O or -OO")
    if args.out and (args.inventory or args.raw):
        parser.error("--out applies to numerical runs only")
    sys.dont_write_bytecode = True
    inventory()
    sys.path.insert(0, str(ROOT / "src"))
    if args.tex:
        import transcription
        transcription.check(args.tex)
    if args.inventory:
        return
    if args.out and (args.out.resolve().is_relative_to(ROOT) or args.out.exists()):
        parser.error("Use a new output directory outside this package")
    print("Python", sys.version.split()[0], flush=True)
    if not args.tables_only:
        import numpy as np
        print("NumPy", np.__version__, flush=True)
    if args.raw:
        import raw
        raw.check(args.raw)
        return
    if args.out:
        args.out.mkdir(parents=True, exist_ok=False)
    import caps
    import policy
    import replay
    import service
    math_examples(args.out)
    _, table = policy.check(args.out)
    caps.check(args.out)
    service.check(args.out, table)
    replay.check(args.out)
    if args.tables_only:
        print("PASS Tables I-V, Fig. 1 and finite theorem examples. Byte model skipped.")
    else:
        check_byte_model(args.out)
        print("PASS Tables I-V, Fig. 1, finite theorem examples and 24 byte-model hashes.")


if __name__ == "__main__":
    main()
