#!/usr/bin/env python3
"""A small mutation-based fuzzer with crash de-duplication."""
import argparse, hashlib, os, random, re, subprocess
from pathlib import Path

INTERESTING = [0, 1, 2, 3, 15, 16, 17, 32, 64, 127, 128, 255]

def mutate(data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(random.randint(1, 4)):
        op = random.choice(["flip", "interesting", "insert", "delete", "repeat"])
        pos = random.randrange(len(buf)) if buf else 0
        if op == "insert":
            buf[pos:pos] = os.urandom(random.randint(1, 32))
        elif not buf:
            continue
        elif op == "flip":
            buf[pos] ^= 1 << random.randrange(8)
        elif op == "interesting":
            buf[pos] = random.choice(INTERESTING)
        elif op == "delete":
            del buf[pos:pos + random.randint(1, 8)]
        else:
            buf[pos:pos] = buf[pos:pos + 8] * random.randint(2, 6)
    return bytes(buf[:512])

def signature(report: str, code: int) -> str:
    """Identify a crash by its error type and the function it happened in."""
    kind = re.search(r"AddressSanitizer: ([\w-]+)|runtime error: ([^\n]+)", report)
    where = re.search(r" in (handle_\w+|main)\b", report)
    name = next((g for g in kind.groups() if g), "") if kind else f"exit_{code}"
    return f"{name}@{where.group(1) if where else 'unknown'}"

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("target")
    ap.add_argument("-n", "--iterations", type=int, default=3000)
    ap.add_argument("-s", "--seed", type=int, default=1)
    args = ap.parse_args()
    random.seed(args.seed)
    os.urandom = lambda k: random.randbytes(k)  # make runs repeatable

    seeds = [p.read_bytes() for p in sorted(Path("seeds").iterdir())]
    out = Path("crashes"); out.mkdir(exist_ok=True)
    env = {**os.environ, "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1", "ASAN_OPTIONS": "detect_leaks=0"}
    found = {}

    for i in range(args.iterations):
        case = mutate(random.choice(seeds))
        try:
            r = subprocess.run([args.target], input=case, capture_output=True, timeout=2, env=env)
            code, report = r.returncode, r.stderr.decode(errors="replace")
        except subprocess.TimeoutExpired:
            code, report = -1, "timeout"
        if code == 0:
            continue
        sig = signature(report, code)
        if sig not in found:
            found[sig] = i
            name = hashlib.sha1(sig.encode()).hexdigest()[:8]
            (out / f"{name}.bin").write_bytes(case)
            (out / f"{name}.txt").write_text(f"{sig}\n\n{report}")
            print(f"[+] iteration {i}: {sig} -> crashes/{name}.bin")

    print(f"Done: {args.iterations} runs, {len(found)} unique crashes")

if __name__ == "__main__":
    main()
