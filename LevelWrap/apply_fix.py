#!/usr/bin/env python3
"""Apply the exact production-code hunk of upstream LevelDB commit 29465588d3
to the vendored vulnerable v1.23 table/block.cc.  Used only to build the fixed
comparison binary for the differential PoC."""
import sys

VULN = (
    "  if (static_cast<uint32_t>(limit - p) < (*non_shared + *value_length)) {\n"
    "    return nullptr;\n"
    "  }\n"
)
FIX = (
    "  if (static_cast<uint32_t>(limit - p) < *non_shared ||\n"
    "      static_cast<uint32_t>(limit - p) - *non_shared < *value_length) {\n"
    "    return nullptr;\n"
    "  }\n"
)


def main():
    if len(sys.argv) != 3:
        print("usage: apply_fix.py <vulnerable block.cc> <fixed block.cc>")
        return 2
    src_path, dst_path = sys.argv[1], sys.argv[2]
    with open(src_path) as f:
        src = f.read()
    count = src.count(VULN)
    if count != 1:
        print(f"unexpected vulnerable pattern count: {count}")
        return 1
    with open(dst_path, "w") as f:
        f.write(src.replace(VULN, FIX))
    print("applied upstream 29465588 DecodeEntry length-check fix to", dst_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
