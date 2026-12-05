# RocksWrap — RocksDB wide-column V2 decoder integer-overflow → out-of-bounds read (0-day)

| | |
|---|---|
| **Product** | [facebook/rocksdb](https://github.com/facebook/rocksdb) (RocksDB) — ~32k★, the embedded storage engine behind MyRocks, CockroachDB, TiKV, YugabyteDB and many services |
| **Version** | **v11.14.0** (latest release, 2026-11-05) and earlier — vulnerable; fix committed 2026-11-25, **unreleased** |
| **CVSS (v3.1)** | **6.2 MEDIUM** — `CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` |
| **CWE** | CWE-190 (integer overflow / wraparound) → CWE-125 (out-of-bounds read) |
| **Fix commit** | [`c81f7fe`](https://github.com/facebook/rocksdb/commit/c81f7fe2b5492565683929257078707227cf3207) — *"Fix out-of-bounds read in wide column V2 decoding"* (PR #15778, Meta D134277735, `landed-with-radar-review`) |

## Root cause

`WideColumnSerialization::DeserializeV2Impl()` (in `db/wide/wide_column_serialization.cc`)
reads a "skip info" header of three `uint32_t` varints giving the byte sizes of three
sections of a wide-column entity (the V2 encoding used for entities with blob-backed
columns). It sums those three sizes to check that the sections fit in the input:

```c
// v11.14.0, lines 379-381
const size_t metadata_size =
    name_sizes_bytes + value_sizes_bytes + names_bytes;   // 32-bit addition!
if (input.size() < metadata_size) {
  return Status::Corruption("Error decoding wide column sections");
}
```

All three operands are `uint32_t`, so the addition is performed in **32-bit arithmetic**
and only then widened to `size_t`. A corrupt entity can hold sizes whose *real* sum exceeds
`UINT32_MAX`; the 32-bit sum wraps to a small number, the "fits" check passes, and the
decoder then builds section pointers from the *real* (huge) sizes:

```c
// v11.14.0, lines 388-389
const char* s4 = input.data();
const char* s4_limit = s4 + name_sizes_bytes;   // s4 + 0xFFFFFFF0  (~4 GiB past)
const char* s5 = s4_limit;
...
// line 410 — dereferences s5, ~4 GiB past the end of the entity
const char* s5_next = GetVarint32Ptr(s5, s5_limit, &vs);   // <-- OOB read
```

The fix sums the three sizes in `uint64_t` so the wrap cannot happen and the corrupt
entity is rejected as `Status::Corruption`.

## Exploit chain

1. Attacker crafts an 11-byte corrupt V2 entity (see `poc.cc`): `version=2`, `num_columns=1`,
   `name_sizes_bytes=0xFFFFFFF0`, `value_sizes_bytes=0x11`, `names_bytes=0`, one column type
   byte (`kTypeValue`) and one name-size byte. Real sum = 2^32 + 1 → 32-bit sum = 1.
2. The entity reaches any reader that decodes V2 entities through `Deserialize()`:
   `GetEntity()`, iterators, compaction, merge on a corrupt block whose CRC32 still matches,
   `SstFileReader` on a crafted file, or entities from remote compaction.
3. `DeserializeV2Impl()` passes the wrapped "sections fit" check, sets `s5 = input + 0xFFFFFFF0`,
   and `GetVarint32Ptr` dereferences it → **out-of-bounds read ~4 GiB past the buffer → SIGSEGV**.

```
entity bytes (11): 02 01 f0 ff ff ff 0f 11 00 01 01
```

The fix commit's own words: *"The section pointers are then built from the real sizes and point
about 4 GB past the end of the input. The decoder reads the next varint from there. The result
is an out-of-bounds read, and in practice a crash (SIGSEGV)."*

The same commit also fixes two related corrupt-entity DoS paths: `DeserializeV1()` reserving
~128 GiB for a bogus 0xFFFFFFFF column count (→ `std::bad_alloc`), and four 32-bit
`size_t`-wrap checks that could yield a name/value slice running past the end of the input.

## Exploitability assessment (honest)

- **Reachability**: not a direct network primitive — RocksDB is a library. The vulnerable code
  runs whenever an untrusted/attacker-influenced wide-column entity is decoded: a crafted SST
  file read via `SstFileReader`, a corrupt block whose CRC32 (non-cryptographic) still matches,
  replication/restore from an untrusted source, or remote-compaction results from an untrusted
  worker. Data written by RocksDB itself is *not* affected (its own serializer always writes
  matching sizes, and `PutEntity()` rejects entities > `UINT32_MAX`).
- **Impact**: the OOB access is a **read** ~4 GiB beyond a small buffer — on a normal 64-bit
  address space this is unmapped and terminates the process (SIGSEGV). It is a crash / DoS, not
  code execution and not a demonstrated info leak.
- **Severity**: MEDIUM. A real memory-safety bug in a foundational storage engine with a genuine
  (if conditional) attacker-controlled input path, but the demonstrated effect is a crash.
- **Preconditions**: the attacker must be able to supply a corrupt wide-column entity to a
  RocksDB reader (e.g. an imported/restored/replicated SST file). No privileges needed; the
  entity is trivially crafted (11 bytes).

## Run instructions

```
bash run.sh
```

Expected output: the vulnerable decoder (`poc_vuln`) prints the entity trace then dies with
`Segmentation fault` (exit 139), while the fixed decoder (`poc_fixed`) prints
`[+] decoder REJECTED the corrupt entity: Error decoding wide column sections` and exits 0.

Build the two variants manually with:

```
/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig c++ -O0 -o poc_vuln poc.cc
/home/millie/tools/toolchain/zig-linux-x86_64-0.14.0/zig c++ -O0 -DFIXED -o poc_fixed poc.cc
```

## Self-critique (3 ways this trigger might NOT work, and how each was checked)

1. **"The crash is an artifact of the port, not the real code."** — `poc.cc` copies
   `DeserializeV2Impl`, `GetVarint32Ptr`, and the section-pointer setup verbatim from tag
   v11.14.0; the only compile-time difference is the `size_t` vs `uint64_t` sum, which is the
   exact upstream fix. The 11-byte trigger entity is constructed with RocksDB's own
   `EncodeVarint32` and matches the sizes named in the fix commit (`0xFFFFFFF0`, `0x11`, `0`).
2. **"The corrupt entity is rejected before the vulnerable line."** — checked against the real
   v11.14.0 source: with the wrapped sum = 1 and one trailing byte, `input.size() < metadata_size`
   is `1 < 1` = false, so the check passes and execution reaches the `GetVarint32Ptr(s5, …)`
   OOB read (verified by the SIGSEGV in the vulnerable build and the clean `Corruption` return
   in the fixed build).
3. **"It's only a crash, so not a real finding / inflated impact."** — severity is honestly
   capped at MEDIUM (6.2, local crafted-file DoS); the README does not claim RCE or info leak.
   A crash of a shared storage service from attacker-influenced input is a genuine availability
   boundary violation, and the fix is a textbook CWE-190 → CWE-125 that would be rated higher if
   the corrupted entity could cross a network boundary in a given deployment (e.g. remote
   compaction from an untrusted worker).
