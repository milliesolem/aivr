# LevelWrap — LevelDB SSTable entry-length integer overflow to out-of-bounds heap read

LevelDB's block decoder validates the combined key/value body length using a 32-bit addition:

```cpp
if (static_cast<uint32_t>(limit - p) < (*non_shared + *value_length)) {
    return nullptr;
}
```

Both lengths are attacker-controlled `uint32_t` varints read from an SSTable block. With
`non_shared = 1` and `value_length = 0xffffffff`, the sum wraps to `0`, so the check compares the
remaining buffer size against zero and accepts the entry. `Block::Iter::ParseNextKey()` then builds
`value_ = Slice(p + non_shared, value_length)`: a `Slice` of length `4,294,967,295` over a small
heap block. Any iterator consumer that reads or copies the returned value performs an
out-of-bounds heap read (deterministic SIGSEGV / process crash; possible memory disclosure if the
application reflects iterator values).

| | |
|---|---|
| **Product / version** | Google LevelDB (`google/leveldb`) **v1.23** (latest release, tag `99b3c03b`); fixed on `main` by commit `29465588d3` (no fixed release tag as of 2026-12-29) |
| **CVSS** | 5.5 MEDIUM — `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H` |
| **CWE** | CWE-190 integer overflow (leading to CWE-125 out-of-bounds read) |

Fix commit: [`29465588d3dfdc80fba5e198037582b8fdb5dd60`](https://github.com/google/leveldb/commit/29465588d3dfdc80fba5e198037582b8fdb5dd60)
— "Prevent potential integer overflow when validating block entry lengths." (2026-11-12)

## The vulnerability

`LevelDB::DecodeEntry()` in `table/block.cc` decodes the three varint32 fields of a block entry
(`shared`, `non_shared`, `value_length`). In v1.23 it validates the entry with:

```cpp
// table/block.cc:71-74 (v1.23)
if (static_cast<uint32_t>(limit - p) < (*non_shared + *value_length)) {
    return nullptr;
}
return p;
```

The addition `*non_shared + *value_length` is performed in `uint32_t`. A crafted block containing:

- `shared = 0`
- `non_shared = 1`
- `value_length = 0xffffffff`

makes the sum `0x100000000 mod 2^32 = 0`. Because the block has 57 bytes remaining before the
restart array, `57 < 0` is false and `DecodeEntry` returns a valid pointer. `Block::Iter::
ParseNextKey()` (`table/block.cc:251-271` in the fix commit; `251-270` in v1.23) then executes:

```cpp
key_.resize(shared);
key_.append(p, non_shared);
value_ = Slice(p + non_shared, value_length);   // value_length = 0xffffffff
```

The iterator is reported `Valid()` and its `value()` is a 4 GiB slice starting inside a 72-byte
heap block. Reading the last byte (`value.data()[value.size() - 1]`) segfaults.

The fix checks the lengths in two steps without allowing wraparound:

```cpp
// table/block.cc:71-73 after 29465588
if (static_cast<uint32_t>(limit - p) < *non_shared ||
    static_cast<uint32_t>(limit - p) - *non_shared < *value_length) {
    return nullptr;
}
```

With the fix, the same block entry is rejected and the iterator reports
`Corruption: bad entry in block`.

## Exploit chain

1. Attacker constructs an SSTable file (`TableBuilder` format): footer with table magic, an index
   block pointing at a data block, and a data block containing the crafted `shared=0`,
   `non_shared=1`, `value_length=0xffffffff` entry. Both blocks carry valid masked CRC32C trailers
   so all checksum verification passes.
2. Victim/application opens or imports the SSTable and reads through the normal LevelDB API:
   `Table::Open()` → `Table::NewIterator()` → `TwoLevelIterator::Seek()` → `BlockReader()` →
   `Block::Iter::Seek()`/`ParseNextKey()` → `DecodeEntry()`.
3. The wrapped length check accepts the entry; `Iterator::value()` exposes a slice with size
   `4294967295` over the 72-byte data block.
4. Reading/copying the value walks beyond the heap allocation and crashes (SIGSEGV).

## The PoC

`harness.cc` builds the crafted SSTable using LevelDB's own `BlockBuilder`, `BlockHandle`,
`Footer`, and `util/crc32c.h`, then drives the **real** vendored LevelDB v1.23 parser
(`vendor/leveldb/`) via `Table::Open` and `Table::NewIterator`. `run.sh`:

1. Copies the vendored v1.23 `table/block.cc` and uses `apply_fix.py` to apply the exact production
   hunk of upstream commit `29465588` (the two-step bounds check) to `build/block_fixed.cc`.
2. Compiles two harness binaries with `clang++`: one linked against the vulnerable v1.23
   `table/block.cc`, one against the fixed `block.cc`.
3. Runs both against the crafted SSTable:
   - **vulnerable v1.23**: `ITERATOR_VALID key=a value_size=4294967295 status=OK`, and a child
     reading the last byte of the forged slice exits with `OOB_READ_SIGNAL=11`.
   - **fixed 29465588 check**: `ITERATOR_INVALID status=Corruption: bad entry in block`.

## Run

```bash
bash run.sh
```

Expected final line:

```
EXPLOIT_MARKER: LEVELDB-ENTRY-LENGTH-OVERFLOW-CONFIRMED ...
```

(No network access is needed; `build/` contains generated binaries and is removed before commit.)

## Exploitability assessment

The PoC demonstrates the exact parser bug in the real library: a crafted SSTable with valid CRCs
and footer magic bypasses `DecodeEntry` bounds validation and produces a 4 GiB value slice from a
72-byte allocation, causing an out-of-bounds heap read / SIGSEGV. A realistic attack requires the
victim application to open an untrusted LevelDB table file (imported database, synced snapshot,
backup, user-supplied table, etc.); applications that only open tables they created themselves are
not exposed. Threat model is therefore local/untrusted-file with user interaction (`AV:L/UI:R`),
and the demonstrated impact is denial of service via process crash, with potential memory
disclosure if the application returns iterator values to an attacker.
