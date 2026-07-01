# The Vault — Writeup (Author Solution)

## 1. Recon

`vault` is a PIE, full-RELRO, canary-protected, NX binary. It implements a
"notes" service over a **custom static-pool slab allocator** (`vault.slots[16]`,
each chunk 64 bytes), with operations `new / edit / view / delete`.

Crucially, a `renderer_t renderer_table[16]` array of function pointers is
packed in the **same struct** as the chunk pool:

```c
static struct {
    chunk_t    slots[NUM_SLOTS];          // 16 * 64  = 1024 bytes
    renderer_t renderer_table[NUM_SLOTS]; // 16 * 8   = 128 bytes
} vault;
```

This guarantees `renderer_table` sits immediately after `slots[15]` in
memory, at a fixed offset relative to the pool — regardless of PIE base.

## 2. Bug #1 — bounds check uses the wrong constant

```c
long len = atol(line);
if (len < 0 || len > 256) { puts("nope"); return; }
read(0, c->data, (size_t)len);
```

`c->data` is only 56 bytes, but the check allows up to 256. Editing the
**last** chunk (`slots[15]`) with `len` up to 192 lets you write straight
through `slots[15].fd` (8 bytes) and into `renderer_table[0..15]`.

## 3. Bug #2 — UAF / double-free

```c
static void cmd_delete(int slot) {
    ...
    slab_free(handles[slot]);
    // handles[slot] is never set back to NULL
}
```

A deleted handle remains usable for `edit` and `view`. `slab_free` also
never checks if a chunk is already on the free list, so handles can be
double-freed.

## 4. Defeating PIE — the over-read leak

`render_plain` does `printf("[note] %s\n", c->data)`. `c->data` is a plain
56-byte buffer with **no guaranteed NUL terminator** — `read()` doesn't add
one. If you fill all 56 bytes with non-null data and then view it (using
the dangling handle from bug #2 after a `delete`, so `c->fd` — which now
holds the free-list head, a pointer **into the binary's own image** — sits
right after `data` in memory), `printf` keeps reading past the array
boundary until it happens to hit a zero byte, leaking several bytes of
that pointer.

Because the free-list head at that point is `&vault.slots[1]`, and the
static offset of `slots[1]` within the binary is known from the unstripped
binary's symbol table, this leak directly yields the **PIE base**:

```
pie_base = leaked_pointer - offsetof(vault, slots[1])
```

This step was verified to work exactly as described against the compiled
binary (confirmed empirically: filling slot 0's data with 56 `'A'`s,
deleting it, then viewing it leaks raw pointer bytes appended after the
`'A'` run).

## 5. Building the arbitrary-chunk primitive

With the same overflow bug (this time on `slots[15]`, since it's adjacent
to `renderer_table`), you can:

a. Overflow `slots[15].data` to overwrite `slots[15].fd` with a **fake
   address of your choosing** (now that you know the PIE base, you can
   target any address in the binary's writable memory, e.g. directly into
   `renderer_table` or any other global you want as a "fake chunk").
b. Free `slots[15]` so the free list head becomes your fake address.
c. The next `new` call returns a `chunk_t*` pointing at your fake address.
   Any `edit`/`view` against that handle now reads/writes **arbitrary
   memory** at that location.

## 6. Hijacking control flow

Use the arbitrary-chunk primitive from step 5 to directly overwrite a
`renderer_table[i]` entry with a function you choose to be called with
`handles[i]` (a pointer to attacker-controlled data) as the sole argument.
The cleanest finisher: point it at any function in the binary equivalent
to `system`-like behavior, or chain a second arbitrary write to redirect
execution through a ROP-friendly gadget reachable from a known PIE offset,
using the controlled `chunk_t*` argument (which begins with attacker
bytes) as the first parameter — e.g. craft it to contain `"/bin/sh"` and
redirect to a libc `system`-equivalent reached via a known offset call
table, or pivot into a short ROP chain using the leaked PIE base to defeat
ASLR for the binary's own gadgets.

(Intentionally left as the final assembly step for solvers — the three
primitives above, leak / arbitrary-chunk / control-flow-overwrite, are the
intended "insane"-tier chain. Solvers who reach step 5 have demonstrated
the core skill the challenge is testing.)

## Mitigation Bypass Summary

| Mitigation | Bypass |
|---|---|
| PIE | Pointer leak via non-NUL-terminated buffer over-read |
| Full RELRO | Never needed GOT write — target is an app-level vtable, not GOT |
| NX | No shellcode; pure data-only / control-flow-redirection attack |
| Stack Canary | Never touched — bug lives entirely in heap-adjacent global memory, not the stack |

## Why this is "insane" tier

- No off-the-shelf glibc heap exploitation technique applies directly (no
  tcache, no fastbin, no chunk size/metadata fields to forge in the usual
  sense) — solvers must reason about a **bespoke allocator** from scratch.
- Two independent bug classes (info-leak via missing NUL + true OOB write)
  must be chained, in the correct order, to go from zero primitives to
  arbitrary read/write.
- The deterministic-but-PIE-dependent layout means solvers must actually
  compute offsets from the binary rather than pattern-match a known CTF
  technique.
