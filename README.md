# The Vault — pwn / insane

> "We rolled our own allocator. What could go wrong."

You're given a binary implementing a tiny note-taking "vault" backed by a
hand-written slab allocator (no glibc heap involved at all — this is **not**
a tcache/fastbin challenge, even though it'll feel familiar).

**Files provided:** `vault` (the binary), `Dockerfile` (exact runtime env).

**Goal:** pop a shell on the remote instance and read `flag.txt`.

**Mitigations:** Full RELRO, NX, PIE, Stack Canary, no seccomp.

**Hints (insane tier — minimal hand-holding):**
- The allocator's bug surface is entirely *logical*, not a classic stack
  smash. Read `cmd_edit`'s bounds check carefully.
- Freed handles are never invalidated.
- `printf("%s", ...)` doesn't know where your buffer "should" end.
- You will need two separate primitives before you can touch control flow.

No libc is provided — the binary is statically aware of its own image only;
you do not need libc for the intended solution.

Good luck.
