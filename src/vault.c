/*
 * vault.c — "The Vault" (insane / pwn)
 *
 * A toy "secure note" service backed by a hand-rolled slab allocator.
 *
 * Bug class:
 *   1) Linear heap-style overflow in cmd_edit() — the length check
 *      bounds against a constant larger than the chunk itself, not
 *      against sizeof(chunk.data). This lets a write run off the end
 *      of a chunk into adjacent memory.
 *   2) Use-after-free / double-free in slab_free() — freed handles
 *      are never cleared, so a freed handle can still be edited/
 *      viewed, and can be freed a second time.
 *
 * Layout is intentionally deterministic: the chunk pool and the
 * function-pointer dispatch table are packed into one struct so the
 * overflow target is fixed relative to the chunk pool. The only
 * unknown a solver must defeat is the PIE base (leak required —
 * the binary never prints one for free).
 *
 * Mitigations: full RELRO, NX, PIE, stack canary.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SLOT_SIZE     0x40
#define NUM_SLOTS     16
#define MAX_HANDLES   16

typedef struct chunk {
    char data[SLOT_SIZE - sizeof(struct chunk *)];
    struct chunk *fd;   /* free-list forward pointer, only meaningful when freed */
} chunk_t;

typedef void (*renderer_t)(chunk_t *);

static void render_plain(chunk_t *c) {
    printf("[note] %s\n", c->data);
}

/* Pool immediately followed by the dispatch table — guaranteed by
   packing both into one struct, so a sufficiently long overflow from
   the last pool slot lands deterministically on renderer_table[0]. */
static struct {
    chunk_t    slots[NUM_SLOTS];
    renderer_t renderer_table[NUM_SLOTS];
} vault;

static chunk_t *free_list = NULL;
static chunk_t *handles[MAX_HANDLES];

static void init_pool(void) {
    for (int i = 0; i < NUM_SLOTS - 1; i++)
        vault.slots[i].fd = &vault.slots[i + 1];
    vault.slots[NUM_SLOTS - 1].fd = NULL;
    free_list = &vault.slots[0];
    for (int i = 0; i < NUM_SLOTS; i++)
        vault.renderer_table[i] = render_plain;
}

static chunk_t *slab_alloc(void) {
    if (!free_list) return NULL;
    chunk_t *c = free_list;
    free_list = c->fd;
    return c;
}

static void slab_free(chunk_t *c) {
    /* VULN: no check whether c is already free -> double-free */
    c->fd = free_list;
    free_list = c;
}

static int idx_of(chunk_t *c) {
    return (int)(c - vault.slots);
}

static void cmd_new(int slot) {
    if (slot < 0 || slot >= MAX_HANDLES || handles[slot]) { puts("bad slot"); return; }
    chunk_t *c = slab_alloc();
    if (!c) { puts("pool exhausted"); return; }
    memset(c->data, 0, sizeof(c->data));
    handles[slot] = c;
    printf("allocated handle %d -> pool index %d\n", slot, idx_of(c));
}

static void cmd_edit(int slot) {
    if (slot < 0 || slot >= MAX_HANDLES || !handles[slot]) { puts("bad slot"); return; }
    chunk_t *c = handles[slot];
    char line[16];

    printf("len> "); fflush(stdout);
    if (!fgets(line, sizeof(line), stdin)) return;
    long len = atol(line);

    /* VULN: bounded against a constant (256) far larger than
       sizeof(c->data) (56), not against the chunk itself. */
    if (len < 0 || len > 256) { puts("nope"); return; }

    printf("data> "); fflush(stdout);
    read(0, c->data, (size_t)len);
}

static void cmd_view(int slot) {
    if (slot < 0 || slot >= MAX_HANDLES || !handles[slot]) { puts("bad slot"); return; }
    vault.renderer_table[slot](handles[slot]);
}

static void cmd_delete(int slot) {
    if (slot < 0 || slot >= MAX_HANDLES || !handles[slot]) { puts("bad slot"); return; }
    slab_free(handles[slot]);
    /* VULN: handle is NOT cleared -> stale pointer usable after free */
}

static void menu(void) {
    puts("\n== THE VAULT ==");
    puts("1) new   2) edit   3) view   4) delete   5) exit");
    printf("> "); fflush(stdout);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    init_pool();

    int choice, slot;
    char line[64];
    while (1) {
        menu();
        if (!fgets(line, sizeof(line), stdin)) break;
        choice = atoi(line);
        if (choice == 5) break;
        if (choice < 1 || choice > 4) continue;

        printf("slot> "); fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;
        slot = atoi(line);

        switch (choice) {
            case 1: cmd_new(slot); break;
            case 2: cmd_edit(slot); break;
            case 3: cmd_view(slot); break;
            case 4: cmd_delete(slot); break;
        }
    }
    puts("bye");
    return 0;
}
