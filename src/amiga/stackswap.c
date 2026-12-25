/* stackswap.c -- see stackswap.h.
 *
 * Struct layout (stk_Lower: APTR, stk_Upper: ULONG, stk_Pointer: APTR)
 * confirmed against the real NDK header (exec/tasks.h) rather than
 * assumed -- stk_Upper being ULONG, not APTR, is the one field easy to
 * get wrong from memory.
 */
#include <string.h>

#include <exec/memory.h>
#include <exec/tasks.h>
#include <proto/exec.h>

#include "stackswap.h"

/* Swap to the stack described by sss, call fn(arg) on it, swap back.
 *
 * One asm block, not StackSwap(); fn(arg); StackSwap(); in C: between
 * the two swaps sp points at a different stack, so any local the
 * compiler addresses relative to sp is read from the wrong memory. C
 * gives no way to forbid that. GCC 6.5.0 got it right only because it
 * kept a frame pointer (a5) here; GCC 16.2 at -O2 omits it, and handed
 * the second StackSwap() a zeroed struct from the new stack.
 *
 * Everything needed across the swap therefore lives in registers the
 * m68k C ABI makes fn() preserve (d2/a2/a3/a6), and sp is balanced
 * within the block. StackSwap() exchanges the struct's contents with
 * the current stack's, so passing the same struct again swaps back.
 * -732 is StackSwap()'s LVO (V36), as in the NDK's inline/exec.h. */
static int call_on_stack(struct StackSwapStruct *sss, int (*fn)(void *arg), void *arg)
{
    register struct StackSwapStruct *r_sss __asm("a2") = sss;
    register int (*r_fn)(void *) __asm("a3") = fn;
    register void *r_arg_result __asm("d2") = arg;
    register struct ExecBase *r_base __asm("a6") = SysBase;

    __asm volatile(
        "move.l a2,a0\n\t"
        "jsr a6@(-732)\n\t"
        "move.l d2,sp@-\n\t"
        "jsr a3@\n\t"
        "addq.l #4,sp\n\t"
        "move.l d0,d2\n\t"
        "move.l a2,a0\n\t"
        "jsr a6@(-732)"
        : "+d"(r_arg_result)
        : "a"(r_sss), "a"(r_fn), "a"(r_base)
        : "d0", "d1", "a0", "a1", "cc", "memory");

    return (int)r_arg_result;
}

int amisnap_stackswap_run(int (*fn)(void *arg), void *arg, int *out_degraded)
{
    struct StackSwapStruct sss;
    APTR newstack;
    int result;

    if (out_degraded)
        *out_degraded = 0;

    newstack = AllocMem(AMISNAP_STACK_SIZE, MEMF_ANY);
    if (!newstack) {
        if (out_degraded)
            *out_degraded = 1;
        return fn(arg);
    }

    sss.stk_Lower = newstack;
    sss.stk_Upper = (ULONG)newstack + AMISNAP_STACK_SIZE;
    sss.stk_Pointer = (APTR)sss.stk_Upper;

    result = call_on_stack(&sss, fn, arg);

    /* Scrub the whole swap stack before returning it to the system
     * pool: fn() (real_main and everything under it) runs entirely on
     * this stack, so decrypted repository subkeys, derived KDF keys,
     * and other secret material lived here as ordinary locals. AmigaOS
     * has no memory protection and AllocMem() without MEMF_CLEAR hands
     * out whatever bytes were last there -- AmiSnap's own
     * amisnap_random() (random.c) deliberately harvests that residue
     * for entropy, so an un-scrubbed key could be read straight back by
     * the next allocation. We've already swapped back to the caller's
     * stack, so newstack is idle and safe to wipe. One 32KB memset per
     * process, negligible. Complements the explicit per-buffer scrubs
     * elsewhere; this is the backstop for anything they miss. */
    memset(newstack, 0, AMISNAP_STACK_SIZE);
    FreeMem(newstack, AMISNAP_STACK_SIZE);
    return result;
}
