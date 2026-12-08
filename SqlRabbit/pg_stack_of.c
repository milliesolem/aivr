/*
 * PostgreSQL exprLocation() uncontrolled-recursion stack overflow
 * ================================================================
 * Faithful transcription of the vulnerable recursion in
 * src/backend/nodes/nodeFuncs.c (exprLocation) vs the fixed version, plus a
 * transcription of the stack-depth guard in src/backend/utils/misc/stack_depth.c.
 *
 * Root cause: exprLocation() recurses down the leftmost argument chain of an
 * expression (OpExpr -> args -> next OpExpr -> ... -> Const) WITHOUT calling
 * check_stack_depth(). A crafted statement with a very long left-deep
 * expression chain (e.g. "1+1+1+...+1" with a million terms) therefore
 * overflows the process stack while the backend computes an error location.
 *
 * Fix (commit b4548161b94567d8e57bf0efdb8005623e1639da, 2026-11-26,
 * backpatched through REL_15): add `check_stack_depth();` at the top of
 * exprLocation(). check_stack_depth() aborts with ERRCODE_STATEMENT_TOO_COMPLEX
 * ("stack depth limit exceeded") before the hardware SIGSEGV.
 *
 * This program builds a left-deep OpExpr chain of N nodes and runs it through
 * the VULNERABLE transcription (backend crashes with SIGSEGV) and the FIXED
 * transcription (raises "stack depth limit exceeded" and survives).
 *
 * Build:  zig cc -O1 -o pg_stack_of pg_stack_of.c
 * Run:    ./pg_stack_of [N]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

/* --- minimal node model (only what exprLocation touches) ------------------ */
enum { T_Const, T_OpExpr };

typedef struct Node {
    int  type;             /* T_Const / T_OpExpr */
    int  location;         /* token location of the operator / constant */
    struct Node *leftmost; /* for OpExpr: leftmost argument (chain link) */
} Node;

/* --- vulnerable exprLocation (verbatim semantics, NO guard) --------------- */
static int exprLocation_vuln(const Node *expr)
{
    if (expr == NULL)
        return -1;

    switch (expr->type)
    {
        case T_Const:
            return expr->location;

        case T_OpExpr:
            /* "consider both operator name and leftmost arg" -- the recursion */
            {
                int loc = expr->location;
                int argloc = exprLocation_vuln(expr->leftmost);  /* <-- recurses */
                return (argloc >= 0 && argloc < loc) ? argloc : loc;
            }
    }
    return -1;
}

/* --- fixed exprLocation: identical, but guarded by check_stack_depth() ----- */
static jmp_buf stack_error_jmp;
static char *stack_base_ptr = NULL;
static long max_stack_depth_bytes = 2L * 1024 * 1024; /* max_stack_depth = 2MB */

/* transcription of check_stack_depth()/stack_is_too_deep() */
static void check_stack_depth(void)
{
    char stack_top_loc;
    char *stack_top = &stack_top_loc;
    long depth = stack_base_ptr - stack_top;
    if (depth < 0)
        depth = -depth;
    if (depth > max_stack_depth_bytes)
        longjmp(stack_error_jmp, 1);
}

static int exprLocation_fixed(const Node *expr)
{
    if (expr == NULL)
        return -1;

    check_stack_depth();   /* <-- the fix */

    switch (expr->type)
    {
        case T_Const:
            return expr->location;
        case T_OpExpr:
            {
                int loc = expr->location;
                int argloc = exprLocation_fixed(expr->leftmost);
                return (argloc >= 0 && argloc < loc) ? argloc : loc;
            }
    }
    return -1;
}

/* --- build a left-deep chain: OpExpr(OpExpr(...OpExpr(Const)...)) ---------- */
static Node *build_chain(int n)
{
    Node *constnode = calloc(1, sizeof(Node));
    constnode->type = T_Const;
    constnode->location = 1;

    Node *cur = constnode;
    for (int i = 0; i < n; i++) {
        Node *op = calloc(1, sizeof(Node));
        op->type = T_OpExpr;
        op->location = i + 2;
        op->leftmost = cur;
        cur = op;
    }
    return cur;
}

static void cap_stack(long bytes)
{
    struct rlimit rl;
    rl.rlim_cur = bytes;
    rl.rlim_max = bytes;
    setrlimit(RLIMIT_STACK, &rl);
}

int main(int argc, char **argv)
{
    int n = (argc > 1) ? atoi(argv[1]) : 500000;
    if (n < 1) n = 500000;

    printf("PostgreSQL exprLocation() uncontrolled-recursion stack overflow\n");
    printf("================================================================\n");
    printf("left-deep OpExpr chain of %d terms\n\n", n);

    /* Record stack base (as set_stack_base() does in main()) */
    char base;
    stack_base_ptr = &base;

    /* ---- VULNERABLE: run in a child so the SIGSEGV doesn't kill the harness */
    printf("[vulnerable] exprLocation() without check_stack_depth():\n");
    fflush(stdout);
    {
        Node *expr = build_chain(n);
        pid_t pid = fork();
        if (pid == 0) {
            /* Constrain the stack so a modest N deterministically overflows
             * (mirrors max_stack_depth = 2MB). */
            cap_stack(2L * 1024 * 1024);
            volatile int loc = exprLocation_vuln(expr);
            (void) loc;
            _exit(0);
        }
        int st;
        waitpid(pid, &st, 0);
        if (WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV)
            printf("    -> child killed by SIGSEGV\n"
                   "    [*] VULNERABLE: unbounded recursion overflowed the stack\n"
                   "        (a backend crash: postmaster then restarts ALL backends)\n");
        else if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
            printf("    -> child survived (increase N to force the overflow)\n");
        else
            printf("    -> child terminated unexpectedly (status=0x%x)\n", st);
    }
    printf("\n");

    /* ---- FIXED: check_stack_depth() aborts before the hardware limit ---- */
    printf("[fixed] exprLocation() with check_stack_depth():\n");
    {
        Node *expr = build_chain(n);
        if (setjmp(stack_error_jmp) == 0) {
            int loc = exprLocation_fixed(expr);
            printf("    -> returned loc=%d\n", loc);
        } else {
            printf("    -> ERROR: stack depth limit exceeded"
                   " (ERRCODE_STATEMENT_TOO_COMPLEX)\n");
            printf("    [*] FIXED: recursion aborted cleanly, backend survives\n");
        }
    }

    return 0;
}
