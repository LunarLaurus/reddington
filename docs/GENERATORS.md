# Generators

A generator is a deterministic producer of C source candidates. It never
compiles, verifies or publishes: the compile-and-compare gate decides whether a
candidate is a real match. Generators only decide *which source variants are
worth trying*.

Two rules hold for every generator:

1. **Deterministic order.** Candidate order depends only on the base tree and
   the declared kind. Sharding takes the positions where
   `position % shardCount == shardIndex`, so every candidate belongs to exactly
   one shard and a rerun reproduces the same assignment.
2. **Meaning-preserving rewrites.** A rewrite may not change observable
   behaviour. This is what stops a byte-identical *fakematch*: if the candidate
   means something different, a match would credit the wrong source.

A kind is only added to `config.AllowedGenerators` after it has a profile in
`internal/adapters/bh/solve.go` and an end-to-end proof in
`internal/e2e/solve_generators_e2e_test.go`.

## `permute`

The general-purpose baseline, implemented in `internal/adapters/bh/permute.go`.
Its rewrite order is frozen because it defines existing shard positions:

| # | Rewrite | Transformation |
|---|---|---|
| 1 | `reorder-decls` | swap two adjacent independent declarations |
| 2 | `swap-commutative` | `a + b` -> `b + a`, likewise `*`, `&`, `|`, `^` |
| 3 | `inc-form` | `x++` <-> `x += 1` |
| 4 | `mirror-cmp` | `a < b` -> `b > a`, likewise the other comparisons |
| 5 | `swap-stmts` | swap two adjacent simple statements with disjoint identifiers and no calls |
| 6 | `compound` | `x = x op y` -> `x op= y` |
| 7 | `hoist-temp` | `T x = expr;` -> `T x; x = expr;` |

`permute` is the union of these axes. It is the default generator and stays
byte-for-byte stable.

## `solve:*` profiles

Each `solve:*` kind searches one code-generation axis with a fixed rewrite
list. The list and its order are the kind's specification; changing either is a
version change.

### `solve:regs` - register pressure and evaluation order

| # | Rewrite | Transformation | Why it can change codegen |
|---|---|---|---|
| 1 | `reorder-decls` | swap two adjacent independent declarations | declaration order is allocation order |
| 2 | `compound` | `x = x op y` -> `x op= y` | different intermediate values and live ranges |
| 3 | `inc-form` | `x++` <-> `x += 1` | read-modify-write shaping |
| 4 | `hoist-temp` | `T x = expr;` -> `T x; x = expr;` | moves the expression's evaluation across a statement boundary |

Soundness: every rewrite preserves the sequence of side effects it touches.
`reorder-decls` only swaps declarations whose initialiser is absent or a
literal, so neither declaration can observe the other. `swap-stmts` only swaps
statements that mention no shared identifier and contain no call, so neither
can observe the other. Both guards are regression-tested in
`TestRewritesRefuseUnsoundSwaps`.

### `solve:types` - explicit assignment conversions

| # | Rewrite | Transformation |
|---|---|---|
| 1 | `explicit-cast` | `T x = expr;` -> `T x = (T)(expr);` |

The assignment already converts `expr` to `T`, so the cast is a no-op for
value and type. It changes where the compiler sees the conversion, which can
change widening/narrowing instruction selection. Storage qualifiers
(`static`, `const`, `volatile`, `extern`) stay in place; only the base type,
including `signed`/`unsigned`, is used in the cast.

### `solve:addr` - addressing modes

| # | Rewrite | Transformation |
|---|---|---|
| 1 | `index-to-pointer` | `a[i]` -> `*(a + i)` |

Same address expression, different MIPS addressing mode (base+index versus
scaled index). Array *declarations* such as `int a[10];` are excluded by a
line-shape guard, and lines containing string literals are skipped.

### `solve:rodata` - read-only data layout

| # | Rewrite | Transformation |
|---|---|---|
| 1 | `reorder-const` | swap two adjacent `const` declarations |

Independent constants keep their values; only their storage order changes,
which can change the emitted `.rodata` layout. Only `const` declarations are
eligible, so ordinary mutable globals are untouched.

### `solve:literals` - literal spelling

| # | Rewrite | Transformation |
|---|---|---|
| 1 | `literal-base` | `0x1f` <-> `31` |

The parsed value and the literal's type (`int`) are identical. Conversion is
limited to non-negative values that fit in a signed 32-bit int. String
literals and preprocessor lines are skipped.

### `solve:loops` - loop shapes

| # | Rewrite | Transformation |
|---|---|---|
| 1 | `while-to-for` | `while (c) {` -> `for (; c; ) {` |
| 2 | `loop-increment` | `for (...; i++)` <-> `for (...; ++i)` |

The `for` form has no initialiser or increment, so control flow is identical.
The increment clause's value is discarded, so pre- and post-increment are
equivalent there. The rewrite only touches the third clause of a `for` header.

### `solve:model` - struct access model

| # | Rewrite | Transformation |
|---|---|---|
| 1 | `arrow-to-dot` | `p->f` -> `(*p).f` |

The two member-access forms are defined to be identical. The rewritten
expression can be scheduled differently around the dereference.

### `solve:args` - argument order

| # | Rewrite | Transformation |
|---|---|---|
| 1 | `swap-params` | `static T f(A a, B b)` and every `f(x, y)` -> `static T f(B b, A a)` and `f(y, x)` |

It swaps two adjacent parameters of a `static` function, in its definition, every prototype and every call in the
file, with one candidate per pair. Each call passes the same value to the same parameter name as before, so the body
sees the same values; only the order of the arguments on the stack or in registers changes.

A `static` function cannot be called from another file, so the file holds every use. The function is left alone when:
- a mention is not a direct call on one line (its address is taken, or a call spans lines);
- a call is in the function's own one-line body;
- an argument could have a side effect (an increment, a decrement, an assignment, a call or a subscript), since the
  order the arguments are evaluated in could then matter;
- a line holds a string or character literal, or a forbidden construct;
- its prototypes disagree on the number of parameters.

## Rejected kinds

These names were proposed in the original plan or earlier drafts. They are
**not** implemented and are not in the allowlist. `config.Validate` rejects
them, so a project cannot declare work no producer can perform.

| Kind | Why it is not implemented |
|---|---|
| `solve:pool` | Common-subexpression pooling needs alias, volatile and side-effect analysis to stay meaning-preserving. A line-level rewrite cannot prove it, so any saving could change behaviour. |
| `solve:auto` | Defined as the union of the `solve:*` profiles, which makes it duplicate `permute` byte for byte under a different name. Duplicate candidates waste contributor compute, so `permute` stays the single union. |
| `mine-diffs` | Not a source rewrite: it mines diffs from history. That is a separate data-ingest feature, not a deterministic candidate producer. |
| `nm-sweep` | Not a source rewrite: it sweeps symbol tables. Same reason as `mine-diffs`. |

## Forbidden constructs

No generator may introduce `_emit`, `__asm`, `.byte`, `naked` or `__based`,
and a file that already contains one is never rewritten. This is enforced
twice in `Generator.all`: once on the input file and once on the produced
source.

## Adding a kind

1. Write the axis and the exact rewrite list in this file.
2. Add the profile to `internal/adapters/bh/solve.go` and a transformation
   test that asserts the specific rewrite in `solve_test.go`.
3. Prove determinism, exact shard partitioning and forbidden-token refusal.
4. Add the kind to `config.AllowedGenerators` and to the docs allowlist.
5. Add it to the end-to-end proof; the test iterates
   `config.AllowedGenerators`, so a new entry without a working producer fails.
