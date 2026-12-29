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
   means something different, a match would credit the wrong source. The one
   exception is `permute` in an x86 project ([below](#permute-in-an-x86-project)),
   whose gate compares every byte of the function with every address resolved.

A kind is only added to `config.AllowedGenerators` after it has a profile in
`internal/permute/kinds.go` and an end-to-end proof in `internal/e2e`.

## One engine

All rewrites are in one table, `internal/permute/table.go`, one row each. A row has a name and up to two forms:

- the **text form** lists every place in a file where the rewrite applies. It reads lines, so any C file will do, and it is
  guarded so that the meaning stays;
- the **tree form** changes the syntax tree of a source that holds one function. It reaches into expressions and
  statements, and need not keep the meaning.

Three things drive them:

| What | Forms | How it goes |
|---|---|---|
| `permute` and `solve:*` of a ROM project | text | every place of every file, in a fixed order, cut into shards |
| `permute` of an x86 project | tree | every choice each rewrite has in the function's own source, in a fixed order, cut into shards |
| `reddington-x86gate search` | tree | by chance, going on from what the compiler brought nearer to the target ([X86-GATE.md](X86-GATE.md#search-find-the-spelling-that-matches)) |

The last two are the same code: a tree form asks for each of its choices, and either chance or the next number answers. A
new rewrite therefore goes into the table once and works in both. A test runs each one both ways.

## `permute`

The general-purpose baseline, implemented in `internal/permute`.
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
byte-for-byte stable (`TestTheListsOfARomProjectNeverChange`).

### `permute` in an x86 project

A project with `match_gate = "func-bytes"` gets one step from the function's own source file: every change that one tree
form makes of it, each source once, header kept. No other file is touched, because the gate judges only that function and a
change elsewhere would pass unseen. The source has to read as one function of plain C (`internal/csrc`); otherwise the
generator says why it has no candidates, and no lease is claimed.

These rewrites need not keep the meaning. That is safe only when all bytes are judged, so the worker refuses `permute` when
the project's `verify_command` allows masked bytes (`--max-masked` above 0).

| Rewrite | Change |
|---|---|
| `reorder-decls`, `swap-commutative`, `inc-form`, `mirror-cmp`, `swap-stmts`, `compound`, `hoist-temp`, `explicit-cast`, `index-to-pointer` | as in the tables of this page, on any expression or statement and without the guards |
| `merge-copy` | `x = y;` of two locals makes them one variable |
| `merge-copies` | the same, as often as it applies |
| `inline-value` | the value of `v = e;` stands where `v` was used |
| `reread-value` | a variable always given the same expression goes: `while (p->next != x) p = p->next;` |
| `read-after-step` | `v = p->f8; p = p + 8;` -> `p = p + 8; v = p->f0;` |
| `own-pointer` | `*(d + p)` with `d = s - p` in a loop -> a pointer of its own that starts at `s` |
| `in-field` | a 16-bit local becomes the field of a small structure |
| `split-mask` | `x & 0x30` as a test -> `(x & 0x10) \|\| (x & 0x20)` |
| `take-memory` | `v = g; g = v + 8; if (g > end)` -> `v = g; g = g + 8; if (v + 8 > end)` |
| `split-variable` | one definition of a local gets a variable of its own |
| `name-value` | a value gets a variable |
| `copy-tail` | the code a `goto` leads to stands in its place |
| `goto-to-if` | `if (a) goto L; x; L:` -> `if (!a) { x; }` |
| `arms-to-ternary` | two ways that differ in one value -> the statements once, with `c ? a : b` |
| `join-conditions` | two `if` with one outcome -> `\|\|` or `&&` |
| `split-condition` | the other way round |
| `flip-if` | an `if` with its arms exchanged |
| `flip-conditional` | `c ? a : b` -> `!c ? b : a` or `c == 0 ? b : a` |
| `arm-return` | a last `if`'s arm says a bare `return;`, or stops saying it |
| `tail-out` | with an arm that leaves, the other arm's last statement moves behind the `if` |
| `unwrap-else` | an `else` behind an arm that leaves, taken away or added |
| `share-tail` | the last statement of both arms moves behind the `if`, or back |
| `count-down` | a loop that only counts to a bound counts the bound down instead (`if (v > 0) do ... while (--v)`) |
| `change-type` | another type for a local, parameter, member or result |
| `param-width` | another whole-number type for a parameter, a member function's too. It moves which spare slot holds a local; callers in other files must follow |
| `return-directly` | `v = 1; goto out;` -> `return 1;` |
| `return-shared` | the other way round |
| `return-truth` | `return x;` -> `return x != 0;` |
| `change-loop` | one form of loop becomes another |
| `loop-step` | statements move into and out of the head of a `for` |
| `regroup` | `a + (b - c)` -> `a + b - c`, `a - b == 0` -> `a == b` |
| `shift-form` | `x << 2` <-> `x * 4` |
| `test-stored` | the test of a copy becomes the test of what was stored |
| `join-store` | `if (p) { s; x = p; return; } x = 0;` -> `if (p) { s; } else { p = 0; } x = p;`, as an inline `new` compiles |
| `value-condition` | `while (a && b)` <-> `while (a && b ? 1 : 0)`, which is what an inline function in the condition compiles to |
| `conditional-value` | `if`/`else` with one value each <-> `c ? a : b` |
| `copy-structure` | member by member copies -> one assignment |
| `use-constant` | a value that a condition has settled is written as a number |
| `drop-statement` | a statement goes |
| `bit-fields` | masks and shifts of a flag word -> bit-fields |
| `flag-word` | the other way round |
| `gather-locals` | two or three plain locals become the members of one local structure, which fixes their stack slots next to each other |
| `scope-block` | a declaration and the statements that use it move into a block of their own, so that later locals may share their stack slots |
| `pair-local` | one plain local becomes a member of a two-word structure whose other word is unused, so that it takes a wider place on the stack |
| `empty-branch` | an `if` that does nothing goes |
| `argument-type` | a parameter of a function that is called gets another plain type |
| `pass-pair` | two arguments side by side become one structure of two words, passed by value |
| `while-break` | a loop that runs for ever and first tests whether to leave becomes a `while` |
| `offset-to-index` | `*(short *)(x + 6)` -> `((short *)x)[3]` |
| `unused-local` | a local set to 0 and never read is declared first, which reserves a frame slot (Borland C++) |
| `callee-convention` | a called function becomes `__stdcall`, or stops being so |
| `wide-argument` | two arguments that are the halves of one 64-bit value become one `__int64` |
| `own-parameter` | a local that nothing sets, and whose address is taken, is the parameter itself |
| `copy-parameter` | the function walks a local copy of a parameter (`q = p;`), so the parameter is loaded where the copy is declared, in front of a loop's guard |
| `copy-before-loop` | a loop walks a copy of a pointer declared in front of it, and the pointer is left as it was |
| `move-declaration` | a local with a first value is declared earlier or later among its neighbours |
| `helper <name>` | a rewrite that keeps the meaning is applied inside an inline function or a class member written in the same file |
| `return-value` | a function that returns nothing returns 0 or 1, or the other way round |
| `return-object` | a function that returns nothing returns its object or a parameter, as constructors do |
| `choose-value` | `((a != 3) - 1 & -4) + 6` as `a != 3 ? 6 : 2` |
| `test-copy` | `while (p) { q = p; ... }` as `while ((q = p) != 0) { ... }` |
| `read-stored` | a value that was stored is read back from memory |
| `step-parameter` | `v = p + e;` as `p += e;` |
| `before-condition` | a value that an arm of an `if` reads is read in front of the `if` |
| `one-structure` | two globals side by side become members of one structure |
| `walk-list` | a walk to the end of a list whose first test the compiler made apart |
| `step-walk` | a walk through memory whose first test the compiler made apart |
| `move-case` | a case of a `switch` goes to another place in it |
| `move-global` | a global is declared at another place among the globals |
| `declared-type` | a declaration in front of the function says another type: a member keeps its width, a callee takes or returns another plain type |
| `struct-tail` | the unused last field of a local structure is taken off, so that the frame has the room it really has |
| `sink-case-tail` | the statement behind a `switch` is said at the end of every case (keeps the meaning) |
| `lift-case-tail` | the statement that every case ends with is said once behind the `switch` (keeps the meaning) |
| `case-exit` | `break` in a case -> the `goto` or `return` that stands behind the `switch`, and back (keeps the meaning) |
| `guard-loop` | `while (c) {` <-> `while (1) { if (!c) break;`, which leaves the test at the top of the loop (keeps the meaning) |
| `fill-loop` | `memset(p, 0, n * 4)` as a loop |
| `step-inside` | `v = x; x += 1; f(v);` -> `f(x++);` |
| `assign-inside` | `v = e; if (v == 0)` <-> `if ((v = e) == 0)` |
| `fold-tail` | a tail that an arm repeats goes |
| `goto-to-else` | an arm that ends in a `goto` over the code behind it gets that code as its `else` |
| `join-tail` | a jump back into an arm of an `if`, to a tail both ways end with, becomes an `else` |
| `jumps-to-blocks` | every jump that can is written as an `if`, `else` or loop in one change |
| `goto-to-break` | a `goto` to what stands behind its `switch` or loop -> `break` |
| `if-to-goto` | `if (a) { x; }` -> `if (!a) goto L; x; L:` |
| `cross-jump` | two places that end alike -> one of them jumps to the other |

`merge-copies` is left out of the list: it makes many changes at once, so its choices have no end. `search` has it.

`search` also tries, with the drafts it starts from, one spelling in which `split-condition` has been applied to every
`if (a || b)` whose arm leaves (a `return`, `goto`, `break` or `continue`), because a compiler that keeps separate tests
apart needs all of them split and random choices reach that slowly.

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
source. This is the generators' own rule and it has not changed: the x86 gate lets genuine assembly and `__based`
through for the source of a person, under the rules in `X86-GATE.md`, but a generator still never writes them.

## Adding a kind

1. Write the axis and the exact rewrite list in this file.
2. Add the rewrite to `internal/permute/table.go`, the profile to `internal/permute/kinds.go`, and a transformation
   test that asserts the specific rewrite.
3. Prove determinism, exact shard partitioning and forbidden-token refusal.
4. Add the kind to `config.AllowedGenerators` and to the docs allowlist.
5. Add it to the end-to-end proof; the test iterates
   `config.AllowedGenerators`, so a new entry without a working producer fails.
