---
name: reddington
description: >-
  Use before any matching work in this repository (drafting, permuting, checking or counting functions) and before
  writing any script or tool for it. Says which reddington-x86gate command does which job and in what order.
---

# Using Reddington

Reddington makes the matches. You choose the command, read its report and improve its drafts. Before you write a
script, a search loop or a new tool, find the job in the table below. If a command does most of it, use or extend that
command.

Every command is `reddington-x86gate <command>`; without one it checks a single function. Its section in Reddington's
`docs/X86-GATE.md` or `docs/X86.md` (files of Reddington's own repository, not of this one) has the flags. Read that
section the first time you use a command in a session.

## Which command

| You want to | Command |
|---|---|
| start a project's folder | `scaffold` |
| list the functions of a program and name what they call | `map` |
| name library functions, which nobody needs to write | `libmatch`, or `libmap` for a 16-bit program |
| see a game's modules | `survey` |
| see what is left, by shape | `census` |
| write or check the list of open functions | `open` |
| read a Borland type descriptor | `typeinfo` |
| match getters, setters, wrappers, constructors and destructors | `rounds` (`seeds` writes one round of it) |
| match code that equals a matched function except for addresses | `twins` |
| find the matched source to learn from | `similar` |
| get a first source for any other function | `draft` |
| find handwritten functions and write their assembler sources | `asm` |
| turn a draft that is close into a match (the permuter) | `search` |
| reuse the matches of another release or program | `port` |
| prove a whole list | `regress` |
| prove the image, with the compiled bytes in it | `stitch` |

The permuter has one table of rewrites (Reddington's `docs/GENERATORS.md`, not a file of this
repository). `search` puts rewrites together by chance and keeps what comes nearer. The worker's `permute`
generator tries every single rewrite in order. A missing rewrite is a new row in that table, never a second engine.

## Order of work

1. `map`, `libmatch`, `census`: know what there is and what is not yours to write.
2. `rounds`, then `twins`. They cost minutes. Run `twins` and `port` again whenever many new matches are in.
3. `draft` for all the rest, then `search`, smallest functions first.
4. `port` to the other release. `regress` on every list before a commit.
5. Read `search.csv`. Sort what stayed open by its distance and look at the same fault in several functions. A fault
   that many share belongs in `draft` or in the table of rewrites, with a regression test. Fix that before you write
   one function by hand.
6. Only then work on single functions by hand, first difference first.

## Traps

- Only `SAME` with `--max-masked 0` is a match. `SAME-MOVED` is counted apart. `search` and `rounds` propose;
  `regress` decides.
- `--furthest` leaves out functions whose best draft is far away. A large function that was "searched" may never have
  been tried: look for a `tried` of 1 or so in `search.csv`.
- A list and a program of different releases give 0 matches without an error. If a run solves nothing at all, check
  the target.
- A draft that does not compile is a fault of `draft`. Count them; do not skip them.
- One process per CPU core, each with its own `--shard i/n` and `--out`.
- A command that stops early has still written what it found: read its output folder before you run it again.

## Handing work in

Reddington's `docs/working-on-a-project.md` (a file of Reddington's repository, not of this one) has the full rules.
In short:

- Results that Reddington proves (`rounds`, the client) reach `main` by landing, with no pull request by hand.
- Work done by hand goes on a branch named `agent/<topic>`, committed and pushed regularly. Never push to `main`,
  never merge, and open a pull request only when the maintainer asks.
- `SAME` is a match. A lower `DISTANCE` for a function that is still `DIFFERENT` is progress too: commit it, and quote
  the old and the new DISTANCE line in the message.
- When Reddington itself is wrong, write the case in `reddington/GAPS.md`, and put any fix as a `git format-patch` file
  in `reddington/patches/`.
