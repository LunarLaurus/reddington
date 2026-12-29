# The verifier: gating pull requests

`reddington verifier` runs on the server host and answers a decompilation project's pull requests. It gates what a
contributor changed, says whether anything is gained and nothing lost, and posts the `reddington/gate` status, a comment
and a label. It merges nothing and commits nothing. GitHub cannot reach the server, so the verifier polls.

```sh
reddington verifier poll  --repo owner/repo --remote https://github.com/owner/repo.git \
    --config config.toml --target PROGRAM.EXE --compiler-dir /srv/compiler --image reddington-worker-x86 \
    --work-dir /srv/verifier --state /srv/verifier/state.json --token-file /srv/verifier/token
reddington verifier check --base <commit> --head <commit> ...   # gate two commits, print the answer, post nothing
reddington verifier block   --state /srv/verifier/state.json some-login
reddington verifier unblock --state /srv/verifier/state.json some-login
```

`poll` is a **dry run** unless `--real` is given: it prints what it would post, posts nothing and keeps no state.
`--interval 5m` repeats it. Every setting is listed in [Settings](settings.md).

`--config` is the project's registered `config.toml`. The verifier takes from it the `[target]` hashes, the compiler
directory's hash, the runner and the gate switches of `verify_command`, leaving out the switches whose values it supplies
itself (the target, the function list, the compiler directory and the symbol map).

## What it does for one pull request

1. Fetches the head into its own bare clone, with no credential. A private repository cannot be fetched yet.
2. Refuses, before anything is compiled:
   - any changed file outside `src/` and `include/` (so `tools/`, `.github/`, `.reddington/` and `tables/`);
   - a link or a submodule, or a file that is not C or C++. An `.asm` source is refused until the gate judges it by the
     program's bytes, as it judges inline assembly;
   - a file that the base branch also changed since the pull request left it;
   - a source with no function header, or a header for an address that is in neither list of the base branch;
   - a second source for a function, or another size than the base branch lists for a matched function;
   - for an open function, another size than the base branch's source declares. A correction of a wrong size is refused
     too and waits for the operator;
   - for an open function with no scored source on the base branch (none, or a `STUB`), a size other than the one the
     program's bytes show: the distance to the next function less the `nop` and `int3` padding behind it, ending in a
     return, a jump or a jump table. Where that cannot be established (no such end, zero padding, a second table
     after a jump table, a 16-bit jump table, or a 32-bit return that no branch jumps past with more code behind it, as
     when the list missed a function) the first source waits for the operator.
3. Gates the touched functions twice with the same gate, once from the base branch and once from the head. The function
   list, the symbol map and each function's address come from the base branch; the pull request supplies sources only.
   A change under `include/`, to a header file under `src/`, or to a source that another source names, gates every
   matched function.
4. Judges each function, then posts.

## The verdict

| Function | Result |
|---|---|
| header says `MATCH` and the gate does not say `SAME` | refused |
| was `SAME` on the base branch and is not now | refused |
| source removed, or turned into a `STUB` | refused |
| does not compile, or uses a form the gate forbids | refused |
| worse score than the base branch's source | refused |
| better score, or the first scored source | gain |
| equal score, fewer masked bytes or more resolved references | gain |
| equal in all of that, or a new `STUB` | nothing |

The score is the gate's `DISTANCE`: `order`, `size`, `slots`, `regs_local`, `regs_eval`, `bytes`, compared in that
order. `SAME-MOVED` ranks between `SAME` and `DIFFERENT`. A pull request passes when no function is refused and at least
one is a gain. One that gains nothing and loses nothing gets `failure` and the label `reddington/needs-operator`.

## Author limits

An author, by forge login, may have 5 function sources gated a day, 5 more for every verified KB, up to 100. Verified
bytes are those of the functions a passing pull request got to `SAME`. Pushing the same source again costs nothing, and a change to header files counts as one.
`block` refuses an author's pull requests without compiling them, also while a poll runs. All of it is in the state
file.

## Time limit

One gate run may take `--timeout`, 2 hours unless set. A pull request whose run passes it gets `failure` and is not run
again until its head changes. A change to header files gates every matched function twice: for SWAT 2's 950 functions on
a loaded host with 8 jobs both runs together took 41 minutes.

## Isolation

The compiler never runs in the process that holds the token. Each gate run is its own container:

- no network, a read-only root, every capability dropped, no new privileges, memory, processor and process limits;
- the sources, the function list, the compiler and the target mounted read-only, and nothing mounted writable;
- none of the verifier's environment. The container program itself is started with `PATH`, `HOME`, `DOCKER_HOST` and
  `XDG_RUNTIME_DIR` only.

The token is read from the file into memory and goes to the forge's API alone; git is given no credential. The comment is
built from function names of the base branch's lists, addresses, verdict words, counts, the position of the first
difference and fixed phrases. No text of the gate or the compiler goes into it, so it holds no bytes of the target and no
path of the host.

The image must hold the gate (`reddington-x86gate`, or `--gate-command`) and, for a Windows compiler, Wine; the
`docker/worker-x86` image does both. Labels are added only when the repository has them: `reddington/passed`,
`reddington/refused`, `reddington/needs-operator`.

## Not built

Merging, committing progress data, hot reload, the contributor table, worker claims that carry a source, and projects
whose gate needs files outside the compiler directory, such as import libraries.
