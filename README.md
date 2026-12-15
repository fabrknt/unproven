# unproven

Find the checks in AI-written code that nothing proves. For each check: delete it, and see
whether anything notices. Part of [Fabrknt](https://fabrknt.com)'s AI-driven crypto development.

AI agents write more and more of the code we ship. It compiles, the tests pass, and it may still
not do what it says. unproven makes that concrete. You list the checks in a piece of code (each
`require`, each binding of one account to another). unproven deletes them one at a time, rebuilds,
and runs your tests, and your fuzzer if you have one. Each check ends up in one of four rows:

| What noticed the deletion | What it means |
|---|---|
| the fuzzer | a missing binding the fuzzer can find on its own |
| a test | a rule someone wrote down |
| something else refused the call | another check, the runtime or a library stands in for it |
| **nothing** | **unproven**: as far as the repository can tell, the code behaves the same without it |

The table lives in an `unproven.toml` next to your code. Run it in CI and it is measured again on
every pull request, so it cannot drift from the code without the build saying so.

We say plainly what the AI wrote. The point is not to hide it. It is to check it and understand it.

## Use it

```bash
cargo install --git https://github.com/fabrknt/unproven --tag v0.3.0
unproven path/to/unproven.toml                  # every row, after a baseline run
unproven path/to/unproven.toml --only "Close:"  # some rows, while you write them
unproven path/to/unproven.toml --jobs 4 --record ../rows.jsonl   # a long run (see below)
```

The last line counts the rows by kind. The exit code is 1 if any row no longer reads the way
the file says, and 2 if something could not run.

The file holds the commands (`build`, `test`, optionally `fuzz`, `probe` and `prepare`) and one
`[[claim]]` per check. [`examples/unproven.toml`](examples/unproven.toml) is a real one, with 17
rows. What it reads, today:

- tests, by `test_format`: `cargo` (the default, `test <path> ... FAILED`) or `forge`, which
  reads the JSON of `forge test --json` (put `--json` in `test`). Forge tests are named
  `<file>::<Contract>::<name>`; a row names one by that, or by `<name>` alone when only one test
  has it. A skipped test stops the run (it measured nothing), and a failed `setUp` is the failure
  `<file>::<Contract>::setUp`. A test command that fails with no failing test is a build error,
  and stops the run.
- fuzz: [Crucible](https://github.com/asymmetric-research/crucible)'s (`[FUZZ_FINDING] [...]`). The
  fuzzer is meant to run until stopped. Unless it has already printed the finding the row
  expects, one that exits before `fuzz_seconds`, or never prints `fuzz_alive` (default
  `[FUZZ_PULSE]`), stops the run, so a fuzzer that did not run is never read as "no finding".
- probe: your own command, one line per call: `PROBE <spec> | <variant> | ok=<bool> | <log>...`.
  A row's `log` is looked for inside one of the fields after `ok=`, not across ` | `.

A check is deleted by replacing `find` inside the function that starts at `in_fn`, to its
matching closing brace (comments, nested ones too, strings, raw strings and char literals are
skipped; it is a scanner, not a parser, so a brace a macro produces is not seen). Both must
occur exactly once. The original is written next to the file
first and put back after each row, on an error, on Ctrl-C and on SIGTERM. After a signal, and
after a run killed outright, `<file>.unproven-orig` stays next to it; the next run puts it back
(after a signal it is the same as the file, and can also simply be deleted).

Backups and restores are written to a temporary name, synced and renamed, so after a crash the
file is either the original or the deletion, and a deletion always has its backup.

### Long runs

When a row takes minutes (a slow build), three options help:

- `--copy` works in a temporary copy of the repository, so you can keep working in it while the run
  goes on. unproven itself only reads the repository: a row whose `file` leads outside the root (an
  absolute path, a symlinked directory) is refused. Your commands run in the copy, but one that
  reaches outside the root by an absolute path or a symlink still reaches the real thing. The copy
  leaves out the names in `ignore` (default `.git`, `target`, `out`, `cache`, `node_modules`, at
  any depth), so the first build in it starts from nothing.
- `--jobs <n>` runs `<n>` rows at once, each in its own copy (it implies `--copy`). Results are
  printed in the file's order all the same.
- `--record <file>` writes each row's outcome to `<file>` as soon as it is measured. Run again with
  the same file and the rows already there are not run again, as long as the code is the same: the
  record keeps a fingerprint of every file and directory under the root (path, permissions and
  contents; a symlink by the path it holds, not what it points to; leaving out `ignore`, the
  record, the `unproven.toml` itself and unproven's own lock and backups), and of the commands and
  the row's deletion. Anything outside the root that your commands read (a tool's version, a network)
  is not in it. What a row expects is not part of it, so correcting a row's `tests_fail` compares
  it again without running it. A run that is stopped (a closed laptop, a cancelled job) is
  continued from where it stopped; a line it was writing when it stopped is skipped, and that row
  runs again.

When a row cannot run (a build fails) or the run is stopped, every command still running in any
copy is stopped (each command runs in a process group of its own) and the copies are removed.
What a command leaves running in the background after it exits is not followed, as before 0.3.

One run at a time per repository in place: a run holds `.unproven.lock` in the root and another run
there stops at once (a run with `--copy` does not take it). Add to `.gitignore`:

```
.unproven.lock
*.unproven-orig
*.unproven-orig.partial
*.unproven-restore
```

Until the finding a row expects has been seen, the fuzzer's output is read to the end of the
pipe; when it cannot be (a process the fuzzer started keeps it open) or a read fails, the run
stops with an error rather than read what it has as complete.

**It runs your commands.** `build`, `test`, `fuzz`, `probe` and `prepare` are run as written,
with your permissions, many times over. Run unproven only on a repository you trust, or in a
throwaway machine or container, and never where keys or credentials live.

## With an AI agent

The agent does the reading: it chooses the checks, writes the rows, predicts, and explains what came back.
unproven does the deleting and running and decides each row, so the agent does not grade its
own work. Give a Claude Code agent the skill:

```bash
mkdir -p .claude/skills/unproven
curl -fsSL https://raw.githubusercontent.com/fabrknt/unproven/v0.3.0/skills/unproven/SKILL.md \
    -o .claude/skills/unproven/SKILL.md
```

[`skills/unproven/SKILL.md`](skills/unproven/SKILL.md) is also readable as plain instructions for
any other agent. It lists the traps that made our own rows read wrong.

## Where we use it

- [psyto/openhl-solana](https://github.com/psyto/openhl-solana), Chapter 11 (positions and
  liquidation): the handlers were written with Claude on 2026-05-23. A fuzzer found a
  cross-market oracle hole in them five and a half months later. All 17 rows are re-measured in CI
  ([`fuzz/positions/unproven.toml`](https://github.com/psyto/openhl-solana/blob/main/fuzz/positions/unproven.toml)).
  Of the 17, 11 are caught by the fuzzer, 2 by a test only and 4 are refused by something else.
- The same repository, Chapter 12 (the trading vault): 31 rows, written by a fresh agent session
  that had only the skill. 12 were unproven at first. One of them mattered: with
  `share.shares >= shares` deleted, the share count wraps around (the program is built without
  overflow checks), and a holder of 100,000 shares took the vault's whole 200,000. A test now
  states the rule. The other eleven are explained row by row in the chapter
  ([`fuzz/vault/unproven.toml`](https://github.com/psyto/openhl-solana/blob/main/fuzz/vault/unproven.toml)).
- [fabrknt/fivemin](https://github.com/fabrknt/fivemin), a Solidity contract written with Claude on
  2026-11-15 ([`unproven.toml`](https://github.com/fabrknt/fivemin/blob/main/unproven.toml)): 38 checks,
  measured with `test_format = "forge"`. 18 were unproven at first, as predicted row for row; three
  of them would have lost money without their check (a fee taken from a round still pending, or
  from a void round, and a one-sided round paying no one). Tests were added for 11; the other 7
  are redundant, harmless or refused elsewhere, each said so in its row.
- A private Solidity repository, written with Claude in December 2026: 41 rows, each build several
  minutes long. With 0.2 the run was on course for four to five hours with the repository locked;
  0.3 with `--jobs 6 --record` measured all 41 in 49 minutes on copies while work went on. All 41
  are caught by a test. Seven rows were caught by more tests than they named; once their
  `tests_fail` was corrected, the rerun compared them again from the record in under a second.

## Status

0.3: cargo test and Foundry; `--copy`, `--jobs` and `--record` for long runs. Used on three
repositories (a Rust/Solana one and two Solidity ones; one of them private).
Planned next: other test runners, and finding the checks automatically (from
[solinv](https://github.com/psyto/solinv) for Solana programs).

## License

Apache-2.0.
