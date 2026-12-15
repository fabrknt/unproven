//! unproven: for each check in code an AI wrote, what happens when it is
//! deleted.
//!
//! A `unproven.toml` lists the checks, how to delete each one, and what
//! should notice: the fuzzer finds it, a test fails, or something else
//! refuses the call instead. unproven deletes each check in turn, rebuilds,
//! runs the tests (and the fuzzer and the probe, if there are any), and fails
//! if a row no longer reads the way the file says. A check that nothing
//! notices is unproven: the code would behave the same without it, as far as
//! anything in the repository can tell.
//!
//!     unproven <unproven.toml> [--only <text>] [--no-baseline]
//!              [--copy] [--jobs <n>] [--record <file>]
//!
//! Exit codes: 0 every row holds, 1 a row does not, 2 something could not
//! run (a command failed, a fuzzer never started, a deletion did not apply).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

#[derive(Deserialize)]
struct Claims {
    /// The repository root, relative to this file. Every path and
    /// command below is taken from there.
    root: String,
    /// Pages that print the table; every `row` must appear in each.
    #[serde(default)]
    docs: Vec<String>,
    /// Run once before anything else (building a fuzz harness, say).
    #[serde(default)]
    prepare: Vec<String>,
    /// Rebuilds the program after each deletion.
    build: String,
    /// Runs the tests. Failures are read in `test_format`.
    test: String,
    /// `cargo` (default): `test <path::name> ... FAILED`. `forge`: the JSON that
    /// `forge test --json` prints, each test named `<file>::<Contract>::<name>`.
    #[serde(default)]
    test_format: TestFormat,
    /// Runs the fuzzer; findings are lines starting `[FUZZ_FINDING] [`.
    fuzz: Option<String>,
    #[serde(default = "default_fuzz_seconds")]
    fuzz_seconds: u64,
    /// A line the fuzzer prints while it runs. A run that never prints it
    /// did not fuzz, and its "no finding" means nothing.
    #[serde(default = "default_fuzz_alive")]
    fuzz_alive: String,
    /// Prints how each call ended, one line each:
    /// `PROBE <spec> | <variant> | ok=<bool> | <log> ...`.
    probe: Option<String>,
    /// Names of files and directories (at any depth) that are neither
    /// copied by `--copy` nor part of what `--record` compares: build
    /// output, mostly. Default: `.git`, `target`, `out`, `cache`,
    /// `node_modules`.
    ignore: Option<Vec<String>>,
    claim: Vec<Claim>,
}

const DEFAULT_IGNORE: [&str; 5] = [".git", "target", "out", "cache", "node_modules"];

#[derive(Deserialize, Default, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
enum TestFormat {
    #[default]
    Cargo,
    Forge,
}

#[derive(Deserialize)]
struct Claim {
    /// The row as the chapter prints it.
    row: String,
    /// The same row in a translation, where it reads differently.
    #[serde(default)]
    also: Vec<String>,
    file: String,
    /// Text that occurs once in the file, at the start of the function the
    /// deletion is made in; the function ends at its matching closing brace.
    in_fn: String,
    /// Text that occurs once inside that function.
    find: String,
    replace: String,
    /// Text one of the fuzzer's findings must contain, every piece of it;
    /// absent means no finding.
    fuzz: Option<Vec<String>>,
    /// Tests that must fail, by full path or by the last segment if that is
    /// unambiguous; every other test must pass.
    #[serde(default)]
    tests_fail: Vec<String>,
    /// For a check something else stands in for: what refused the call.
    refused: Option<Refused>,
}

#[derive(Deserialize)]
struct Refused {
    /// Picks the probe line: `<spec> | <variant>`, matched exactly.
    probe: String,
    /// Text the rest of that line must contain.
    log: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
struct Outcome {
    findings: Vec<String>,
    failed_tests: Vec<String>,
    probe: Vec<String>,
}

/// The file being edited, so a failure or a signal can put it back.
static EDITING: Mutex<Option<PathBuf>> = Mutex::new(None);
/// The process groups of every command running (build, test, probe, fuzzer),
/// so a signal or an error can stop them. Held while a command is spawned and
/// its group recorded, so a stop cannot fall between the two and leave the
/// group running; once `STOPPING` is set, nothing more is spawned.
static GROUPS: Mutex<Vec<Group>> = Mutex::new(Vec::new());

/// A process group unproven started. A group id is a process id, and once a
/// group is empty the id can be handed to an unrelated process, which a later
/// signal would then reach. So a group is signalled only while it is pinned:
/// by its `pin`, a process of ours that sleeps in it until the group is
/// stopped, or (a fuzzer) by its leader, not reaped until it is stopped.
struct Group {
    pgid: i32,
    pin: Option<std::process::Child>,
}
/// Set by the first thread that ends the run. Any other thread that would
/// end it, or start a command, waits for the process to exit instead.
static STOPPING: AtomicBool = AtomicBool::new(false);
/// The thread that set `STOPPING`, which may go on ending the run (an error
/// while putting a file back, during a stop, ends it from the same thread).
static STOPPER: Mutex<Option<std::thread::ThreadId>> = Mutex::new(None);
/// `<root>/.unproven.lock`, held for the whole run: two runs in one
/// repository would read each other's deletions as the original.
static LOCK: Mutex<Option<PathBuf>> = Mutex::new(None);
/// The directory holding the copies of `--copy`, removed when the run ends.
static COPIES: Mutex<Option<PathBuf>> = Mutex::new(None);

struct Opts {
    path: String,
    only: Option<String>,
    baseline: bool,
    copy: bool,
    jobs: usize,
    record: Option<PathBuf>,
}

fn parse_args(args: &[String]) -> Result<Opts, String> {
    let mut path = None;
    let mut only = None;
    let mut baseline = true;
    let mut copy = false;
    let mut jobs = 1;
    let mut record = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--only" => only = Some(it.next().ok_or("--only needs a text")?.clone()),
            "--no-baseline" => baseline = false,
            "--copy" => copy = true,
            "--jobs" => {
                let v = it.next().ok_or("--jobs needs a number")?;
                jobs = v
                    .parse()
                    .ok()
                    .filter(|n: &usize| *n >= 1)
                    .ok_or(format!("--jobs {v}: not a number of 1 or more"))?;
            }
            "--record" => record = Some(PathBuf::from(it.next().ok_or("--record needs a file")?)),
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            s if path.is_none() => path = Some(s.to_string()),
            s => return Err(format!("unexpected argument {s}")),
        }
    }
    Ok(Opts {
        path: path.ok_or("no unproven.toml given")?,
        only,
        baseline,
        // Several rows at once cannot share one working tree.
        copy: copy || jobs > 1,
        jobs,
        record,
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return;
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("unproven {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let opts = parse_args(&args).unwrap_or_else(|e| {
        eprintln!("unproven: {e}\n\n{USAGE}");
        std::process::exit(2);
    });
    let path = opts.path.as_str();

    // Ctrl-C, a cancelled CI job or a panic must not leave a check deleted.
    // These keep the backup: the main thread may still be writing.
    ctrlc::set_handler(|| {
        begin_stop();
        stop_all_groups();
        put_back(true);
        remove_copies();
        release_lock();
        std::process::exit(130);
    })
    .unwrap_or_else(|e| die(&format!("signal handler: {e}")));
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        begin_stop();
        stop_all_groups();
        put_back(true);
        remove_copies();
        release_lock();
        default_hook(info);
        // A panic in a worker must not leave the others running.
        std::process::exit(101);
    }));

    let text = std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    let claims: Claims = toml::from_str(&text).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    let root = Path::new(path)
        .parent()
        .unwrap_or(Path::new("."))
        .join(&claims.root);
    let root = root
        .canonicalize()
        .unwrap_or_else(|e| die(&format!("{}: {e}", root.display())));

    for c in &claims.claim {
        if c.fuzz.is_some() && claims.fuzz.is_none() {
            die(&format!(
                "{}: expects a fuzz finding, but there is no `fuzz` command",
                c.row
            ));
        }
        if c.refused.is_some() && claims.probe.is_none() {
            die(&format!(
                "{}: names what refused it, but there is no `probe` command",
                c.row
            ));
        }
    }

    // With --copy the repository is only read, so it needs no lock.
    if !opts.copy {
        take_lock(&root);
    }

    // A file is replaced by renaming over it, which would turn a symlink
    // into a copy and leave its target changed.
    for c in &claims.claim {
        let path = root.join(&c.file);
        if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            die(&format!(
                "{}: is a symlink; name the file it points to",
                c.file
            ));
        }
    }

    // With --copy, a claim's file must be inside the root once every symlink
    // is resolved: a symlinked directory or an absolute path would lead the
    // deletion out of the copy, into the repository or elsewhere.
    if opts.copy {
        for c in &claims.claim {
            inside(&root, &c.file);
        }
    }

    // A run killed half-way leaves a backup; put the original back first.
    // With --copy the repository is not written to, so it is left to a run
    // in place: copying it now would copy the deletion.
    for c in &claims.claim {
        let file = root.join(&c.file);
        if !opts.copy {
            restore_backup(&file);
        } else if backup_of(&file).exists() {
            die(&format!(
                "{} is left from an interrupted run in place; run once without --copy to put {} back",
                backup_of(&file).display(),
                c.file
            ));
        }
    }
    // Every deletion must apply before anything runs.
    for c in &claims.claim {
        let src = std::fs::read_to_string(root.join(&c.file))
            .unwrap_or_else(|e| die(&format!("{}: {e}", c.file)));
        delete_check(&src, c).unwrap_or_else(|e| die(&format!("{}: {e}", c.row)));
    }

    let only = opts.only.as_ref();
    let selected: Vec<&Claim> = claims
        .claim
        .iter()
        .filter(|c| only.is_none_or(|o| c.row.contains(o.as_str())))
        .collect();
    if selected.is_empty() {
        die(&format!("no row contains {only:?}"));
    }

    // Only the rows being run are looked for, so `--only` while a page is
    // being written does not drown the result.
    let mut missing = 0;
    for doc in &claims.docs {
        let body =
            std::fs::read_to_string(root.join(doc)).unwrap_or_else(|e| die(&format!("{doc}: {e}")));
        for c in selected.iter().filter(|c| {
            !std::iter::once(&c.row)
                .chain(&c.also)
                .any(|r| body.contains(r.as_str()))
        }) {
            println!("MISSING  {doc} has no row {}", c.row);
            missing += 1;
        }
    }

    let ignore: Vec<String> = claims
        .ignore
        .clone()
        .unwrap_or_else(|| DEFAULT_IGNORE.iter().map(|s| s.to_string()).collect());
    let record_path = opts.record.as_deref().map(absolute_file);
    // The record and the claims file are not the code: a row whose
    // expectation is corrected keeps its outcome.
    let toml_path = absolute_file(Path::new(path));
    let skip: Vec<PathBuf> = record_path
        .iter()
        .cloned()
        .chain(std::iter::once(toml_path))
        .collect();
    // What the code is now: a recorded row counts only for the same code.
    let source = (record_path.is_some() || opts.copy)
        .then(|| fingerprint(&root, &walk(&root, &ignore, &skip)));
    let record = record_path
        .as_ref()
        .map(|p| Record::open(p, source.clone().unwrap_or_default()));
    let base_key = commands_key(&claims, None);
    let keys: Vec<String> = selected
        .iter()
        .map(|c| commands_key(&claims, Some(c)))
        .collect();
    let recorded = |key: &str| record.as_ref().and_then(|r| r.done.get(key).cloned());

    let mut outs: Vec<Option<Outcome>> = keys.iter().map(|k| recorded(k)).collect();
    let pending: Vec<usize> = (0..selected.len()).filter(|&i| outs[i].is_none()).collect();
    let base_recorded = recorded(&base_key);
    let need_baseline = opts.baseline && base_recorded.is_none();
    if let Some(p) = &record_path {
        eprintln!(
            "{} of {} row(s) from {}",
            selected.len() - pending.len(),
            selected.len(),
            p.display()
        );
    }
    let work = need_baseline || !pending.is_empty();

    // Where the rows run: the repository itself, or copies of it.
    let dirs: Vec<PathBuf> = match (opts.copy, work) {
        (false, _) => vec![root.clone()],
        (true, false) => vec![],
        (true, true) => make_copies(
            &root,
            &ignore,
            &skip,
            opts.jobs.min(pending.len()).max(1),
            source.as_deref().unwrap_or_default(),
            &claims
                .claim
                .iter()
                .map(|c| c.file.as_str())
                .collect::<Vec<_>>(),
        ),
    };
    if work {
        for dir in &dirs {
            for cmd in &claims.prepare {
                run_ok(dir, cmd);
            }
        }
    }
    if opts.baseline {
        let out = base_recorded.unwrap_or_else(|| {
            run_ok(&dirs[0], &claims.build);
            measure(&dirs[0], &claims, None)
        });
        if !out.findings.is_empty() || !out.failed_tests.is_empty() {
            println!(
                "BASELINE the code as it is: findings {:?}, failed tests {:?}",
                out.findings, out.failed_tests
            );
            finish(1);
        }
        // Only a clean baseline is kept: a failing one is run again.
        if let (Some(r), true) = (&record, need_baseline) {
            r.save(&base_key, &out);
        }
        println!("baseline: no finding, every test passes");
    }

    // Results are printed in the file's order, each as soon as every row
    // before it is done.
    let printed = Mutex::new(0usize);
    let print_ready = |outs: &[Option<Outcome>], printed: &mut usize| {
        while let Some(Some(out)) = outs.get(*printed) {
            print_row(selected[*printed], out);
            *printed += 1;
        }
    };
    print_ready(
        &outs,
        &mut printed.lock().unwrap_or_else(|e| e.into_inner()),
    );
    let board = Mutex::new(std::mem::take(&mut outs));
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for dir in &dirs {
            let (board, next, printed, pending, keys) = (&board, &next, &printed, &pending, &keys);
            let (claims, selected, record) = (&claims, &selected, &record);
            s.spawn(move || {
                while let Some(&i) = pending.get(next.fetch_add(1, Ordering::SeqCst)) {
                    let c = selected[i];
                    eprintln!("[{}/{}] {} ...", i + 1, selected.len(), c.row);
                    let out = run_row(dir, claims, c, !opts.copy);
                    if let Some(r) = record {
                        r.save(&keys[i], &out);
                    }
                    let mut board = board.lock().unwrap_or_else(|e| e.into_inner());
                    board[i] = Some(out);
                    print_ready(
                        &board,
                        &mut printed.lock().unwrap_or_else(|e| e.into_inner()),
                    );
                }
            });
        }
    });
    // Leave the code built as it is in the repository.
    if !opts.copy && work {
        run_ok(&root, &claims.build);
    }
    // The copies are removed by `finish`, after what the commands left
    // running there is stopped.

    let outs = board.into_inner().unwrap_or_else(|e| e.into_inner());
    let mut tally = [0usize; 4];
    let mut mismatched = 0;
    for (c, out) in selected.iter().zip(&outs) {
        tally[kind(c) as usize] += 1;
        let out = out.as_ref().expect("every row ran");
        if !compare(c, out).is_empty() {
            mismatched += 1;
        }
    }

    println!(
        "{} by the fuzzer, {} by a test only, {} refused by something else, {} unproven",
        tally[Kind::Fuzz as usize],
        tally[Kind::Test as usize],
        tally[Kind::Refused as usize],
        tally[Kind::Unproven as usize]
    );

    if missing + mismatched > 0 {
        println!("{mismatched} row(s) measured differently, {missing} row(s) missing from a page");
        finish(1);
    }
    // Ends whatever the commands left running, and lets go of the lock.
    finish(0);
}

/// Deletes the row's check in `dir`, rebuilds, measures, and puts the check
/// back. In place, the original is backed up first (see `apply`); in a copy
/// it is simply written back, since the copy is thrown away on any failure.
fn run_row(dir: &Path, claims: &Claims, c: &Claim, in_place: bool) -> Outcome {
    let file = dir.join(&c.file);
    let original =
        std::fs::read_to_string(&file).unwrap_or_else(|e| die(&format!("{}: {e}", c.file)));
    let mutated = delete_check(&original, c).unwrap_or_else(|e| die(&format!("{}: {e}", c.row)));
    if in_place {
        apply(&file, &original, &mutated);
    } else {
        durable_replace(&file, mutated.as_bytes())
            .unwrap_or_else(|e| die(&format!("{}: {e}", file.display())));
    }
    run_ok(dir, &claims.build);
    let out = measure(dir, claims, Some(c));
    if in_place {
        put_back(false);
    } else {
        durable_replace(&file, original.as_bytes())
            .unwrap_or_else(|e| die(&format!("{}: {e}", file.display())));
    }
    out
}

fn print_row(c: &Claim, out: &Outcome) {
    let problems = compare(c, out);
    if problems.is_empty() {
        println!("ok       {}  [{}]", c.row, kind(c).label());
        if let Some(why) = evidence(c, out) {
            println!("           {why}");
        }
    } else {
        println!("MISMATCH {}", c.row);
        for p in problems {
            println!("           {p}");
        }
    }
}

/// Each row's outcome, kept as it is measured, one JSON line each, so a run
/// that is stopped can be continued. A line counts only for the code it was
/// measured on (`source`) and the same commands and deletion (`key`); what
/// the row expects is not part of the key, so a row whose expectation is
/// corrected is compared again without being run again.
struct Record {
    file: Mutex<std::fs::File>,
    source: String,
    done: HashMap<String, Outcome>,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    source: String,
    key: String,
    #[serde(flatten)]
    outcome: Outcome,
}

impl Record {
    fn open(path: &Path, source: String) -> Record {
        let old = match std::fs::read(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => die(&format!("{}: {e}", path.display())),
        };
        // A line cut short by a killed run does not parse (it may end inside
        // a character), and is skipped on its own.
        let done = old
            .split(|b| *b == b'\n')
            .filter_map(|l| serde_json::from_slice::<Entry>(l).ok())
            .filter(|e| e.source == source)
            .map(|e| (e.key, e.outcome))
            .collect();
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
        // Start on a line of its own after a line cut short.
        if old.last().is_some_and(|b| *b != b'\n') {
            file.write_all(b"\n")
                .unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
        }
        Record {
            file: Mutex::new(file),
            source,
            done,
        }
    }

    fn save(&self, key: &str, outcome: &Outcome) {
        let line = serde_json::to_string(&Entry {
            source: self.source.clone(),
            key: key.to_string(),
            outcome: outcome.clone(),
        })
        .unwrap_or_else(|e| die(&format!("record: {e}")));
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        f.write_all(format!("{line}\n").as_bytes())
            .and_then(|_| f.sync_data())
            .unwrap_or_else(|e| die(&format!("record: {e}")));
    }
}

/// `path` made absolute through its (existing) directory, so it can be
/// compared with the paths `walk` sees.
fn absolute_file(path: &Path) -> PathBuf {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let dir = dir
        .canonicalize()
        .unwrap_or_else(|e| die(&format!("{}: {e}", dir.display())));
    match path.file_name() {
        Some(name) => dir.join(name),
        None => die(&format!("{}: not a file name", path.display())),
    }
}

/// unproven's own files, which are never part of the code.
fn is_ours(name: &str) -> bool {
    name == ".unproven.lock"
        || name.ends_with(".unproven-orig")
        || name.ends_with(".unproven-orig.partial")
        || name.ends_with(".unproven-restore")
}

/// Every file and directory under `root` (relative, sorted, a directory
/// before what is in it), leaving out `ignore`d names at any depth,
/// unproven's own files and the absolute paths in `skip`. A symlink is listed
/// as itself, not followed.
fn walk(root: &Path, ignore: &[String], skip: &[PathBuf]) -> Vec<PathBuf> {
    fn into(root: &Path, rel: &Path, ignore: &[String], skip: &[PathBuf], out: &mut Vec<PathBuf>) {
        let dir = root.join(rel);
        let entries =
            std::fs::read_dir(&dir).unwrap_or_else(|e| die(&format!("{}: {e}", dir.display())));
        for e in entries {
            let e = e.unwrap_or_else(|e| die(&format!("{}: {e}", dir.display())));
            let name = e.file_name();
            let name_s = name.to_string_lossy();
            if ignore.iter().any(|i| *i == name_s) || is_ours(&name_s) {
                continue;
            }
            let rel = rel.join(&name);
            if skip.contains(&root.join(&rel)) {
                continue;
            }
            let ft = e
                .file_type()
                .unwrap_or_else(|e| die(&format!("{}: {e}", rel.display())));
            if ft.is_dir() {
                out.push(rel.clone());
                into(root, &rel, ignore, skip, out);
            } else {
                out.push(rel);
            }
        }
    }
    let mut out = vec![];
    into(root, Path::new(""), ignore, skip, &mut out);
    out.sort();
    out
}

const FNV_OFFSET: u64 = 0xcbf29ce484222325;

fn fnv(h: &mut u64, bytes: &[u8]) {
    for b in bytes {
        *h ^= *b as u64;
        *h = h.wrapping_mul(0x100000001b3);
    }
}

/// One field, length first, so two fields cannot read as another two.
fn field(h: &mut u64, bytes: &[u8]) {
    fnv(h, &(bytes.len() as u64).to_le_bytes());
    fnv(h, bytes);
}

/// The paths, permissions and contents of `files` under `root` (a symlink by
/// its target, a directory by its permissions).
/// Not cryptographic: it tells a changed tree from the same one, nothing
/// more.
fn fingerprint(root: &Path, files: &[PathBuf]) -> String {
    let mut h = FNV_OFFSET;
    for rel in files {
        let abs = root.join(rel);
        field(&mut h, rel.as_os_str().as_encoded_bytes());
        let meta = std::fs::symlink_metadata(&abs)
            .unwrap_or_else(|e| die(&format!("{}: {e}", abs.display())));
        use std::os::unix::fs::PermissionsExt;
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&abs)
                .unwrap_or_else(|e| die(&format!("{}: {e}", abs.display())));
            field(&mut h, b"L");
            field(&mut h, target.as_os_str().as_encoded_bytes());
        } else if meta.is_dir() {
            field(&mut h, b"D");
            field(&mut h, &(meta.permissions().mode() & 0o7777).to_le_bytes());
        } else {
            let bytes =
                std::fs::read(&abs).unwrap_or_else(|e| die(&format!("{}: {e}", abs.display())));
            field(&mut h, b"F");
            field(&mut h, &(meta.permissions().mode() & 0o7777).to_le_bytes());
            field(&mut h, &bytes);
        }
    }
    format!("{h:016x}")
}

/// What decides a measurement besides the code: the commands, and for a row
/// its deletion and what the run is told to look for (a fuzzer stops at the
/// expected finding; a probe runs only for a row that names one).
fn commands_key(claims: &Claims, c: Option<&Claim>) -> String {
    let mut h = FNV_OFFSET;
    for s in [
        claims.build.as_str(),
        claims.test.as_str(),
        &format!("{:?}", claims.test_format),
        &format!("{:?}", claims.fuzz),
        &claims.fuzz_seconds.to_string(),
        &claims.fuzz_alive,
        &format!("{:?}", claims.probe),
        &format!("{:?}", claims.prepare),
    ] {
        field(&mut h, s.as_bytes());
    }
    match c {
        None => field(&mut h, b"baseline"),
        Some(c) => {
            for s in [
                c.file.as_str(),
                &c.in_fn,
                &c.find,
                &c.replace,
                &format!("{:?}", c.fuzz),
                &c.refused.is_some().to_string(),
            ] {
                field(&mut h, s.as_bytes());
            }
        }
    }
    format!("{h:016x}")
}

/// `n` copies of `root` in a new temporary directory, each checked to be the
/// code `source` was taken from.
fn make_copies(
    root: &Path,
    ignore: &[String],
    skip: &[PathBuf],
    n: usize,
    source: &str,
    claim_files: &[&str],
) -> Vec<PathBuf> {
    let base = std::env::temp_dir().join(format!("unproven-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap_or_else(|e| die(&format!("{}: {e}", base.display())));
    let base = base
        .canonicalize()
        .unwrap_or_else(|e| die(&format!("{}: {e}", base.display())));
    *COPIES.lock().unwrap_or_else(|e| e.into_inner()) = Some(base.clone());
    let files = walk(root, ignore, skip);
    (0..n)
        .map(|k| {
            let dst = base.join(format!("w{k}"));
            for rel in &files {
                copy_entry(&root.join(rel), &dst.join(rel));
            }
            // Directories take their permissions last, deepest first, so a
            // read-only one is filled before it is closed.
            for rel in files.iter().rev() {
                set_dir_mode(&root.join(rel), &dst.join(rel));
            }
            if fingerprint(&dst, &walk(&dst, ignore, &[])) != source {
                die("the repository changed while it was being copied; run again");
            }
            for file in claim_files {
                inside(&dst, file);
            }
            eprintln!("copy {}: {}", k + 1, dst.display());
            dst
        })
        .collect()
}

/// `rel` under `dir`, every symlink resolved, is still inside `dir`.
fn inside(dir: &Path, rel: &str) {
    let resolved = dir
        .join(rel)
        .canonicalize()
        .unwrap_or_else(|e| die(&format!("{rel}: {e}")));
    if Path::new(rel).is_absolute() || !resolved.starts_with(dir) {
        die(&format!(
            "{rel}: leads outside {} (to {}); --copy edits only files inside the root",
            dir.display(),
            resolved.display()
        ));
    }
}

fn copy_entry(from: &Path, to: &Path) {
    if let Some(dir) = to.parent() {
        std::fs::create_dir_all(dir).unwrap_or_else(|e| die(&format!("{}: {e}", dir.display())));
    }
    let meta = std::fs::symlink_metadata(from)
        .unwrap_or_else(|e| die(&format!("{}: {e}", from.display())));
    let done = if meta.is_dir() {
        std::fs::create_dir_all(to)
    } else if meta.file_type().is_symlink() {
        std::fs::read_link(from).and_then(|t| std::os::unix::fs::symlink(t, to))
    } else {
        std::fs::copy(from, to).map(|_| ())
    };
    done.unwrap_or_else(|e| die(&format!("{} -> {}: {e}", from.display(), to.display())));
}

fn set_dir_mode(from: &Path, to: &Path) {
    let meta = std::fs::symlink_metadata(from)
        .unwrap_or_else(|e| die(&format!("{}: {e}", from.display())));
    if meta.is_dir() {
        std::fs::set_permissions(to, meta.permissions())
            .unwrap_or_else(|e| die(&format!("{}: {e}", to.display())));
    }
}

fn remove_copies() {
    if let Some(base) = COPIES.lock().unwrap_or_else(|e| e.into_inner()).take() {
        // A directory copied read-only is opened up first, or its contents
        // could not be removed.
        fn open_up(dir: &Path) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    open_up(&e.path());
                }
            }
        }
        open_up(&base);
        let _ = std::fs::remove_dir_all(base);
    }
}

const USAGE: &str = "usage: unproven <unproven.toml> [--only <text>] [--no-baseline]
                [--copy] [--jobs <n>] [--record <file>]

Deletes each check listed in <unproven.toml> in turn, rebuilds, reruns the
tests (and the fuzzer and probe, if configured), and says for each row
whether it still reads the way the file says.

  --only <text>     run only the rows whose `row` contains <text>
  --no-baseline     skip the run on the unchanged code first
  --copy            work in a temporary copy; the repository is only read
  --jobs <n>        run <n> rows at once, each in its own copy (implies --copy)
  --record <file>   keep each row's outcome in <file>; a later run with the
                    same file and the same code reuses it instead of running
                    the row again
  -h, --help        this text
  -V, --version   the version

Exit codes: 0 every row holds, 1 a row does not, 2 something could not run.
Format of the file: https://github.com/fabrknt/unproven#use-it";

/// What the row was decided on, so a reader can see the `ok` is earned.
fn evidence(c: &Claim, out: &Outcome) -> Option<String> {
    let short = |s: &str| s.chars().take(140).collect::<String>();
    if let Some(want) = &c.fuzz {
        return out
            .findings
            .iter()
            .find(|f| matches(f, want))
            .map(|f| format!("finding: {}", short(f)));
    }
    if !c.tests_fail.is_empty() {
        return Some(format!("failed: {}", out.failed_tests.join(", ")));
    }
    if let Some(r) = &c.refused {
        return out
            .probe
            .iter()
            .find(|l| probe_line(l, &r.probe).is_some())
            .map(|l| format!("probe: {}", short(l)));
    }
    Some("no finding, no failing test".into())
}

/// What a row says notices the deletion, the strongest first.
#[derive(Clone, Copy)]
enum Kind {
    Fuzz,
    Test,
    Refused,
    Unproven,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Fuzz => "fuzzer",
            Kind::Test => "test",
            Kind::Refused => "refused elsewhere",
            Kind::Unproven => "UNPROVEN",
        }
    }
}

fn kind(c: &Claim) -> Kind {
    if c.fuzz.is_some() {
        Kind::Fuzz
    } else if !c.tests_fail.is_empty() {
        Kind::Test
    } else if c.refused.is_some() {
        Kind::Refused
    } else {
        Kind::Unproven
    }
}

/// Replaces `find` inside the function that starts at `in_fn`. Both must
/// occur exactly once, so a row cannot quietly delete some other check.
fn delete_check(src: &str, c: &Claim) -> Result<String, String> {
    let starts: Vec<usize> = src.match_indices(&c.in_fn).map(|(i, _)| i).collect();
    let [start] = starts[..] else {
        return Err(format!(
            "`{}` occurs {} times in {}, not once",
            c.in_fn,
            starts.len(),
            c.file
        ));
    };
    let end = function_end(src, start + c.in_fn.len())
        .ok_or(format!("no closing brace for `{}`", c.in_fn))?;
    let body = &src[start..end];
    let hits: Vec<usize> = body.match_indices(&c.find).map(|(i, _)| i).collect();
    let [at] = hits[..] else {
        return Err(format!(
            "`{}` occurs {} times in `{}`, not once",
            c.find,
            hits.len(),
            c.in_fn
        ));
    };
    let at = start + at;
    Ok(format!(
        "{}{}{}",
        &src[..at],
        c.replace,
        &src[at + c.find.len()..]
    ))
}

/// The end of the block whose `{` is the first one at or after `from`,
/// skipping braces in line and (nested) block comments, string and raw
/// string literals, and char literals. It is a scanner for Rust and C-like
/// sources, not a parser: a brace produced by a macro is not seen.
fn function_end(src: &str, from: usize) -> Option<usize> {
    let b = src.as_bytes();
    let mut i = from;
    let mut depth = 0usize;
    let mut opened = false;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let mut nest = 1;
                i += 2;
                while i + 1 < b.len() && nest > 0 {
                    if b[i] == b'/' && b[i + 1] == b'*' {
                        nest += 1;
                        i += 2;
                    } else if b[i] == b'*' && b[i + 1] == b'/' {
                        nest -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                i -= 1;
            }
            // r"..", r#".."#, br#".."#: ends at `"` and the same number of `#`.
            b'r' if (i == 0
                || !is_ident(b[i - 1])
                || (b[i - 1] == b'b' && (i < 2 || !is_ident(b[i - 2]))))
                && raw_hashes(b, i + 1).is_some() =>
            {
                let hashes = raw_hashes(b, i + 1).unwrap_or(0);
                i += 1 + hashes + 1;
                loop {
                    if i >= b.len() {
                        return None;
                    }
                    if b[i] == b'"'
                        && b[i + 1..]
                            .iter()
                            .take(hashes)
                            .filter(|c| **c == b'#')
                            .count()
                            == hashes
                    {
                        i += hashes;
                        break;
                    }
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            // A char literal ('{', '\''), not a lifetime ('a).
            b'\'' if b.get(i + 2) == Some(&b'\'') => i += 2,
            b'\'' if b.get(i + 1) == Some(&b'\\') => {
                i += 2;
                while i < b.len() && b[i] != b'\'' {
                    i += 1;
                }
            }
            b'{' => {
                depth += 1;
                opened = true;
            }
            b'}' if opened => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// At `at`: `#`* then `"`, the opening of a raw string; returns the count.
fn raw_hashes(b: &[u8], at: usize) -> Option<usize> {
    let n = b[at.min(b.len())..]
        .iter()
        .take_while(|c| **c == b'#')
        .count();
    (b.get(at + n) == Some(&b'"')).then_some(n)
}

fn measure(root: &Path, claims: &Claims, c: Option<&Claim>) -> Outcome {
    let (ok, tests) = output(root, &claims.test);
    let failed_tests = failed_tests(claims.test_format, &tests).unwrap_or_else(|e| die(&e));
    // A failing command with no failing test is a build error or a crash,
    // not a measurement.
    if !ok && failed_tests.is_empty() {
        die(&format!(
            "`{}` failed without a failing test:\n{tests}",
            claims.test
        ));
    }
    let expect = c.and_then(|c| c.fuzz.clone());
    let findings = match &claims.fuzz {
        Some(cmd) => fuzz(
            root,
            cmd,
            claims.fuzz_seconds,
            &claims.fuzz_alive,
            expect.as_deref(),
        )
        .unwrap_or_else(|e| die(&e)),
        None => vec![],
    };
    let probe = match (c.and_then(|c| c.refused.as_ref()), &claims.probe) {
        (Some(_), Some(cmd)) => {
            let (ok, out) = output(root, cmd);
            if !ok {
                die(&format!("`{cmd}` failed:\n{out}"));
            }
            out.lines()
                .filter(|l| l.starts_with("PROBE "))
                .map(String::from)
                .collect()
        }
        _ => vec![],
    };
    Outcome {
        findings,
        failed_tests,
        probe,
    }
}

fn compare(c: &Claim, out: &Outcome) -> Vec<String> {
    let mut problems = vec![];
    match &c.fuzz {
        Some(want) if !out.findings.iter().any(|f| matches(f, want)) => {
            problems.push(format!(
                "expected a finding with {want:?}, got {:?}",
                out.findings
            ));
        }
        None if !out.findings.is_empty() => {
            problems.push(format!("expected no finding, got {:?}", out.findings));
        }
        _ => {}
    }
    // Each expected test names exactly one failed test; no other test failed.
    let mut matched = vec![false; out.failed_tests.len()];
    for want in &c.tests_fail {
        let hits: Vec<usize> = (0..out.failed_tests.len())
            .filter(|&i| test_is(&out.failed_tests[i], want))
            .collect();
        match hits[..] {
            [i] => matched[i] = true,
            [] => problems.push(format!(
                "expected test `{want}` to fail; failed: {:?}",
                out.failed_tests
            )),
            _ => problems.push(format!(
                "`{want}` names several failed tests: {:?}",
                out.failed_tests
            )),
        }
    }
    let unexpected: Vec<&String> = out
        .failed_tests
        .iter()
        .zip(&matched)
        .filter(|(_, m)| !**m)
        .map(|(t, _)| t)
        .collect();
    if !unexpected.is_empty() {
        problems.push(format!(
            "tests failed that the row does not name: {unexpected:?}"
        ));
    }
    if let Some(r) = &c.refused {
        let lines: Vec<(&str, Vec<&str>)> = out
            .probe
            .iter()
            .filter_map(|l| probe_line(l, &r.probe))
            .collect();
        match &lines[..] {
            [] => problems.push(format!("no probe line `{}`", r.probe)),
            [(_, rest)] => {
                if rest.first() != Some(&"ok=false") {
                    problems.push(format!("`{}` was not refused: {rest:?}", r.probe));
                } else if !rest[1..].iter().any(|f| f.contains(r.log.as_str())) {
                    problems.push(format!(
                        "`{}` refused, but not with `{}`: {rest:?}",
                        r.probe, r.log
                    ));
                }
            }
            _ => problems.push(format!("{} probe lines `{}`", lines.len(), r.probe)),
        }
    }
    problems
}

/// `want` is a test's full path, or a bare name (no `::`) matching its
/// last segment.
fn test_is(full: &str, want: &str) -> bool {
    full == want || (!want.contains("::") && full.rsplit("::").next() == Some(want))
}

/// `PROBE <spec> | <variant> | ...` for exactly this `<spec> | <variant>`;
/// returns the line and its remaining fields.
fn probe_line<'a>(line: &'a str, select: &str) -> Option<(&'a str, Vec<&'a str>)> {
    let fields: Vec<&str> = line
        .strip_prefix("PROBE ")?
        .split(" | ")
        .map(str::trim)
        .collect();
    let want: Vec<&str> = select.split('|').map(str::trim).collect();
    (fields.len() > want.len() && fields[..want.len()] == want[..])
        .then(|| (line, fields[want.len()..].to_vec()))
}

fn matches(finding: &str, want: &[String]) -> bool {
    want.iter().all(|w| finding.contains(w.as_str()))
}

/// Runs the fuzzer for up to `seconds`, stopping early at the finding the
/// row expects. Crucible checks its own `--timeout` only every 1,000
/// iterations (asymmetric-research/crucible#25), so the clock is kept here.
/// The fuzzer runs until it is stopped: one that exits before the clock,
/// or never prints `alive_marker`, did not measure anything, and its
/// silence is an error, not "no finding".
fn fuzz(
    root: &Path,
    cmd: &str,
    seconds: u64,
    alive_marker: &str,
    expect: Option<&[String]>,
) -> Result<Vec<String>, String> {
    use std::os::unix::process::CommandExt;
    let spawned = {
        let mut groups = spawn_lock();
        let spawned = Command::new("sh")
            .arg("-c")
            .arg(format!("{cmd} 2>&1"))
            .current_dir(root)
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn();
        if let Ok(child) = &spawned {
            groups.push(Group {
                pgid: child.id() as i32,
                pin: None,
            });
        }
        spawned
    };
    let mut child = spawned.map_err(|e| format!("{cmd}: {e}"))?;
    let pgid = child.id() as i32;
    let stdout = child.stdout.take().expect("piped");
    let (tx, rx) = mpsc::channel();
    // Bytes, not `lines()`: output that is not UTF-8 is read lossily
    // instead of ending the stream, and a read error is passed on.
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut buf = vec![];
        loop {
            buf.clear();
            let line = match reader.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(_) => Ok(String::from_utf8_lossy(&buf)
                    .trim_end_matches(['\n', '\r'])
                    .to_string()),
                Err(e) => Err(e.to_string()),
            };
            let failed = line.is_err();
            if tx.send(line).is_err() || failed {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut findings = vec![];
    let mut alive = false;
    let mut tail: Vec<String> = vec![];
    let mut hit = false;
    let mut exited = false;
    // The child is polled as well as its output: a fuzzer can exit while
    // something it started still holds stdout open.
    let take = |line: String,
                findings: &mut Vec<String>,
                alive: &mut bool,
                tail: &mut Vec<String>|
     -> bool {
        if line.starts_with("[FUZZ_FINDING] [") {
            let hit = expect.is_none_or(|e| matches(&line, e));
            findings.push(line);
            hit
        } else {
            *alive |= line.contains(alive_marker);
            tail.push(line);
            if tail.len() > 20 {
                tail.remove(0);
            }
            false
        }
    };
    loop {
        let gone = match child.try_wait() {
            Ok(status) => status.is_some(),
            Err(e) => {
                stop_group(pgid, FUZZ_GRACE);
                forget_group(pgid);
                return Err(format!("waiting for `{cmd}`: {e}"));
            }
        };
        if gone {
            // Read what it printed before it went: until the pipe closes,
            // or, if something it started still holds it, a quiet second.
            while let Ok(line) = rx.recv_timeout(Duration::from_secs(1)) {
                let line = line.map_err(|e| format!("reading `{cmd}`: {e}"))?;
                if take(line, &mut findings, &mut alive, &mut tail) {
                    hit = true;
                    break;
                }
            }
            exited = !hit;
            break;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match rx.recv_timeout(left.min(Duration::from_millis(200))) {
            Ok(line) => {
                let line = line.map_err(|e| format!("reading `{cmd}`: {e}"))?;
                if take(line, &mut findings, &mut alive, &mut tail) {
                    hit = true;
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                exited = true;
                break;
            }
        }
    }
    stop_group(pgid, FUZZ_GRACE);
    // Stopped at the clock: read everything it wrote before it stopped, to
    // the end of the pipe, so a finding printed just before the deadline is
    // not lost. If the pipe does not close, the output is not known whole.
    if !hit && !exited {
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(line) => {
                    let line = line.map_err(|e| format!("reading `{cmd}`: {e}"))?;
                    if take(line, &mut findings, &mut alive, &mut tail) {
                        hit = true;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    forget_group(pgid);
                    let _ = child.wait();
                    return Err(format!("`{cmd}` was stopped, but its output did not close"));
                }
            }
        }
    }
    // Let go of the group before its leader is reaped: after that the id is
    // no longer ours to signal.
    forget_group(pgid);
    let status = child.wait();
    let status = status.map_err(|e| format!("waiting for `{cmd}`: {e}"))?;
    // A finding the row expects shows the fuzzer ran. Anything else must
    // have run to the clock, saying all along that it was alive.
    if !hit {
        if exited {
            return Err(format!(
                "`{cmd}` exited before {seconds}s ({status:?}):\n{}",
                tail.join("\n")
            ));
        }
        if !alive {
            return Err(format!(
                "`{cmd}` never printed `{alive_marker}`:\n{}",
                tail.join("\n")
            ));
        }
    }
    findings.sort();
    findings.dedup();
    Ok(findings)
}

/// Marks the run as ending. A second caller (another worker's error, a
/// signal during a stop) waits for the first to exit the process.
fn begin_stop() {
    let me = std::thread::current().id();
    let mut stopper = STOPPER.lock().unwrap_or_else(|e| e.into_inner());
    if STOPPING.swap(true, Ordering::SeqCst) {
        if *stopper == Some(me) {
            return;
        }
        drop(stopper);
        loop {
            std::thread::park();
        }
    }
    *stopper = Some(me);
}

/// `GROUPS`, to spawn a command under; once the run is ending, waits for the
/// exit instead, so nothing new starts.
fn spawn_lock() -> std::sync::MutexGuard<'static, Vec<Group>> {
    let groups = GROUPS.lock().unwrap_or_else(|e| e.into_inner());
    if STOPPING.load(Ordering::SeqCst) {
        drop(groups);
        loop {
            std::thread::park();
        }
    }
    groups
}

/// Stops every running command (on a signal or an error).
fn stop_all_groups() {
    let mut groups = GROUPS.lock().unwrap_or_else(|e| e.into_inner());
    let all: Vec<Group> = groups.drain(..).collect();
    stop_groups(all, 1);
}

/// Takes the group out of `GROUPS`, so nothing signals it any more.
fn forget_group(pgid: i32) -> Option<Group> {
    let mut groups = GROUPS.lock().unwrap_or_else(|e| e.into_inner());
    let i = groups.iter().position(|g| g.pgid == pgid)?;
    Some(groups.remove(i))
}

/// The processes in the group, by `pgrep -g`.
fn group_members(pgid: i32) -> usize {
    Command::new("pgrep")
        .args(["-g", &pgid.to_string()])
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().count())
        .unwrap_or(0)
}

/// Whether any process is left in the group.
fn group_alive(pgid: i32) -> bool {
    Command::new("kill")
        .args(["-0", "--", &format!("-{pgid}")])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Seconds a fuzzer is given after SIGINT to stop on its own, as before 0.3.
const FUZZ_GRACE: u64 = 9;

/// Interrupts a command's process group, then terminates and finally kills
/// whatever is left after `grace` seconds. SIGINT alone is not enough: a
/// non-interactive shell starts its background jobs with SIGINT ignored, and
/// a shell waiting on a child can outlive SIGTERM.
fn stop_group(pgid: i32, grace: u64) {
    stop_groups(vec![Group { pgid, pin: None }], grace);
}

/// `stop_group` for several groups at once: each signal goes to all of
/// them, then the wait is shared.
fn stop_groups(groups: Vec<Group>, grace: u64) {
    let mut left: Vec<Group> = groups.into_iter().filter(|g| g.pgid > 0).collect();
    for (signal, wait) in [("-INT", grace), ("-TERM", 1), ("-KILL", 0)] {
        for g in &left {
            let _ = Command::new("kill")
                .args([signal, "--", &format!("-{}", g.pgid)])
                .stderr(Stdio::null())
                .status();
        }
        let stop = Instant::now() + Duration::from_secs(wait);
        // A group is gone when `kill -0` finds no process in it. A pin that
        // has exited is reaped, or it would stay in the group as a zombie;
        // a group with members left goes on existing without it.
        loop {
            left.retain_mut(|g| {
                if let Some(pin) = &mut g.pin {
                    let _ = pin.try_wait();
                }
                group_alive(g.pgid)
            });
            if left.is_empty() || Instant::now() >= stop {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if left.is_empty() {
            return;
        }
    }
}

/// Runs `cmd` in a process group of its own, known to `GROUPS` while it
/// runs, so an error elsewhere or a signal stops it before copies are
/// removed.
fn output(root: &Path, cmd: &str) -> (bool, String) {
    use std::os::unix::process::CommandExt;
    let spawned = {
        let mut groups = spawn_lock();
        // The pin first: the group is named after it and lives as long as it.
        let pin = Command::new("sleep")
            .arg("2147483647")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn();
        pin.and_then(|pin| {
            let pgid = pin.id() as i32;
            groups.push(Group {
                pgid,
                pin: Some(pin),
            });
            Command::new("sh")
                .arg("-c")
                .arg(format!("{cmd} 2>&1"))
                .current_dir(root)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .process_group(pgid)
                .spawn()
                .map(|child| (pgid, child))
        })
    };
    let (pgid, child) = spawned.unwrap_or_else(|e| die(&format!("{cmd}: {e}")));
    let out = child.wait_with_output();
    // Something the command left running in the background stays known (the
    // pin keeps the id ours), so the end of the run or a stop ends it too. A
    // group with only the pin left is let go.
    if group_members(pgid) <= 1 {
        if let Some(Group {
            pin: Some(mut pin), ..
        }) = forget_group(pgid)
        {
            let _ = pin.kill();
            let _ = pin.wait();
        }
    }
    let out = out.unwrap_or_else(|e| die(&format!("{cmd}: {e}")));
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn run_ok(root: &Path, cmd: &str) {
    let (ok, out) = output(root, cmd);
    if !ok {
        die(&format!("`{cmd}` failed:\n{out}"));
    }
}

fn backup_of(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".unproven-orig");
    PathBuf::from(name)
}

/// The backup is written in full to a temporary name and then renamed, so
/// a backup that exists is always a whole copy of the original.
fn publish_backup(backup: &Path, original: &str) -> std::io::Result<()> {
    let tmp = partial_of(backup);
    let mut f = std::fs::File::create(&tmp)?;
    std::io::Write::write_all(&mut f, original.as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, backup)?;
    // The rename itself must survive a crash before the source is changed.
    sync_dir(backup)
}

fn partial_of(backup: &Path) -> PathBuf {
    let mut name = backup.as_os_str().to_owned();
    name.push(".partial");
    PathBuf::from(name)
}

fn restore_backup(file: &Path) {
    // A partial backup never became the backup, and a half-written restore
    // never replaced the file; neither is a copy of anything.
    let _ = std::fs::remove_file(partial_of(&backup_of(file)));
    let _ = std::fs::remove_file(restoring_of(file));
    let backup = backup_of(file);
    if backup.exists() {
        // Copied, not renamed: the backup is let go only once the file is
        // back and synced.
        let restored = std::fs::read(&backup).and_then(|original| durable_replace(file, &original));
        if let Err(e) = restored.and_then(|_| std::fs::remove_file(&backup)) {
            eprintln!(
                "unproven: could not put {} back from {}: {e}",
                file.display(),
                backup.display()
            );
            finish(2);
        }
        println!("restored {} from an interrupted run", file.display());
    }
}

/// Writes the original next to the file, then the deletion into it. Both
/// happen under the lock `put_back` takes, so a signal either comes before
/// (nothing to restore) or after (the deletion is there to undo), never in
/// between. `die` is called only once the lock is released.
fn apply(file: &Path, original: &str, mutated: &str) {
    let backup = backup_of(file);
    let result = {
        let mut editing = EDITING.lock().unwrap_or_else(|e| e.into_inner());
        if backup.exists() {
            Err(format!(
                "{} already exists; refusing to overwrite it",
                backup.display()
            ))
        } else if let Err(e) = publish_backup(&backup, original) {
            Err(format!("{}: {e}", backup.display()))
        } else {
            *editing = Some(file.to_path_buf());
            durable_replace(file, mutated.as_bytes())
                .map_err(|e| format!("{}: {e}", file.display()))
        }
    };
    if let Err(e) = result {
        die(&e);
    }
}

/// Puts the file being edited back from its backup. On failure the backup
/// stays on disk and the run stops: no later row may start from a file that
/// is not the original. `keep_backup` leaves it for the next run as well.
fn put_back(keep_backup: bool) {
    // The lock is held until the file is back, so a signal arriving
    // meanwhile waits for it instead of finding nothing to restore.
    let mut editing = EDITING.lock().unwrap_or_else(|e| e.into_inner());
    let Some(file) = editing.clone() else {
        return;
    };
    let backup = backup_of(&file);
    // Written whole to a temporary name, synced and renamed over the file,
    // and the directory synced: only then is the backup let go.
    let restored = std::fs::read(&backup)
        .and_then(|original| durable_replace(&file, &original).map(|_| original))
        .and_then(|original| std::fs::read(&file).map(|now| now == original));
    match restored {
        Ok(true) => {
            *editing = None;
            if !keep_backup {
                let _ = std::fs::remove_file(&backup);
            }
        }
        _ => {
            // Let go of the lock first: a stop already under way (a signal)
            // needs it to finish, and this thread would wait for that stop.
            drop(editing);
            eprintln!(
                "unproven: could not put {} back; the original is in {}",
                file.display(),
                backup.display()
            );
            finish(2);
        }
    }
}

/// Replaces `file` with `bytes` so that after a crash it is either the old
/// file or the new one, never part of either. Keeps the file's permissions.
fn durable_replace(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = restoring_of(file);
    let mut f = std::fs::File::create(&tmp)?;
    std::io::Write::write_all(&mut f, bytes)?;
    if let Ok(meta) = std::fs::metadata(file) {
        f.set_permissions(meta.permissions())?;
    }
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, file)?;
    sync_dir(file)
}

fn sync_dir(file: &Path) -> std::io::Result<()> {
    match file.parent() {
        Some(dir) => std::fs::File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

fn restoring_of(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".unproven-restore");
    PathBuf::from(name)
}

fn default_fuzz_seconds() -> u64 {
    45
}

/// The failed tests, each once, in the order they appear; an error when the output does not show a
/// finished run (a build error), or shows a run that measured less than it says.
fn failed_tests(format: TestFormat, out: &str) -> Result<Vec<String>, String> {
    match format {
        TestFormat::Cargo => {
            if !out.contains("test result:") {
                return Err(format!("the tests did not run:\n{out}"));
            }
            Ok(out
                .lines()
                .filter_map(|l| l.strip_prefix("test ")?.strip_suffix(" ... FAILED"))
                .map(String::from)
                .collect())
        }
        TestFormat::Forge => forge_failures(out),
    }
}

/// Reads `forge test --json`: one JSON object, `{"<file>:<Contract>": {"test_results":
/// {"<name>(<args>)": {"status": ...}}}}`. Structured output, so a line a test prints cannot pass
/// for a suite header, and two contracts of one name in different files stay apart. A skipped test
/// stops the run: it measured nothing. A failed `setUp` is the failure `<file>::<Contract>::setUp`
/// (the suite's tests did not run), so a row has to name it to count it.
fn forge_failures(out: &str) -> Result<Vec<String>, String> {
    let line = out
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or_else(|| format!("no `forge test --json` output (is --json in `test`?):\n{out}"))?;
    let v: serde_json::Value = serde_json::from_str(line)
        .map_err(|e| format!("`forge test --json` output did not parse: {e}\n{out}"))?;
    let suites = v
        .as_object()
        .ok_or("`forge test --json` output is not an object")?;
    let mut failed = vec![];
    let mut ran = 0;
    for (suite, body) in suites {
        let (file, contract) = suite
            .rsplit_once(':')
            .ok_or_else(|| format!("unexpected suite name `{suite}`"))?;
        let results = body["test_results"]
            .as_object()
            .ok_or_else(|| format!("suite `{suite}` has no test_results"))?;
        for (test, r) in results {
            let name = test.split('(').next().unwrap_or(test);
            let full = format!("{file}::{contract}::{name}");
            match r["status"].as_str() {
                Some("Success") => ran += 1,
                Some("Failure") => {
                    ran += 1;
                    failed.push(full);
                }
                Some("Skipped") => {
                    return Err(format!(
                        "`{full}` was skipped: a skipped test measures nothing"
                    ))
                }
                other => return Err(format!("`{full}` has status {other:?}")),
            }
        }
    }
    if ran == 0 {
        return Err(format!("`forge test --json` ran no test:\n{out}"));
    }
    Ok(failed)
}

fn default_fuzz_alive() -> String {
    "[FUZZ_PULSE]".into()
}

fn die(msg: &str) -> ! {
    begin_stop();
    eprintln!("unproven: {msg}");
    stop_all_groups();
    put_back(false);
    end(2);
}

fn finish(code: i32) -> ! {
    begin_stop();
    stop_all_groups();
    end(code);
}

fn end(code: i32) -> ! {
    release_lock();
    remove_copies();
    std::process::exit(code);
}

fn take_lock(root: &Path) {
    let lock = root.join(".unproven.lock");
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock)
    {
        Ok(mut f) => {
            let _ =
                std::io::Write::write_all(&mut f, format!("{}\n", std::process::id()).as_bytes());
            *LOCK.lock().unwrap_or_else(|e| e.into_inner()) = Some(lock);
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            eprintln!(
                "unproven: {} exists: another run is going in this repository, or one was killed. \
                 If none is running, delete it and run again.",
                lock.display()
            );
            std::process::exit(2);
        }
        Err(e) => {
            eprintln!("unproven: {}: {e}", lock.display());
            std::process::exit(2);
        }
    }
}

fn release_lock() {
    if let Some(lock) = LOCK.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = std::fs::remove_file(lock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(in_fn: &str, find: &str) -> Claim {
        Claim {
            row: "r".into(),
            also: vec![],
            file: "f.rs".into(),
            in_fn: in_fn.into(),
            find: find.into(),
            replace: "X".into(),
            fuzz: None,
            tests_fail: vec![],
            refused: None,
        }
    }

    #[test]
    fn deletion_stays_in_its_function() {
        // `a` closes on its own line; the check in `b` must not be reachable.
        let src = "fn a() { }\nfn b() {\n    check();\n}\n";
        assert!(delete_check(src, &claim("fn a(", "check();")).is_err());
        assert_eq!(
            delete_check(src, &claim("fn b(", "check();")).unwrap(),
            "fn a() { }\nfn b() {\n    X\n}\n"
        );
    }

    #[test]
    fn braces_in_strings_comments_and_chars_do_not_end_the_function() {
        let src = "fn a() {\n    let s = \"}\"; // }\n    /* } */ let c = '}';\n    check();\n}\nfn b() { check(); }\n";
        assert!(delete_check(src, &claim("fn a(", "check();"))
            .unwrap()
            .starts_with("fn a() {\n    let s"));
        assert!(delete_check(src, &claim("fn a(", "check();"))
            .unwrap()
            .contains("    X\n}\nfn b() { check(); }"));
    }

    #[test]
    fn ambiguous_text_is_refused() {
        let src = "fn a() { check(); check(); }\n";
        assert!(delete_check(src, &claim("fn a(", "check();")).is_err());
        let src = "fn a() { check(); }\n// fn a(\n";
        assert!(delete_check(src, &claim("fn a(", "check();")).is_err());
    }

    #[test]
    fn raw_strings_and_nested_comments_do_not_end_the_function() {
        let src = "fn a() {\n    let s = r#\"}\"#; let t = br\"}\";\n    /* outer /* } */ } */\n    check();\n}\nfn b() { check(); }\n";
        assert!(delete_check(src, &claim("fn a(", "check();"))
            .unwrap()
            .contains("    X\n}\nfn b() { check(); }"));
        // A raw identifier is not a raw string.
        let src = "fn a() {\n    let r#type = 1;\n    check();\n}\n";
        assert!(delete_check(src, &claim("fn a(", "check();")).is_ok());
    }

    #[test]
    fn a_fuzzer_that_did_not_run_is_an_error() {
        let dir = std::env::temp_dir();
        let alive = "[FUZZ_PULSE]";
        let pulse = "while true; do echo '[FUZZ_PULSE]'; sleep 0.2; done";
        assert_eq!(fuzz(&dir, pulse, 1, alive, None), Ok(vec![]));
        assert!(
            fuzz(&dir, "printf '[FUZZ_PULSE]\\n'; exit 0", 3, alive, None)
                .unwrap_err()
                .contains("exited before")
        );
        assert!(fuzz(&dir, "sleep 5", 1, alive, None)
            .unwrap_err()
            .contains("never printed"));
        // Exits, while a process it started keeps stdout open.
        assert!(fuzz(
            &dir,
            "echo '[FUZZ_PULSE]'; (sleep 5) & exit 0",
            3,
            alive,
            None
        )
        .unwrap_err()
        .contains("exited before"));
        let found = fuzz(
            &dir,
            "echo '[FUZZ_FINDING] [x] boom'; sleep 5",
            3,
            alive,
            Some(&["boom".to_string()][..]),
        )
        .unwrap();
        assert_eq!(found, vec!["[FUZZ_FINDING] [x] boom".to_string()]);
    }

    #[test]
    fn a_partial_backup_is_never_restored() {
        let dir = std::env::temp_dir().join(format!("unproven-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("lib.rs");
        std::fs::write(&file, "intact").unwrap();
        std::fs::write(partial_of(&backup_of(&file)), "trunc").unwrap();
        restore_backup(&file);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "intact");
        assert!(!partial_of(&backup_of(&file)).exists());
        publish_backup(&backup_of(&file), "intact").unwrap();
        std::fs::write(&file, "mutated").unwrap();
        restore_backup(&file);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "intact");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn forge_json_failures_are_named_by_file_and_contract() {
        let out = r#"Compiling 3 files
{"test/a/Dual.t.sol:DualTest":{"test_results":{"testGuard()":{"status":"Failure"},"testOk()":{"status":"Success"}}},"test/b/Dual.t.sol:DualTest":{"test_results":{"testGuard()":{"status":"Failure"},"testFuzz_x(uint96,bool)":{"status":"Success"}}}}"#;
        let failed = failed_tests(TestFormat::Forge, out).unwrap();
        assert_eq!(
            failed,
            vec![
                "test/a/Dual.t.sol::DualTest::testGuard",
                "test/b/Dual.t.sol::DualTest::testGuard"
            ]
        );
        // a row names a test by its full name, or by the bare test name when that is unambiguous:
        // `testGuard` names two failures here, which compare refuses
        assert!(test_is(&failed[0], "testGuard") && test_is(&failed[1], "testGuard"));
        assert!(test_is(
            &failed[0],
            "test/a/Dual.t.sol::DualTest::testGuard"
        ));
        assert!(!test_is(
            &failed[1],
            "test/a/Dual.t.sol::DualTest::testGuard"
        ));
    }

    #[test]
    fn forge_json_refuses_runs_that_measured_nothing() {
        let skipped = r#"{"test/V.t.sol:VTest":{"test_results":{"testW()":{"status":"Skipped"}}}}"#;
        assert!(failed_tests(TestFormat::Forge, skipped)
            .unwrap_err()
            .contains("skipped"));
        assert!(
            failed_tests(TestFormat::Forge, "Error: Compiler run failed")
                .unwrap_err()
                .contains("--json")
        );
        assert!(failed_tests(TestFormat::Forge, "{}")
            .unwrap_err()
            .contains("ran no test"));
        // a failed setUp is named, not read as the suite's tests passing
        let setup = r#"{"test/V.t.sol:VTest":{"test_results":{"setUp()":{"status":"Failure"}}}}"#;
        assert_eq!(
            failed_tests(TestFormat::Forge, setup).unwrap(),
            vec!["test/V.t.sol::VTest::setUp"]
        );
        // text that only looks like forge output is not a run
        let text = "Ran 2 tests for test/Real.t.sol:RealTest\n[FAIL: x] testOne() (gas: 1)\nSuite result: FAILED.";
        assert!(failed_tests(TestFormat::Forge, text).is_err());
    }

    #[test]
    fn test_names_match_by_path_or_unambiguous_last_segment() {
        assert!(test_is("tests::a::rejects", "rejects"));
        assert!(test_is("tests::a::rejects", "tests::a::rejects"));
        assert!(!test_is("tests::other::a::rejects", "a::rejects"));
        assert!(!test_is("tests::a::rejects_more", "rejects"));
        let mut c = claim("fn a(", "x");
        c.tests_fail = vec!["rejects".into()];
        let out = Outcome {
            findings: vec![],
            failed_tests: vec!["a::rejects".into(), "b::rejects".into()],
            probe: vec![],
        };
        assert!(compare(&c, &out).iter().any(|p| p.contains("several")));
    }

    #[test]
    fn probe_lines_are_selected_exactly() {
        let mut c = claim("fn a(", "x");
        c.refused = Some(Refused {
            probe: "open | signer off".into(),
            log: "unauthorized".into(),
        });
        let out = |lines: &[&str]| Outcome {
            findings: vec![],
            failed_tests: vec![],
            probe: lines.iter().map(|l| l.to_string()).collect(),
        };
        // A different spec whose name contains the selector does not count.
        assert!(!compare(
            &c,
            &out(&["PROBE open_position | signer off | ok=false | - | unauthorized"])
        )
        .is_empty());
        assert!(compare(
            &c,
            &out(&["PROBE open | signer off | ok=false | - | unauthorized signer"])
        )
        .is_empty());
        assert!(!compare(
            &c,
            &out(&["PROBE open | signer off | ok=true | - | unauthorized signer"])
        )
        .is_empty());
    }
}
