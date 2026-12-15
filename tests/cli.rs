//! The binary end to end, on a tiny repository whose "test" is a shell line:
//! it fails `t::guard_<n>` for each `check_<n>();` missing from `src/f.rs`,
//! and counts its runs in a file outside the repository.

use std::path::PathBuf;
use std::process::Command;

struct Repo {
    dir: PathBuf,
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Default)]
struct Shape<'a> {
    /// The build command (default `true`).
    build: Option<&'a str>,
    /// Shell run when row `n`'s check is missing, before the result.
    when_missing: Option<&'a dyn Fn(usize) -> String>,
    /// The test also fails `t::repo_touched` if the repository's own file
    /// is missing any check while it runs (for runs in a copy).
    watch_repo: bool,
    /// A name suffix for each test, to put other characters in the record.
    suffix: &'a str,
}

impl Repo {
    fn new(name: &str, rows: usize) -> Repo {
        Repo::shaped(name, rows, Shape::default())
    }

    fn shaped(name: &str, rows: usize, shape: Shape) -> Repo {
        let dir = std::env::temp_dir().join(format!("unproven-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("repo/src")).unwrap();
        std::fs::create_dir_all(dir.join("tmp")).unwrap();
        let body: String = (0..rows).map(|n| format!("    check_{n}();\n")).collect();
        std::fs::write(dir.join("repo/src/f.rs"), format!("fn a() {{\n{body}}}\n")).unwrap();
        let own = dir.join("repo/src/f.rs");
        let mut test = format!("echo x >> {}; ", dir.join("runs").display());
        for n in 0..rows {
            let extra = shape.when_missing.map(|f| f(n)).unwrap_or_default();
            test.push_str(&format!(
                "grep -q 'check_{n}();' src/f.rs || {{ {extra} echo 'test t::guard_{n}{} ... FAILED'; f=1; }}; ",
                shape.suffix
            ));
            if shape.watch_repo {
                test.push_str(&format!(
                    "grep -q 'check_{n}();' {} || {{ echo 'test t::repo_touched ... FAILED'; f=1; }}; ",
                    own.display()
                ));
            }
        }
        test.push_str("echo 'test result: done'; exit ${f:-0}");
        let mut toml = format!(
            "root = \".\"\nbuild = {:?}\ntest = {test:?}\n",
            shape.build.unwrap_or("true")
        );
        for n in 0..rows {
            toml.push_str(&format!(
                "[[claim]]\nrow = \"row {n}\"\nfile = \"src/f.rs\"\nin_fn = \"fn a(\"\nfind = \"check_{n}();\"\nreplace = \"\"\ntests_fail = [\"guard_{n}{}\"]\n",
                shape.suffix
            ));
        }
        std::fs::write(dir.join("repo/unproven.toml"), toml).unwrap();
        Repo { dir }
    }

    fn run(&self, args: &[&str]) -> (i32, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_unproven"))
            .arg(self.dir.join("repo/unproven.toml"))
            .args(args)
            .env("TMPDIR", self.dir.join("tmp"))
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    }

    fn runs(&self) -> usize {
        std::fs::read_to_string(self.dir.join("runs"))
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    fn src(&self) -> String {
        std::fs::read_to_string(self.path("repo/src/f.rs")).unwrap()
    }

    fn edit_toml(&self, from: &str, to: &str) {
        let p = self.path("repo/unproven.toml");
        let t = std::fs::read_to_string(&p).unwrap();
        assert!(t.contains(from), "{from}");
        std::fs::write(&p, t.replacen(from, to, 1)).unwrap();
    }

    /// The copies left in the temporary directory.
    fn copies_left(&self) -> usize {
        std::fs::read_dir(self.path("tmp")).unwrap().count()
    }
}

fn ok_rows(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| l.strip_prefix("ok       "))
        .map(|l| l.split("  [").next().unwrap().to_string())
        .collect()
}

fn rows(n: usize) -> Vec<String> {
    (0..n).map(|n| format!("row {n}")).collect()
}

#[test]
fn in_place_measures_every_row() {
    let r = Repo::new("inplace", 3);
    let (code, out) = r.run(&[]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(ok_rows(&out), rows(3));
    assert_eq!(r.runs(), 4); // baseline + 3 rows
}

#[test]
fn copy_never_writes_to_the_repository() {
    // The test line looks at the repository's own file while every row runs.
    let r = Repo::shaped(
        "copy",
        3,
        Shape {
            watch_repo: true,
            ..Default::default()
        },
    );
    let before = r.src();
    // A run in place holds the lock; a run in a copy does not need it.
    std::fs::write(r.path("repo/.unproven.lock"), "1\n").unwrap();
    let (code, out) = r.run(&["--copy"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(r.src(), before);
    assert_eq!(r.copies_left(), 0);
    std::fs::remove_file(r.path("repo/.unproven.lock")).unwrap();
}

#[test]
fn copy_refuses_a_claim_that_leads_out_of_the_root() {
    let r = Repo::new("escape", 1);
    let before = r.src();
    std::os::unix::fs::symlink(r.path("repo/src"), r.path("repo/link")).unwrap();
    r.edit_toml("file = \"src/f.rs\"", "file = \"link/f.rs\"");
    let (code, out) = r.run(&["--copy"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("leads outside"), "{out}");
    assert_eq!(r.src(), before);
}

#[test]
fn jobs_print_in_the_files_order() {
    // Row 0 is the slowest, so it finishes last; each row notes when it ends.
    let order = std::env::temp_dir().join(format!("unproven-cli-order-{}", std::process::id()));
    let _ = std::fs::remove_file(&order);
    let note = |n: usize| {
        let wait = if n == 0 { "sleep 2;" } else { "" };
        format!("{wait} echo {n} >> {};", order.display())
    };
    let r = Repo::shaped(
        "jobs",
        4,
        Shape {
            when_missing: Some(&note),
            ..Default::default()
        },
    );
    let (code, out) = r.run(&["--jobs", "4"]);
    assert_eq!(code, 0, "{out}");
    let finished = std::fs::read_to_string(&order).unwrap();
    let _ = std::fs::remove_file(&order);
    assert_eq!(finished.lines().last(), Some("0"), "{finished}");
    assert_eq!(ok_rows(&out), rows(4));
}

#[test]
fn a_record_is_reused_for_the_same_code_only() {
    let r = Repo::new("record", 3);
    let rec = r.path("rec.jsonl");
    let rec = rec.to_str().unwrap();
    let (code, out) = r.run(&["--copy", "--record", rec]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(r.runs(), 4);

    // Same code: nothing runs again, and the verdicts are the same.
    let (code, again) = r.run(&["--copy", "--record", rec]);
    assert_eq!(code, 0, "{again}");
    assert_eq!(r.runs(), 4);
    assert_eq!(ok_rows(&again), ok_rows(&out));

    // A row's expectation corrected: compared again, not run again.
    r.edit_toml("tests_fail = [\"guard_1\"]", "tests_fail = []");
    let (code, wrong) = r.run(&["--copy", "--record", rec]);
    assert_eq!(code, 1, "{wrong}");
    assert!(wrong.contains("MISMATCH row 1"), "{wrong}");
    assert_eq!(r.runs(), 4);
    r.edit_toml("tests_fail = []", "tests_fail = [\"guard_1\"]");

    // A row's deletion changed: that row alone runs again.
    r.edit_toml(
        "find = \"check_2();\"\nreplace = \"\"",
        "find = \"check_2();\"\nreplace = \" \"",
    );
    let (code, _) = r.run(&["--copy", "--record", rec]);
    assert_eq!(code, 0);
    assert_eq!(r.runs(), 5);

    // A command changed: everything runs again.
    r.edit_toml("build = \"true\"", "build = \"true; true\"");
    let (code, _) = r.run(&["--copy", "--record", rec]);
    assert_eq!(code, 0);
    assert_eq!(r.runs(), 9);

    // The code changed (a new file): everything runs again.
    std::fs::write(r.path("repo/src/g.rs"), "// new\n").unwrap();
    let (code, _) = r.run(&["--copy", "--record", rec]);
    assert_eq!(code, 0);
    assert_eq!(r.runs(), 13);
}

#[test]
fn a_record_notices_a_lost_executable_bit() {
    use std::os::unix::fs::PermissionsExt;
    let r = Repo::shaped(
        "perm",
        1,
        Shape {
            build: Some("./build.sh"),
            ..Default::default()
        },
    );
    let script = r.path("repo/build.sh");
    std::fs::write(&script, "#!/bin/sh\ntrue\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let rec = r.path("rec.jsonl");
    let rec = rec.to_str().unwrap();
    assert_eq!(r.run(&["--record", rec]).0, 0);
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o644)).unwrap();
    // Not reused: the build is run again, and fails.
    assert_eq!(r.run(&["--record", rec]).0, 2);
}

#[test]
fn a_record_cut_short_is_continued() {
    // Test names outside ASCII, so a cut can fall inside a character.
    let r = Repo::shaped(
        "cut",
        3,
        Shape {
            suffix: "_確認",
            ..Default::default()
        },
    );
    let rec = r.path("rec.jsonl");
    let (code, out) = r.run(&["--record", rec.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    let bytes = std::fs::read(&rec).unwrap();
    let lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    assert!(lines.len() >= 4);
    // Keep the baseline and row 0, and row 1's line up to the middle of `確`.
    let at = lines[2]
        .windows(3)
        .position(|w| w == "確".as_bytes())
        .unwrap()
        + 1;
    let mut cut = [lines[0], b"\n", lines[1], b"\n"].concat();
    cut.extend_from_slice(&lines[2][..at]);
    assert!(std::str::from_utf8(&cut).is_err());
    std::fs::write(&rec, cut).unwrap();
    let before = r.runs();
    let (code, out) = r.run(&["--record", rec.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(ok_rows(&out), rows(3));
    assert_eq!(r.runs() - before, 2); // rows 1 and 2 only
                                      // The rows after the cut line start on lines of their own.
    let parsed = std::fs::read(&rec)
        .unwrap()
        .split(|b| *b == b'\n')
        .filter(|l| serde_json::from_slice::<serde_json::Value>(l).is_ok())
        .count();
    assert_eq!(parsed, 4);
}

#[test]
fn a_failing_worker_stops_the_others_and_removes_the_copies() {
    // Row 1's build fails; the other rows' tests would write a marker after
    // three seconds, unless they are stopped.
    let marker = std::env::temp_dir().join(format!("unproven-cli-marker-{}", std::process::id()));
    let _ = std::fs::remove_file(&marker);
    let late = |n: usize| {
        if n == 1 {
            String::new()
        } else {
            format!("sleep 3; touch {};", marker.display())
        }
    };
    let r = Repo::shaped(
        "stop",
        4,
        Shape {
            build: Some("grep -q 'check_1();' src/f.rs || { sleep 1; exit 1; }"),
            when_missing: Some(&late),
            ..Default::default()
        },
    );
    let (code, out) = r.run(&["--jobs", "4", "--no-baseline"]);
    assert_eq!(code, 2, "{out}");
    std::thread::sleep(std::time::Duration::from_secs(4));
    let left = marker.exists();
    let _ = std::fs::remove_file(&marker);
    assert!(!left, "a test kept running after the run ended");
    assert_eq!(r.copies_left(), 0);
}

#[test]
fn copy_refuses_a_repository_left_mid_run() {
    let r = Repo::new("leftover", 1);
    std::fs::write(r.path("repo/src/f.rs.unproven-orig"), r.src()).unwrap();
    let (code, _) = r.run(&["--copy"]);
    assert_eq!(code, 2);
    assert!(r.path("repo/src/f.rs.unproven-orig").exists());
}

#[test]
fn unknown_options_are_refused() {
    let r = Repo::new("opts", 1);
    assert_eq!(r.run(&["--jobz", "2"]).0, 2);
    assert_eq!(r.run(&["--jobs", "0"]).0, 2);
    assert_eq!(r.run(&["--jobs"]).0, 2);
}

#[test]
fn what_a_command_leaves_running_ends_with_the_run() {
    // The build starts a helper in the background and returns at once; the
    // helper would write a marker five seconds later.
    let marker =
        std::env::temp_dir().join(format!("unproven-cli-helper-marker-{}", std::process::id()));
    let _ = std::fs::remove_file(&marker);
    let build = format!("(sleep 5; touch {}) > /dev/null 2>&1 &", marker.display());
    let r = Repo::shaped(
        "helper",
        1,
        Shape {
            build: Some(&build),
            ..Default::default()
        },
    );
    let (code, out) = r.run(&["--copy"]);
    assert_eq!(code, 0, "{out}");
    std::thread::sleep(std::time::Duration::from_secs(6));
    let left = marker.exists();
    let _ = std::fs::remove_file(&marker);
    assert!(!left, "a helper the build started outlived the run: {out}");
}

#[test]
fn directories_are_copied_and_count_in_the_record() {
    use std::os::unix::fs::PermissionsExt;
    // The build needs an empty directory and a closed one, as they are.
    let r = Repo::shaped(
        "dirs",
        1,
        Shape {
            build: Some("test -d empty && test \"$(ls -ld closed | cut -c1-10)\" = drwx------"),
            ..Default::default()
        },
    );
    std::fs::create_dir(r.path("repo/empty")).unwrap();
    std::fs::create_dir(r.path("repo/closed")).unwrap();
    std::fs::write(r.path("repo/closed/x"), "x").unwrap();
    std::fs::set_permissions(
        r.path("repo/closed"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let rec = r.path("rec.jsonl");
    let rec = rec.to_str().unwrap();
    let (code, out) = r.run(&["--copy", "--record", rec]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(r.copies_left(), 0);
    let runs = r.runs();
    // A directory's permissions changed: not reused, and the build now fails.
    std::fs::set_permissions(
        r.path("repo/closed"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let (code, out) = r.run(&["--copy", "--record", rec]);
    assert_eq!(code, 2, "{out}");
    assert_eq!(r.runs(), runs);
    assert_eq!(r.copies_left(), 0);
}
