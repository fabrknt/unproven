//! The binary end to end, on a tiny repository whose "test" is a shell line:
//! it fails `t::guard_<n>` for each `check_<n>();` missing from `src/f.rs`,
//! and counts its runs in a file outside the repository.

use std::path::{Path, PathBuf};
use std::process::Command;

struct Repo {
    dir: PathBuf,
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Repo {
    fn new(name: &str, rows: usize) -> Repo {
        let dir = std::env::temp_dir().join(format!("unproven-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("repo/src")).unwrap();
        let body: String = (0..rows).map(|n| format!("    check_{n}();\n")).collect();
        std::fs::write(dir.join("repo/src/f.rs"), format!("fn a() {{\n{body}}}\n")).unwrap();
        let mut test = format!("echo x >> {}; ", dir.join("runs").display());
        for n in 0..rows {
            test.push_str(&format!(
                "grep -q 'check_{n}();' src/f.rs || {{ echo 'test t::guard_{n} ... FAILED'; f=1; }}; "
            ));
        }
        test.push_str("echo 'test result: done'; exit ${f:-0}");
        let mut toml = format!("root = \".\"\nbuild = \"true\"\ntest = {test:?}\n");
        for n in 0..rows {
            toml.push_str(&format!(
                "[[claim]]\nrow = \"row {n}\"\nfile = \"src/f.rs\"\nin_fn = \"fn a(\"\nfind = \"check_{n}();\"\nreplace = \"\"\ntests_fail = [\"guard_{n}\"]\n"
            ));
        }
        std::fs::write(dir.join("repo/unproven.toml"), toml).unwrap();
        Repo { dir }
    }

    fn run(&self, args: &[&str]) -> (i32, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_unproven"))
            .arg(self.dir.join("repo/unproven.toml"))
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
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
}

fn ok_rows(stdout: &str) -> Vec<&str> {
    stdout
        .lines()
        .filter_map(|l| l.strip_prefix("ok       "))
        .collect()
}

fn src(r: &Repo) -> String {
    std::fs::read_to_string(r.path("repo/src/f.rs")).unwrap()
}

#[test]
fn in_place_measures_every_row() {
    let r = Repo::new("inplace", 3);
    let (code, out) = r.run(&[]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(ok_rows(&out).len(), 3);
    assert_eq!(r.runs(), 4); // baseline + 3 rows
}

#[test]
fn copy_never_writes_to_the_repository() {
    let r = Repo::new("copy", 3);
    let before = src(&r);
    // A run in place holds the lock; a run in a copy does not need it.
    std::fs::write(r.path("repo/.unproven.lock"), "1\n").unwrap();
    let (code, out) = r.run(&["--copy"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(src(&r), before);
    std::fs::remove_file(r.path("repo/.unproven.lock")).unwrap();
    let leftovers: Vec<_> = std::fs::read_dir(r.path("repo/src"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(leftovers.len(), 1, "{leftovers:?}");
}

#[test]
fn jobs_print_in_the_files_order() {
    let r = Repo::new("jobs", 6);
    let (code, out) = r.run(&["--jobs", "3"]);
    assert_eq!(code, 0, "{out}");
    let rows: Vec<String> = ok_rows(&out)
        .iter()
        .map(|l| l.split("  [").next().unwrap().to_string())
        .collect();
    let want: Vec<String> = (0..6).map(|n| format!("row {n}")).collect();
    assert_eq!(rows, want);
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
    let toml = std::fs::read_to_string(r.path("repo/unproven.toml")).unwrap();
    std::fs::write(
        r.path("repo/unproven.toml"),
        toml.replacen("tests_fail = [\"guard_1\"]", "tests_fail = []", 1),
    )
    .unwrap();
    let (code, wrong) = r.run(&["--copy", "--record", rec]);
    assert_eq!(code, 1, "{wrong}");
    assert!(wrong.contains("MISMATCH row 1"), "{wrong}");
    assert_eq!(r.runs(), 4);
    std::fs::write(r.path("repo/unproven.toml"), toml).unwrap();

    // The code changed: every row runs again.
    std::fs::write(r.path("repo/src/g.rs"), "// new\n").unwrap();
    let (code, _) = r.run(&["--copy", "--record", rec]);
    assert_eq!(code, 0);
    assert_eq!(r.runs(), 8);
}

#[test]
fn a_record_cut_short_is_continued() {
    let r = Repo::new("cut", 3);
    let rec = r.path("rec.jsonl");
    let (code, _) = r.run(&["--record", rec.to_str().unwrap()]);
    assert_eq!(code, 0);
    // Keep the baseline and row 0, and half of row 1's line, as a killed run
    // would leave it.
    let text = std::fs::read_to_string(&rec).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4);
    let cut = format!(
        "{}\n{}\n{}",
        lines[0],
        lines[1],
        &lines[2][..lines[2].len() / 2]
    );
    std::fs::write(&rec, cut).unwrap();
    let before = r.runs();
    let (code, out) = r.run(&["--record", rec.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(ok_rows(&out).len(), 3);
    assert_eq!(r.runs() - before, 2); // rows 1 and 2 only
                                      // The cut line is skipped; the rows after it start on lines of their own.
    let parsed = std::fs::read_to_string(&rec)
        .unwrap()
        .lines()
        .filter(|l| serde_json::from_str::<serde_json::Value>(l).is_ok())
        .count();
    assert_eq!(parsed, 4);
}

#[test]
fn copy_refuses_a_repository_left_mid_run() {
    let r = Repo::new("leftover", 1);
    std::fs::write(r.path("repo/src/f.rs.unproven-orig"), src(&r)).unwrap();
    let (code, _) = r.run(&["--copy"]);
    assert_eq!(code, 2);
    assert!(Path::new(&r.path("repo/src/f.rs.unproven-orig")).exists());
}

#[test]
fn unknown_options_are_refused() {
    let r = Repo::new("opts", 1);
    assert_eq!(r.run(&["--jobz", "2"]).0, 2);
    assert_eq!(r.run(&["--jobs", "0"]).0, 2);
    assert_eq!(r.run(&["--jobs"]).0, 2);
}
