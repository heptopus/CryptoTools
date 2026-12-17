// pgpedit: command line mode (-e / -d / -s / -c / -k / -i).

use std::ffi::OsString;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::gpg;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Encrypt,
    Decrypt,
    Sign,
    Check,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Overwrite {
    Ask,
    All,
}

struct Opts {
    op: Option<Op>,
    args: Vec<PathBuf>,
    output: Option<PathBuf>,
    force: bool,
    recursive: bool,
    delete: bool,
}

struct Batch {
    overwrite: Overwrite,
    quit: bool,
    ok: usize,
    skipped: usize,
    errors: usize,
}

enum Outcome {
    Done,
    Skipped,
}

/// Returns `Some(exit code)` if the arguments request a CLI action, `None` to start the editor.
pub fn try_run() -> Option<ExitCode> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let first = args.first()?.to_string_lossy().into_owned();

    match first.as_str() {
        "-h" | "--help" | "/?" | "-?" => {
            print_help();
            return Some(ExitCode::SUCCESS);
        }
        "-v" | "--version" => {
            println!("{} {} (Microsoft Edit {})", gpg::app_name(), gpg::VERSION, env!("CARGO_PKG_VERSION"));
            return Some(ExitCode::SUCCESS);
        }
        "-k" | "--export-key" => return Some(run_simple(|| gpg::public_key_armored())),
        "-i" | "--info" => return Some(run_simple(|| gpg::key_summary())),
        "-e" | "--encrypt" | "-d" | "--decrypt" | "-s" | "--sign" | "-c" | "--check" => {}
        _ => return None,
    }

    let mut o = Opts { op: None, args: Vec::new(), output: None, force: false, recursive: false, delete: false };
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let s = a.to_string_lossy();
        match s.as_ref() {
            "-e" | "--encrypt" => o.op = Some(Op::Encrypt),
            "-d" | "--decrypt" => o.op = Some(Op::Decrypt),
            "-s" | "--sign" => o.op = Some(Op::Sign),
            "-c" | "--check" => o.op = Some(Op::Check),
            "-f" | "--force" => o.force = true,
            "-r" | "--recursive" => o.recursive = true,
            "-x" | "--delete" => o.delete = true,
            "-o" | "--output" => match it.next() {
                Some(p) => o.output = Some(PathBuf::from(p)),
                None => return Some(fail("після -o потрібне ім'я файлу")),
            },
            "--" => o.args.extend(it.by_ref().map(PathBuf::from)),
            _ if s.starts_with('-') && s.len() > 1 => {
                return Some(fail(&format!("невідомий параметр {s} (див. {} -h)", gpg::app_name())));
            }
            _ => o.args.push(PathBuf::from(a)),
        }
    }

    let op = o.op.unwrap();
    if o.args.is_empty() {
        return Some(fail(&format!("не вказано файл або маску (див. {} -h)", gpg::app_name())));
    }
    if o.delete && !matches!(op, Op::Encrypt | Op::Decrypt) {
        return Some(fail("-x (видалити вихідний файл) працює лише з -e або -d"));
    }

    // Expand masks / folders.
    let mut files: Vec<(PathBuf, bool)> = Vec::new(); // (path, came from a mask)
    let mut expand_errors = 0;
    for a in &o.args {
        match expand(a, o.recursive) {
            Ok(list) => files.extend(list),
            Err(e) => {
                eprintln!("{}: {}: {e}", gpg::app_name(), a.display());
                expand_errors += 1;
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    files.retain(|(p, _)| seen.insert(p.clone()));

    if o.output.is_some() && files.len() > 1 {
        return Some(fail("-o можна використовувати лише з одним файлом"));
    }
    if let Err(e) = gpg::keyring() {
        return Some(fail(&e));
    }

    let mut b = Batch {
        overwrite: if o.force { Overwrite::All } else { Overwrite::Ask },
        quit: false,
        ok: 0,
        skipped: 0,
        errors: expand_errors,
    };

    // Filter what does not fit the operation (only for files that came from a mask/folder).
    let files: Vec<PathBuf> = files
        .into_iter()
        .filter(|(p, from_mask)| {
            let keep = !*from_mask || fits(op, p);
            if !keep {
                b.skipped += 1;
            }
            keep
        })
        .map(|(p, _)| p)
        .collect();

    if files.is_empty() {
        eprintln!("{}: немає файлів для обробки", gpg::app_name());
        return Some(ExitCode::FAILURE);
    }

    // PIN once for the whole batch.
    if matches!(op, Op::Decrypt | Op::Sign) {
        if gpg::is_demo() {
            return Some(fail(&gpg::demo_message()));
        }
        if let Err(e) = ensure_unlocked() {
            return Some(fail(&e));
        }
    }

    let batch_mode = files.len() > 1 || o.args.iter().any(|a| has_wildcard(a) || a.is_dir());
    for f in &files {
        if b.quit {
            break;
        }
        let r = match op {
            Op::Encrypt => do_encrypt(f, &o, &mut b),
            Op::Decrypt => do_decrypt(f, &o, &mut b),
            Op::Sign => do_sign(f, &o, &mut b),
            Op::Check => do_check(f, &o),
        };
        match r {
            Ok(Outcome::Done) => b.ok += 1,
            Ok(Outcome::Skipped) => b.skipped += 1,
            Err(e) => {
                eprintln!("{}: {}: {e}", gpg::app_name(), f.display());
                b.errors += 1;
            }
        }
    }

    if batch_mode {
        eprintln!(
            "\nГотово: оброблено {}, пропущено {}, помилок {}{}",
            b.ok,
            b.skipped,
            b.errors,
            if b.quit { " (перервано)" } else { "" }
        );
    }
    Some(if b.errors == 0 && !b.quit { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn run_simple(f: impl FnOnce() -> gpg::Result<String>) -> ExitCode {
    match f() {
        Ok(s) => {
            print!("{s}");
            if !s.ends_with('\n') {
                println!();
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("{}: {msg}", gpg::app_name());
    ExitCode::FAILURE
}

// ------------------------------------------------------------------ masks

fn has_wildcard(p: &Path) -> bool {
    p.file_name().is_some_and(|n| n.to_string_lossy().contains(['*', '?']))
}

/// `*` and `?` matching; case-insensitive on Windows.
fn wildcard_match(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = if cfg!(windows) {
        (pattern.to_lowercase().chars().collect(), name.to_lowercase().chars().collect())
    } else {
        (pattern.chars().collect(), name.chars().collect())
    };
    let (mut pi, mut ni) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn walk(dir: &Path, pattern: &str, recursive: bool, out: &mut Vec<(PathBuf, bool)>) -> io::Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let Ok(ft) = e.file_type() else { continue };
        let path = e.path();
        if ft.is_dir() {
            if recursive {
                // Unreadable subfolders are skipped silently.
                let _ = walk(&path, pattern, recursive, out);
            }
        } else if wildcard_match(pattern, &e.file_name().to_string_lossy()) {
            out.push((path, true));
        }
    }
    Ok(())
}

/// Expands one argument: plain file, folder (with -r) or mask in the file name part.
fn expand(arg: &Path, recursive: bool) -> gpg::Result<Vec<(PathBuf, bool)>> {
    let mut out = Vec::new();
    if has_wildcard(arg) {
        let pattern = arg.file_name().unwrap().to_string_lossy().into_owned();
        let dir = match arg.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        if dir.to_string_lossy().contains(['*', '?']) {
            return Err("маска дозволена лише в імені файлу, не в шляху до папки".into());
        }
        walk(&dir, &pattern, recursive, &mut out).map_err(|e| format!("не вдалося прочитати папку: {e}"))?;
        if out.is_empty() {
            return Err("за маскою нічого не знайдено".into());
        }
        // Strip the leading "./" for nicer output.
        for (p, _) in &mut out {
            if let Ok(rest) = p.strip_prefix(".") {
                *p = rest.to_path_buf();
            }
        }
    } else if arg.is_dir() {
        if !recursive {
            return Err("це папка — додайте маску (папка\\*.*) або -r".into());
        }
        walk(arg, "*", true, &mut out).map_err(|e| format!("не вдалося прочитати папку: {e}"))?;
        if arg == Path::new(".") {
            for (p, _) in &mut out {
                if let Ok(rest) = p.strip_prefix(".") {
                    *p = rest.to_path_buf();
                }
            }
        }
    } else {
        out.push((arg.to_path_buf(), false));
    }
    Ok(out)
}

fn ext_lower(p: &Path) -> String {
    p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default()
}

/// Whether a file found by a mask makes sense for the operation.
fn fits(op: Op, p: &Path) -> bool {
    let ext = ext_lower(p);
    let is_self = std::env::current_exe().ok().is_some_and(|me| me == p || std::fs::canonicalize(p).ok() == Some(me));
    if is_self {
        return false;
    }
    match op {
        Op::Encrypt => !matches!(ext.as_str(), "asc" | "gpg" | "pgp" | "sig"),
        Op::Decrypt => match ext.as_str() {
            "gpg" | "pgp" => true,
            "asc" => is_armored_message(p),
            _ => false,
        },
        Op::Sign => ext != "sig",
        Op::Check => ext != "sig" && with_ext(p, ".sig").exists(),
    }
}

fn is_armored_message(p: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(p) else { return false };
    let mut buf = [0u8; 256];
    let n = io::Read::read(&mut f, &mut buf).unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).trim_start().starts_with(gpg::MSG_BEGIN)
}

// ------------------------------------------------------------------ operations

fn read(p: &Path) -> gpg::Result<Vec<u8>> {
    std::fs::read(p).map_err(|e| format!("не вдалося прочитати: {e}"))
}

fn with_ext(p: &Path, ext: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(ext);
    PathBuf::from(s)
}

/// Ok(true) = written, Ok(false) = skipped by the user.
fn write_out(dst: &Path, data: &[u8], b: &mut Batch) -> gpg::Result<bool> {
    if dst.exists() && b.overwrite == Overwrite::Ask {
        if !io::stdin().is_terminal() {
            eprintln!("⏭  {} вже існує — пропущено (-f перезаписує)", dst.display());
            return Ok(false);
        }
        match ask_overwrite(dst) {
            'y' => {}
            'a' => b.overwrite = Overwrite::All,
            'q' => {
                b.quit = true;
                return Ok(false);
            }
            _ => {
                eprintln!("⏭  {} — пропущено", dst.display());
                return Ok(false);
            }
        }
    }
    std::fs::write(dst, data).map_err(|e| format!("не вдалося записати {}: {e}", dst.display()))?;
    Ok(true)
}

fn do_encrypt(f: &Path, o: &Opts, b: &mut Batch) -> gpg::Result<Outcome> {
    let data = read(f)?;
    let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let out = gpg::encrypt(&data, &name, true)?;
    let dst = o.output.clone().unwrap_or_else(|| with_ext(f, ".asc"));
    if !write_out(&dst, &out, b)? {
        return Ok(Outcome::Skipped);
    }
    if o.delete {
        delete_source(f, &dst, &out)?;
        eprintln!("🔐 {} → {}  (оригінал видалено)", f.display(), dst.display());
    } else {
        eprintln!("🔐 {} → {}", f.display(), dst.display());
    }
    Ok(Outcome::Done)
}

fn decrypt_target(f: &Path, embedded: &str) -> PathBuf {
    if matches!(ext_lower(f).as_str(), "asc" | "gpg" | "pgp") {
        return f.with_extension("");
    }
    // Unknown extension: fall back to the file name stored inside the message.
    let embedded = Path::new(embedded).file_name().map(PathBuf::from);
    match embedded {
        Some(n) if !n.as_os_str().is_empty() => f.with_file_name(n),
        _ => with_ext(f, ".out"),
    }
}

fn do_decrypt(f: &Path, o: &Opts, b: &mut Batch) -> gpg::Result<Outcome> {
    let data = read(f)?;
    let dec = gpg::decrypt(&data)?;
    let dst = o.output.clone().unwrap_or_else(|| decrypt_target(f, &dec.file_name));
    if dst == f {
        return Err("файл-результат збігається з вихідним; вкажіть -o".into());
    }
    if !write_out(&dst, &dec.data, b)? {
        return Ok(Outcome::Skipped);
    }
    if o.delete {
        delete_source(f, &dst, &dec.data)?;
        eprintln!("🔓 {} → {}  (зашифрований файл видалено)", f.display(), dst.display());
    } else {
        eprintln!("🔓 {} → {}", f.display(), dst.display());
    }
    Ok(Outcome::Done)
}

/// Deletes `src` only if `dst` really holds `expected` on disk.
fn delete_source(src: &Path, dst: &Path, expected: &[u8]) -> gpg::Result<()> {
    let written = std::fs::read(dst).map_err(|e| format!("не вдалося перевірити {}: {e}", dst.display()))?;
    if written != expected {
        return Err(format!("{} записано некоректно — вихідний файл НЕ видалено", dst.display()));
    }
    std::fs::remove_file(src).map_err(|e| format!("результат записано, але не вдалося видалити {}: {e}", src.display()))
}

fn do_sign(f: &Path, o: &Opts, b: &mut Batch) -> gpg::Result<Outcome> {
    let data = read(f)?;
    let sig = gpg::sign_detached(&data)?;
    let dst = o.output.clone().unwrap_or_else(|| with_ext(f, ".sig"));
    if !write_out(&dst, sig.as_bytes(), b)? {
        return Ok(Outcome::Skipped);
    }
    eprintln!("✍ {} → {}", f.display(), dst.display());
    Ok(Outcome::Done)
}

fn do_check(f: &Path, o: &Opts) -> gpg::Result<Outcome> {
    let data = read(f)?;
    let sig_path = o.output.clone().unwrap_or_else(|| with_ext(f, ".sig"));
    let sig = std::fs::read(&sig_path)
        .map_err(|e| format!("не знайдено підпис {}: {e}", sig_path.display()))?;
    let r = gpg::verify_detached(&data, &sig)?;
    if r.ok {
        println!("✅ {}: підпис ДІЙСНИЙ", f.display());
        println!("   Підписав:  {}", r.signer);
        println!("   Відбиток:  {}", r.fingerprint);
        if !r.created.is_empty() {
            println!("   Створено:  {}", r.created);
        }
        Ok(Outcome::Done)
    } else {
        println!("❌ {}: підпис НЕДІЙСНИЙ або ключ невідомий (Key ID {})", f.display(), r.key_id);
        Err("перевірку не пройдено".into())
    }
}

// ------------------------------------------------------------------ PIN

fn ensure_unlocked() -> gpg::Result<()> {
    if gpg::try_unlock_without_pin() {
        return Ok(());
    }
    if let Some((name, pin)) = gpg::env_var("PIN") {
        return gpg::unlock(&pin).map_err(|e| format!("{name}: {e}"));
    }
    if !io::stdin().is_terminal() {
        return Err(format!("потрібен PIN, але консоль недоступна (задайте {}_PIN)", gpg::env_prefix()));
    }
    let label = if gpg::gate_configured() { "PIN" } else { "Пасфраза ключа" };
    for attempt in 1..=3 {
        let pin = read_secret(&format!("{label}: "))?;
        eprint!("⏳ Перевірка…\r");
        match gpg::unlock(&pin) {
            Ok(()) => {
                eprint!("              \r");
                return Ok(());
            }
            Err(e) => {
                eprintln!("\r{e}{}          ", if attempt < 3 { ", спробуйте ще раз" } else { "" });
            }
        }
    }
    Err("ключ не розблоковано".into())
}

fn ask_overwrite(dst: &Path) -> char {
    eprint!("{} вже існує. Перезаписати? [y]так / [N]ні / [a]усі / [q]стоп: ", dst.display());
    let _ = io::stderr().flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() {
        return 'n';
    }
    match line.trim().to_lowercase().as_str() {
        "y" | "yes" | "т" | "так" | "д" | "да" => 'y',
        "a" | "all" | "у" | "усі" | "все" => 'a',
        "q" | "quit" | "с" | "стоп" => 'q',
        _ => 'n',
    }
}

fn read_secret(prompt: &str) -> gpg::Result<String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let _guard = EchoOff::new();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    drop(_guard);
    eprintln!();
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(windows)]
struct EchoOff(u32);

#[cfg(windows)]
impl EchoOff {
    fn new() -> Option<Self> {
        use windows_sys::Win32::System::Console::*;
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            let mut mode = 0;
            if GetConsoleMode(h, &mut mode) == 0 {
                return None;
            }
            SetConsoleMode(h, (mode & !ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
            Some(Self(mode))
        }
    }
}

#[cfg(windows)]
impl Drop for EchoOff {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::*;
        unsafe {
            SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), self.0);
        }
    }
}

#[cfg(unix)]
struct EchoOff(libc::termios);

#[cfg(unix)]
impl EchoOff {
    fn new() -> Option<Self> {
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                return None;
            }
            let old = t;
            t.c_lflag &= !libc::ECHO;
            t.c_lflag |= libc::ICANON;
            libc::tcsetattr(0, libc::TCSANOW, &t);
            Some(Self(old))
        }
    }
}

#[cfg(unix)]
impl Drop for EchoOff {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.0);
        }
    }
}

// ------------------------------------------------------------------ help

fn print_help() {
    print!(
        "\
{title} {ver} — Microsoft Edit з вбудованим OpenPGP (ключ вшитий у програму)

Редактор:
    {name} [FILE[:LINE[:COLUMN]]]...
                            Відкрити файл(и) у редакторі
                            (*.asc із PGP-повідомленням відкривається
                            розшифрованим і зберігається зашифрованим)

    Блочне виділення (стовпчиком):
      Alt+миша, Alt+Shift+стрілки   виділити блок; Alt+Shift+клік — розширити
      Ctrl+C / Ctrl+X               копіювати / вирізати стовпчик
      Del / Backspace               видалити стовпчик (блок нульової ширини —
                                    по символу в усіх рядках)
      текст, Tab                    вводиться одразу в усі рядки блоку
      Ctrl+V                        вставка стовпчиком
      Ctrl+Z                        скасувати всю блокову операцію
      Esc, клік, стрілка            зняти виділення
      Меню Редагувати → Блочне виділення: режим, у якому блок виділяють
      Shift+стрілки і звичайна миша (якщо термінал перехоплює Alt+Shift).
      Поки виділено блок, криптографічні операції недоступні.

Файли (у т.ч. двійкові); FILE — ім'я, папка або маска з * і ?:
    -e, --encrypt FILE...   Зашифрувати → FILE.asc (ASCII-armor). PIN не потрібен.
    -d, --decrypt FILE...   Розшифрувати FILE.asc/.gpg/.pgp → FILE без розширення
                            (інше розширення → ім'я з повідомлення або FILE.out)
    -s, --sign FILE...      Підписати → FILE.sig (окремий підпис поруч із файлом)
    -c, --check FILE...     Перевірити підпис FILE.sig, що лежить поруч із FILE
                            (код виходу 0 — усе дійсне, 1 — ні)
    -r, --recursive         Маска/папка — разом із підпапками
    -x, --delete            Видалити вихідний файл після успіху: для -e — оригінал,
                            для -d — зашифрований .asc (лише якщо результат
                            записано й перевірено)
    -o, --output PATH       Інше ім'я результату (або .sig для -c); лише для 1 файлу
    -f, --force             Перезаписувати існуючі файли без питань
                            (без -f питає: так / ні / усі / стоп)

    Приклади:
      {name} -e *.docx                 усі .docx у поточній папці
      {name} -e D:\\Docs\\*.* -r -x      усе в D:\\Docs з підпапками, оригінали видалити
      {name} -d D:\\Docs\\*.asc -r -x    розшифрувати все, .asc видалити
      {name} -c *.pdf                  перевірити підписи

    За маскою пропускаються файли, що не підходять: для -e — вже зашифровані
    (.asc/.gpg/.pgp) і .sig; для -d — не PGP-повідомлення; для -c — без .sig.
    PIN запитується один раз на весь пакет; в кінці — підсумок.

Ключі:
    -k, --export-key        Вивести мій публічний ключ ({name} -k > mykey.asc)
    -i, --info              Ключі, відбитки, отримувачі

Інше:
    -h, -?, /?, --help      Ця довідка
    -v, --version           Версія

PIN запитується лише для -d і -s (і в редакторі — при першій крипто-дії).
Для скриптів PIN можна передати змінною середовища {env}_PIN.
Інтерфейс редактора — українською; {env}_UI_LANG=system — мова Windows.
Формат сумісний з gpg і Cryptool PGP (HTML): шифрування для мого ключа
і всіх EXTRA_PUBLIC_KEYS, AES-256, підпис SHA-256.
",
        ver = gpg::VERSION,
        title = gpg::app_name(),
        env = gpg::env_prefix(),
        name = gpg::app_name()
    );
}
