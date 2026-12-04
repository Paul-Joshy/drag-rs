use base64::{engine::general_purpose::STANDARD, Engine as _};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    queue,
    terminal::{self, disable_raw_mode, enable_raw_mode, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{
    collections::VecDeque,
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};
use unicode_width::UnicodeWidthChar;
use url::Url;

const MIME: &str = "text/uri-list";
/// Echoed back in the capability reply. The protocol requires a positive integer.
const QUERY_ID: &str = "7272";
/// Rows used by the header (three lines of text and a blank line, which also
/// carries the "more above" marker).
const HEADER_ROWS: u16 = 4;
/// Rows below the list: the "more below" marker and the status line.
const FOOTER_ROWS: u16 = 2;
/// Operations offered to the drop target. 1 = copy only, so dropping on
/// Finder never moves the original file away.
const DRAG_OPS: u8 = 1;

// ───────────────────────────── terminal state ─────────────────────────────

struct TerminalGuard {
    raw: bool,
    screen: bool,
    offers: bool,
}

impl TerminalGuard {
    fn new() -> Self {
        Self { raw: false, screen: false, offers: false }
    }
    fn enter_raw(&mut self) -> io::Result<()> {
        enable_raw_mode()?;
        self.raw = true;
        Ok(())
    }
    fn enter_screen(&mut self) -> io::Result<()> {
        let mut out = io::stdout().lock();
        // Alternate screen, hidden cursor, autowrap off: a line that is too
        // long is clipped instead of spilling onto the next row.
        queue!(out, EnterAlternateScreen, Hide)?;
        // Mouse reporting (button events, SGR encoding). iTerm2 only hands a
        // drag gesture to a program that has mouse reporting on; without it
        // the gesture becomes a text selection. kitty detects drags either way.
        out.write_all(b"\x1b[?7l\x1b[?1002h\x1b[?1006h")?;
        out.flush()?;
        self.screen = true;
        Ok(())
    }
    fn enable_offers(&mut self, machine_id: Option<&str>) -> io::Result<()> {
        osc("t=o:x=1", machine_id.unwrap_or(""))?;
        self.offers = true;
        Ok(())
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.offers {
            let _ = osc_empty("t=o:x=2");
        }
        if self.screen {
            let mut out = io::stdout().lock();
            let _ = out.write_all(b"\x1b[?1006l\x1b[?1002l\x1b[?7h");
            let _ = queue!(out, Show, LeaveAlternateScreen);
            let _ = out.flush();
        }
        if self.raw {
            let _ = disable_raw_mode();
        }
    }
}

fn is_tty(fd: i32) -> bool {
    unsafe { libc::isatty(fd) == 1 }
}

// ───────────────────────────── OSC 72 output ─────────────────────────────

fn osc(metadata: &str, payload: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    write!(out, "\x1b]72;{metadata};{payload}\x1b\\")?;
    out.flush()
}

fn osc_empty(metadata: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    write!(out, "\x1b]72;{metadata}\x1b\\")?;
    out.flush()
}

/// Send base64 data in chunks of at most 4096 encoded bytes. Every data chunk
/// carries m=1; an empty chunk with m=0 marks the end of the data.
fn send_chunked(metadata: &str, data: &[u8]) -> io::Result<()> {
    let encoded = STANDARD.encode(data);
    let mut out = io::stdout().lock();
    for chunk in encoded.as_bytes().chunks(4096) {
        write!(out, "\x1b]72;{metadata}:m=1;")?;
        out.write_all(chunk)?;
        out.write_all(b"\x1b\\")?;
    }
    write!(out, "\x1b]72;{metadata}:m=0\x1b\\")?;
    out.flush()
}

/// `1:<hex HMAC-SHA256 of IOPlatformUUID>`, as the protocol defines it. With it,
/// the terminal knows the files are local and does not ask for their contents.
fn machine_id() -> Option<String> {
    let output = Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().find(|l| l.contains("\"IOPlatformUUID\""))?;
    let uuid = line.split('=').nth(1)?.trim().trim_matches('"');
    if uuid.is_empty() {
        return None;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(b"tty-dnd-protocol-machine-id").ok()?;
    mac.update(uuid.as_bytes());
    let digest = mac.finalize().into_bytes();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!("1:{hex}"))
}

// ───────────────────────────── input ─────────────────────────────

/// Reads stdin with poll(2) + read(2) and keeps its own buffer. Rust's
/// `io::stdin()` buffers internally, so poll() on the fd would report "no
/// data" while bytes sit unread in that buffer, which stalls escape sequences.
struct Input {
    buf: VecDeque<u8>,
}

impl Input {
    fn new() -> Self {
        Self { buf: VecDeque::new() }
    }

    fn fill(&mut self, timeout_ms: i32) -> io::Result<bool> {
        let mut pfd = libc::pollfd { fd: libc::STDIN_FILENO, events: libc::POLLIN, revents: 0 };
        let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::Interrupted { Ok(false) } else { Err(err) };
        }
        if ready == 0 {
            return Ok(false);
        }
        let mut chunk = [0u8; 8192];
        let n = unsafe { libc::read(libc::STDIN_FILENO, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::Interrupted { Ok(false) } else { Err(err) };
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "terminal input closed"));
        }
        self.buf.extend(&chunk[..n as usize]);
        Ok(true)
    }

    fn byte(&mut self, timeout_ms: i32) -> io::Result<Option<u8>> {
        if let Some(b) = self.buf.pop_front() {
            return Ok(Some(b));
        }
        if self.fill(timeout_ms)? {
            Ok(self.buf.pop_front())
        } else {
            Ok(None)
        }
    }

    /// Read a string terminated by ST (ESC \) or BEL, for OSC/DCS/APC.
    fn string_body(&mut self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        loop {
            let b = self
                .byte(1000)?
                .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "escape sequence timed out"))?;
            match b {
                0x07 => break,
                0x1b => match self.byte(1000)? {
                    Some(b'\\') => break,
                    Some(other) => {
                        bytes.push(0x1b);
                        bytes.push(other);
                    }
                    None => break,
                },
                _ => bytes.push(b),
            }
            if bytes.len() > 1 << 20 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized escape sequence"));
            }
        }
        Ok(bytes)
    }
}

struct Msg {
    fields: Vec<(String, String)>,
    payload: String,
}

impl Msg {
    /// `body` is everything after `ESC ]72;`: `metadata[;payload]`.
    fn parse(body: &str) -> Self {
        let (meta, payload) = body.split_once(';').unwrap_or((body, ""));
        let fields = meta
            .split(':')
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Self { fields, payload: payload.to_string() }
    }
    fn get(&self, key: &str) -> Option<&str> {
        self.fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
    fn int(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(|v| v.parse().ok())
    }
}

enum Event {
    Key(u8),
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Escape,
    DeviceAttributes,
    /// Left button pressed on this 0-based screen row (SGR mouse report).
    Click(i64),
    Osc72(Msg),
    None,
}

fn next_event(input: &mut Input, timeout_ms: i32) -> io::Result<Event> {
    let Some(b) = input.byte(timeout_ms)? else { return Ok(Event::None) };
    if b != 0x1b {
        return Ok(Event::Key(b));
    }
    let Some(kind) = input.byte(50)? else { return Ok(Event::Escape) };
    match kind {
        b']' => {
            let body = input.string_body()?;
            Ok(match body.strip_prefix(b"72;") {
                Some(rest) => Event::Osc72(Msg::parse(&String::from_utf8_lossy(rest))),
                None => Event::None,
            })
        }
        b'P' | b'_' | b'^' | b'X' => {
            input.string_body()?;
            Ok(Event::None)
        }
        b'[' => {
            let mut params = Vec::new();
            let mut fin = 0u8;
            for _ in 0..64 {
                let Some(c) = input.byte(50)? else { break };
                if (0x40..=0x7e).contains(&c) {
                    fin = c;
                    break;
                }
                params.push(c);
            }
            Ok(match (fin, params.as_slice()) {
                (b'A', _) => Event::Up,
                (b'B', _) => Event::Down,
                (b'H', _) => Event::Home,
                (b'F', _) => Event::End,
                (b'c', [b'?', ..]) => Event::DeviceAttributes,
                (b'M', [b'<', rest @ ..]) => sgr_left_press(rest).map_or(Event::None, Event::Click),
                (b'~', p) if p.starts_with(b"5") => Event::PageUp,
                (b'~', p) if p.starts_with(b"6") => Event::PageDown,
                (b'~', p) if p.starts_with(b"1") || p.starts_with(b"7") => Event::Home,
                (b'~', p) if p.starts_with(b"4") || p.starts_with(b"8") => Event::End,
                _ => Event::None,
            })
        }
        // SS3: arrows in application cursor mode.
        b'O' => Ok(match input.byte(50)? {
            Some(b'A') => Event::Up,
            Some(b'B') => Event::Down,
            Some(b'H') => Event::Home,
            Some(b'F') => Event::End,
            _ => Event::None,
        }),
        _ => Ok(Event::None),
    }
}

/// `b;x;y` of an SGR mouse report. Returns the 0-based row of a plain left
/// press; motion, other buttons and modifiers are ignored.
fn sgr_left_press(params: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(params).ok()?;
    let mut it = text.split(';').map(|v| v.parse::<i64>().ok());
    let (b, _x, y) = (it.next()??, it.next()??, it.next()??);
    (b == 0).then_some(y - 1)
}

/// Query OSC 72 support, then ask for primary device attributes. Every
/// terminal answers DA1; if that answer comes first, OSC 72 is unsupported.
fn terminal_supports_dnd(input: &mut Input) -> io::Result<bool> {
    {
        let mut out = io::stdout().lock();
        write!(out, "\x1b]72;t=q:i={QUERY_ID}\x1b\\\x1b[c")?;
        out.flush()?;
    }
    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut supported = false;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match next_event(input, left.as_millis().max(1) as i32)? {
            Event::Osc72(msg) if msg.get("t") == Some("q") => supported = true,
            // Reading DA1 too keeps its reply from leaking into the TUI.
            Event::DeviceAttributes => return Ok(supported),
            _ => {}
        }
    }
    Ok(supported)
}

// ───────────────────────────── files ─────────────────────────────

fn canonical_files(args: &[String]) -> Result<Vec<PathBuf>, String> {
    if args.is_empty() {
        return Err("usage: drag FILE [FILE ...]\nExample: drag ~/Downloads/image.png".into());
    }
    let home = env::var_os("HOME").map(PathBuf::from);
    let mut files = Vec::new();
    for arg in args {
        let expanded = match (arg.as_str(), arg.strip_prefix("~/"), &home) {
            ("~", _, Some(h)) => h.clone(),
            (_, Some(rest), Some(h)) => h.join(rest),
            _ => PathBuf::from(arg),
        };
        let path = fs::canonicalize(&expanded).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => format!("no such file: {}", expanded.display()),
            _ => format!("{}: {e}", expanded.display()),
        })?;
        files.push(path);
    }
    Ok(files)
}

fn uri_list(path: &Path) -> Result<Vec<u8>, String> {
    let mut url = Url::from_file_path(path)
        .map_err(|_| format!("cannot convert path to file URI: {}", path.display()))?
        .to_string();
    if path.is_dir() && !url.ends_with('/') {
        url.push('/');
    }
    url.push_str("\r\n");
    Ok(pad_to_multiple_of_3(url).into_bytes())
}

/// Make the length a multiple of 3 so its base64 has no `=` padding.
///
/// kitty before 0.51 (bug #10777) rejects the empty end-of-data message that
/// follows padded pre-sent data, which throws the drag away ("cannot start
/// drag as drag source is not being built"). Percent-encoding an unreserved
/// character adds two bytes and leaves the URL equivalent (RFC 3986 6.2.2.2).
fn pad_to_multiple_of_3(url: String) -> String {
    let prefix = "file://".len();
    let mut out = url;
    let mut from = prefix;
    while out.len() % 3 != 0 {
        let Some(pos) = out[from..].find(|c: char| c.is_ascii_alphanumeric() || "-._~".contains(c)) else {
            break;
        };
        let pos = from + pos;
        let byte = out.as_bytes()[pos];
        out.replace_range(pos..pos + 1, &format!("%{byte:02X}"));
        from = pos + 3;
    }
    out
}

/// Path as shown in the list: `~` for the home directory, control characters
/// replaced so a file name cannot inject escape sequences.
fn display_path(path: &Path, home: Option<&Path>) -> String {
    let mut text = match home.and_then(|h| path.strip_prefix(h).ok()) {
        Some(rest) if rest.as_os_str().is_empty() => "~".to_string(),
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    };
    if path.is_dir() && !text.ends_with('/') {
        text.push('/');
    }
    sanitize(&text)
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

// ───────────────────────────── layout ─────────────────────────────

fn char_width(c: char) -> usize {
    c.width().unwrap_or(0)
}

fn str_width(s: &str) -> usize {
    s.chars().map(char_width).sum()
}

/// Clip to `max` cells, dropping from the end.
fn clip_end(s: &str, max: usize) -> String {
    if str_width(s) <= max {
        return s.to_string();
    }
    let mut out = String::new();
    let mut used = 0;
    for c in s.chars() {
        let w = char_width(c);
        if used + w + 1 > max {
            break;
        }
        used += w;
        out.push(c);
    }
    if max > 0 {
        out.push('…');
    }
    out
}

/// Clip to `max` cells, dropping from the start so the file name stays visible.
fn clip_start(s: &str, max: usize) -> String {
    if str_width(s) <= max {
        return s.to_string();
    }
    if max == 0 {
        return String::new();
    }
    let mut tail = Vec::new();
    let mut used = 0;
    for c in s.chars().rev() {
        let w = char_width(c);
        if used + w + 1 > max {
            break;
        }
        used += w;
        tail.push(c);
    }
    std::iter::once('…').chain(tail.into_iter().rev()).collect()
}

struct App {
    files: Vec<PathBuf>,
    labels: Vec<String>,
    selected: usize,
    offset: usize,
    width: u16,
    height: u16,
    status: String,
    /// URI list of the drag in progress, for data requests (t=e:x=5).
    active: Option<Vec<u8>>,
    /// The current attempt already failed; later errors are consequences of
    /// the first, which is the one worth showing.
    failed: bool,
}

impl App {
    fn list_rows(&self) -> usize {
        self.height.saturating_sub(HEADER_ROWS + FOOTER_ROWS).max(1) as usize
    }

    fn scroll_to_selected(&mut self) {
        let rows = self.list_rows();
        let max_offset = self.files.len().saturating_sub(rows);
        if self.selected < self.offset {
            self.offset = self.selected;
        } else if self.selected >= self.offset + rows {
            self.offset = self.selected + 1 - rows;
        }
        self.offset = self.offset.min(max_offset);
    }

    fn select(&mut self, index: usize) {
        self.selected = index.min(self.files.len().saturating_sub(1));
        self.scroll_to_selected();
    }

    /// The file drawn on screen row `y`, if any.
    fn file_at_row(&self, y: i64) -> Option<usize> {
        let rel = y - HEADER_ROWS as i64;
        if rel < 0 || rel >= self.list_rows() as i64 {
            return None;
        }
        let index = self.offset + rel as usize;
        (index < self.files.len()).then_some(index)
    }

    fn draw(&self) -> io::Result<()> {
        let w = self.width as usize;
        let h = self.height;
        let rows = self.list_rows();
        let mut out = io::stdout().lock();
        // Synchronized update: the terminal shows the whole frame at once.
        out.write_all(b"\x1b[?2026h")?;

        let line = |out: &mut io::StdoutLock, y: u16, text: &str, reverse: bool| -> io::Result<()> {
            if y >= h {
                return Ok(());
            }
            let text = clip_end(text, w);
            queue!(out, MoveTo(0, y))?;
            if reverse {
                // Pad so the highlight spans the full width.
                let pad = w.saturating_sub(str_width(&text));
                write!(out, "\x1b[7m{text}{:pad$}\x1b[0m", "")?;
            } else {
                out.write_all(text.as_bytes())?;
            }
            queue!(out, Clear(ClearType::UntilNewLine))
        };

        line(&mut out, 0, "drag  ·  terminal-native file drag", false)?;
        line(&mut out, 1, "Drag a file row out of this terminal.", false)?;
        line(&mut out, 2, "click, ↑/↓ or j/k select · q quit", false)?;
        let above = if self.offset > 0 { format!("  ↑ {} more", self.offset) } else { String::new() };
        line(&mut out, 3, &above, false)?;

        for r in 0..rows {
            let y = HEADER_ROWS + r as u16;
            let index = self.offset + r;
            match self.labels.get(index) {
                Some(label) => {
                    let selected = index == self.selected;
                    let marker = if selected { "▶ " } else { "  " };
                    let text = format!("{marker}{}", clip_start(label, w.saturating_sub(2)));
                    line(&mut out, y, &text, selected)?;
                }
                None => line(&mut out, y, "", false)?,
            }
        }

        let below = self.files.len().saturating_sub(self.offset + rows);
        let below = if below > 0 { format!("  ↓ {below} more") } else { String::new() };
        line(&mut out, HEADER_ROWS + rows as u16, &below, false)?;
        line(&mut out, HEADER_ROWS + rows as u16 + 1, &self.status, false)?;

        out.write_all(b"\x1b[?2026l")?;
        out.flush()
    }

    fn set_status(&mut self, status: impl Into<String>) {
        self.status = sanitize(&status.into());
    }

    /// The terminal saw a drag gesture at row `y`: offer that row's file.
    /// Reply first and draw afterwards; the terminal refuses the drag if the
    /// mouse button is released before the offer arrives.
    fn start_drag(&mut self, y: Option<i64>) -> Result<(), String> {
        let index = y.and_then(|y| self.file_at_row(y)).unwrap_or(self.selected);
        let data = uri_list(&self.files[index])?;
        (|| -> io::Result<()> {
            osc(&format!("t=o:o={DRAG_OPS}"), MIME)?;
            send_chunked("t=p:x=0", &data)?;
            osc_empty("t=P:x=-1")
        })()
        .map_err(|e| e.to_string())?;
        self.active = Some(data);
        self.failed = false;
        self.select(index);
        self.set_status(format!("Starting drag · {}", self.labels[index]));
        Ok(())
    }

    fn handle_osc(&mut self, msg: Msg) -> Result<(), String> {
        let io = |e: io::Error| e.to_string();
        match msg.get("t").unwrap_or("") {
            "o" => self.start_drag(msg.int("y"))?,
            "e" => match msg.int("x") {
                Some(1) => self.set_status("Drop target will accept it"),
                Some(3) => self.set_status("Dropped · delivering…"),
                Some(4) => {
                    self.active = None;
                    if msg.int("y") == Some(1) {
                        self.set_status("Drag cancelled. Drag a row to try again.");
                    } else {
                        self.set_status("Drag finished. Drag another row any time.");
                    }
                }
                Some(5) => {
                    let idx = msg.int("y").unwrap_or(0);
                    match (&self.active, idx) {
                        (Some(data), 0) => send_chunked("t=e:y=0", data).map_err(io)?,
                        _ => osc(&format!("t=E:y={idx}"), "ENOENT").map_err(io)?,
                    }
                }
                _ => {}
            },
            "E" => {
                if msg.payload == "OK" {
                    self.set_status("Dragging… drop it where you want it.");
                } else if !self.failed {
                    self.active = None;
                    self.failed = true;
                    let reason = match msg.payload.split(':').next().unwrap_or("") {
                        "EPERM" => "the mouse button was released before the drag started".to_string(),
                        "EFBIG" => "the terminal rejected the data as too large".to_string(),
                        _ => msg.payload.clone(),
                    };
                    self.set_status(format!("Drag failed: {reason}"));
                }
            }
            // Contents for a drop on another machine. Not supported; refusing
            // makes the terminal abort the drag instead of waiting.
            "k" => {
                osc("t=E", "ENOTSUP:drag does not send file contents to remote machines").map_err(io)?;
                self.active = None;
                self.set_status("Drag failed: the drop target is on another machine");
            }
            _ => {}
        }
        Ok(())
    }
}

// ───────────────────────────── main ─────────────────────────────

fn main() {
    if let Err(e) = run() {
        eprintln!("drag: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("-h" | "--help")) {
        println!("usage: drag FILE [FILE ...]\nShows the files; drag a row out of the terminal to drop that file elsewhere.");
        return Ok(());
    }
    let files = canonical_files(&args)?;
    if !is_tty(libc::STDIN_FILENO) || !is_tty(libc::STDOUT_FILENO) {
        return Err("drag needs a terminal on stdin and stdout".into());
    }
    let home = env::var_os("HOME").map(PathBuf::from);
    let labels = files.iter().map(|p| display_path(p, home.as_deref())).collect();

    let mut guard = TerminalGuard::new();
    let mut input = Input::new();
    guard.enter_raw().map_err(|e| format!("cannot enter raw terminal mode: {e}"))?;

    let supported = terminal_supports_dnd(&mut input).map_err(|e| format!("terminal capability query failed: {e}"))?;
    if !supported {
        return Err("this terminal did not answer the OSC 72 drag-and-drop query. Run drag directly in \
                    kitty 0.47+ or iTerm2 3.7.0+, not inside a multiplexer (tmux, screen, zellij, herdr…) \
                    unless it passes OSC 72 through."
            .into());
    }

    let (width, height) = terminal::size().map_err(|e| format!("cannot read terminal size: {e}"))?;
    guard.enter_screen().map_err(|e| format!("cannot enter alternate screen: {e}"))?;
    guard
        .enable_offers(machine_id().as_deref())
        .map_err(|e| format!("cannot enable drag offers: {e}"))?;

    let mut app = App {
        status: format!("Ready · {} item(s)", files.len()),
        files,
        labels,
        selected: 0,
        offset: 0,
        width,
        height,
        active: None,
        failed: false,
    };
    app.draw().map_err(|e| e.to_string())?;

    loop {
        // Size changes do not arrive on stdin, so check every tick.
        if let Ok((w, h)) = terminal::size() {
            if (w, h) != (app.width, app.height) {
                app.width = w;
                app.height = h;
                app.scroll_to_selected();
                app.draw().map_err(|e| e.to_string())?;
            }
        }

        let page = app.list_rows();
        let last = app.files.len().saturating_sub(1);
        match next_event(&mut input, 100).map_err(|e| e.to_string())? {
            Event::Key(b'q') | Event::Key(3) | Event::Escape => break,
            Event::Key(b'j') | Event::Down => app.select(app.selected + 1),
            Event::Key(b'k') | Event::Up => app.select(app.selected.saturating_sub(1)),
            Event::PageDown => app.select(app.selected + page),
            Event::PageUp => app.select(app.selected.saturating_sub(page)),
            Event::Key(b'g') | Event::Home => app.select(0),
            Event::Key(b'G') | Event::End => app.select(last),
            Event::Click(y) => match app.file_at_row(y) {
                Some(index) => app.select(index),
                None => continue,
            },
            Event::Osc72(msg) => app.handle_osc(msg)?,
            _ => continue,
        }
        app.draw().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_urls_have_no_base64_padding_and_stay_equivalent() {
        for path in ["/a", "/ab", "/abc", "/Users/paul/Downloads/image.png", "/tmp/x y.txt", "/"] {
            let raw = format!("{}\r\n", Url::from_file_path(path).unwrap());
            let padded = pad_to_multiple_of_3(raw.clone());
            if path.len() > 2 {
                assert_eq!(padded.len() % 3, 0, "{padded:?}");
                assert!(!STANDARD.encode(&padded).ends_with('='));
            }
            let a = Url::parse(raw.trim_end()).unwrap().to_file_path().unwrap();
            let b = Url::parse(padded.trim_end()).unwrap().to_file_path().unwrap();
            assert_eq!(a, b, "{padded:?}");
        }
    }

    #[test]
    fn sgr_reports() {
        assert_eq!(sgr_left_press(b"0;10;5"), Some(4));
        assert_eq!(sgr_left_press(b"32;10;5"), None); // motion
        assert_eq!(sgr_left_press(b"2;10;5"), None); // right button
        assert_eq!(sgr_left_press(b"junk"), None);
    }
}
