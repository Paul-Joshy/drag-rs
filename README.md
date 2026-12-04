# drag

A tiny terminal-native file drag source for macOS. It implements Kitty's OSC 72 drag-and-drop protocol directly; it does not launch a GUI window or shell out to `kitten dnd`.

## Requirements

- macOS
- Rust toolchain (`rustup` / Cargo)
- A terminal with OSC 72 support:
  - Kitty 0.47+
  - iTerm2 3.7.0+
- Run directly in the terminal, not through a multiplexer unless it passes OSC 72 through.

## Build and install

```sh
cargo install --path .
```

Cargo installs `drag` into `~/.cargo/bin`. Ensure that directory is on your PATH.

Or build locally:

```sh
cargo build --release
cp target/release/drag ~/.local/bin/drag
```

## Usage

```sh
drag ~/Downloads/image.png
drag ~/Downloads/file-a.pdf ~/Downloads/file-b.pdf
```

The TUI displays the supplied paths. Drag from the row of the file you want; dragging anywhere else offers the highlighted row. Long paths are shortened from the left so the file name stays visible, and long lists scroll.

Click a row to select it. Keys: `j`/`k` or ↑/↓ move, PgUp/PgDn page, `g`/`G` or Home/End jump, `q`, Esc or Ctrl-C quit.

Drops are offered as copy only, so dropping on Finder copies the file and never moves the original.

## Terminal support

The program queries OSC 72 before entering the TUI. If the terminal does not respond, it exits with an explicit compatibility message rather than opening a separate window.

iTerm2 added Kitty's drag-and-drop protocol in version 3.7.0. Older versions cannot provide this windowless workflow.

## Notes

- `drag` turns on mouse reporting: iTerm2 only passes drag gestures to programs that do, so text selection is off while it runs.
- kitty before 0.51 drops a drag whose pre-sent data ends in base64 padding (kitty issue #10777). `drag` works around it by percent-encoding one or two characters of the file URL; updating kitty is still recommended.

- The initial implementation exports local file URLs (`text/uri-list`).
- Directories are represented as `file://` URLs with a trailing slash.
- It deliberately does not implement drag-and-drop *into* the TUI.
- Dropping onto another machine (kitty over SSH) is refused: `drag` does not stream file contents.
