use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use std::io::{self, Write};
use std::process::{Command, Stdio};

pub fn copy_to_clipboard(text: &str) -> io::Result<()> {
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        && spawn_clipboard_command("wl-copy", &[], text)
    {
        return Ok(());
    }
    if std::env::var_os("DISPLAY").is_some()
        && (spawn_clipboard_command("xclip", &["-selection", "clipboard", "-in"], text)
            || spawn_clipboard_command("xsel", &["--clipboard", "--input"], text))
    {
        return Ok(());
    }

    write_osc52(text)
}

fn spawn_clipboard_command(program: &str, args: &[&str], text: &str) -> bool {
    let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };

    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        return false;
    };

    let payload = text.as_bytes().to_vec();
    std::thread::spawn(move || {
        let _ = stdin.write_all(&payload);
        drop(stdin);
        let _ = child.wait();
    });
    true
}

fn write_osc52(text: &str) -> io::Result<()> {
    let encoded = BASE64_STANDARD.encode(text.as_bytes());
    let mut stdout = io::stdout().lock();
    write!(stdout, "\x1b]52;c;{encoded}\x07")?;
    stdout.flush()
}
