//! WebP conversion through external encoders (`RNS/Utilities/rngit/media.py@1.6.2`).

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// `CONVERSION_TIMEOUT`: one deadline across reading, sniffing and encoding.
pub const CONVERSION_TIMEOUT: Duration = Duration::from_secs(8);

/// `CONV_SIZE_MAX`: the largest input converted, in bytes.
pub const CONV_SIZE_MAX: u64 = 32 * 1024 * 1024;

/// `SNIFF_BYTES`: how much of the input decides its format.
pub const SNIFF_BYTES: usize = 64;

const RELAY_CHUNK: usize = 256 * 1024;

/// `SUPPORTED_IMAGE_EXTS`: the extensions served as images.
pub const SUPPORTED_IMAGE_EXTS: [&str; 8] = [
    ".webp", ".png", ".jpg", ".jpeg", ".gif", ".tiff", ".tif", ".bmp",
];

/// `BACKENDS`, in preference order.
pub const BACKENDS: [(&str, &[&str]); 5] = [
    ("magick", &["magick", "-", "webp:-"]),
    ("convert", &["convert", "-", "webp:-"]),
    ("gm", &["gm", "convert", "-", "webp:-"]),
    (
        "ffmpeg",
        &[
            "ffmpeg",
            "-y",
            "-loglevel",
            "error",
            "-i",
            "-",
            "-f",
            "webp",
            "pipe:1",
        ],
    ),
    (
        "avconv",
        &[
            "avconv",
            "-y",
            "-loglevel",
            "error",
            "-i",
            "-",
            "-f",
            "webp",
            "pipe:1",
        ],
    ),
];

/// An image format recognised from content (`_IMAGE_SIGNATURES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ImageFormat {
    Png,
    Jpeg,
    Gif,
    Tiff,
    Webp,
    Bmp,
}

impl ImageFormat {
    /// Upstream's name for the format, which is also ImageMagick's coder.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpeg",
            Self::Gif => "gif",
            Self::Tiff => "tiff",
            Self::Webp => "webp",
            Self::Bmp => "bmp",
        }
    }

    const fn demuxer(self) -> &'static str {
        match self {
            Self::Png => "png_pipe",
            Self::Jpeg => "jpeg_pipe",
            Self::Gif => "gif",
            Self::Tiff => "tiff_pipe",
            Self::Webp => "webp_pipe",
            Self::Bmp => "bmp_pipe",
        }
    }
}

/// `_is_bmp_header`: `BM` followed by a known DIB header size.
fn is_bmp_header(data: &[u8]) -> bool {
    data.len() >= 18
        && data.starts_with(b"BM")
        && matches!(
            u32::from_le_bytes([data[14], data[15], data[16], data[17]]),
            12 | 40 | 52 | 56 | 64 | 108 | 124
        )
}

/// `detect_image_format`: the format the leading bytes announce, if supported.
pub fn detect_image_format(data: &[u8]) -> Option<ImageFormat> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(ImageFormat::Png)
    } else if data.starts_with(b"\xff\xd8\xff") {
        Some(ImageFormat::Jpeg)
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some(ImageFormat::Gif)
    } else if data.starts_with(b"II*\x00") || data.starts_with(b"MM\x00*") {
        Some(ImageFormat::Tiff)
    } else if webp_info(data).is_some() {
        Some(ImageFormat::Webp)
    } else if is_bmp_header(data) {
        Some(ImageFormat::Bmp)
    } else {
        None
    }
}

/// The encoder argv for input of `format` (`_configured_backend`). Upstream
/// names the coder for ImageMagick and GraphicsMagick only; ffmpeg and avconv
/// get the matching demuxer here, so no backend guesses the format.
pub fn encoder_argv(
    backend_argv: &[&str],
    format: ImageFormat,
    quality: Option<u8>,
    max_dimension: Option<u32>,
) -> Vec<String> {
    let quality = quality.map(|q| q.clamp(1, 100));
    let max_dimension = max_dimension.filter(|&d| d > 0);
    let mut argv: Vec<String> = backend_argv.iter().map(|a| a.to_string()).collect();
    let mut options = Vec::new();
    if let Some(quality) = quality {
        options.extend(["-quality".to_string(), quality.to_string()]);
    }
    match backend_argv.first().copied() {
        Some("magick" | "convert" | "gm") => {
            if let Some(input) = argv.iter_mut().find(|a| *a == "-") {
                *input = format!("{}:-", format.name());
            }
            if let Some(d) = max_dimension {
                options.extend(["-resize".to_string(), format!("{d}x{d}>")]);
            }
            let at = argv.len().saturating_sub(1);
            argv.splice(at..at, options);
        }
        Some("ffmpeg" | "avconv") => {
            if let Some(d) = max_dimension {
                options.extend([
                    "-vf".to_string(),
                    format!(
                        "scale='min(iw,{d})':'min(ih,{d})':force_original_aspect_ratio=decrease"
                    ),
                ]);
            }
            let at = argv.iter().position(|a| a == "-f").unwrap_or(argv.len());
            argv.splice(at..at, options);
            if let Some(at) = argv.iter().position(|a| a == "-i") {
                argv.splice(at..at, ["-f".to_string(), format.demuxer().to_string()]);
            }
        }
        _ => {}
    }
    argv
}

/// Encoder options for [`convert_to_webp`] and [`convert_file_to_webp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebpOptions {
    /// Clamped to 1..=100; `None` leaves the encoder's default.
    pub quality: Option<u8>,
    /// Longest side of the output; images are only ever shrunk.
    pub max_dimension: Option<u32>,
    /// The deadline for the whole conversion.
    pub timeout: Duration,
}

impl Default for WebpOptions {
    fn default() -> Self {
        Self {
            quality: None,
            max_dimension: None,
            timeout: CONVERSION_TIMEOUT,
        }
    }
}

/// `_ENV_BACKEND`, read once as upstream reads it at import.
fn env_backend() -> Option<&'static str> {
    static ENV: OnceLock<Option<String>> = OnceLock::new();
    ENV.get_or_init(|| {
        std::env::var("RNGIT_MEDIA_BACKEND")
            .ok()
            .filter(|v| !v.is_empty())
    })
    .as_deref()
}

static WINNER: Mutex<Option<&'static str>> = Mutex::new(None);
static NO_BACKEND_LOGGED: Mutex<bool> = Mutex::new(false);

/// `shutil.which`: an executable file of that name on `PATH`.
#[cfg(unix)]
pub fn which(tool: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        std::fs::metadata(dir.join(tool))
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })
}

/// `shutil.which` on Windows: a file of that name on `PATH`, tried with each
/// `PATHEXT` extension unless it already ends in one.
#[cfg(not(unix))]
pub fn which(tool: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    let extensions: Vec<&str> = pathext.split(';').filter(|e| !e.is_empty()).collect();
    let lower = tool.to_ascii_lowercase();
    let names: Vec<String> = if extensions
        .iter()
        .any(|e| lower.ends_with(&e.to_ascii_lowercase()))
    {
        vec![tool.to_string()]
    } else {
        extensions.iter().map(|e| format!("{tool}{e}")).collect()
    };
    std::env::split_paths(&path).any(|dir| names.iter().any(|name| dir.join(name).is_file()))
}

/// `_selected_backend` for a forced name, a tool lookup and the previous
/// winner. A forced name whose tool is absent selects nothing.
pub fn select_backend(
    forced: Option<&str>,
    present: &dyn Fn(&str) -> bool,
    winner: Option<&str>,
) -> Option<(&'static str, &'static [&'static str])> {
    if let Some(forced) = forced {
        return BACKENDS
            .iter()
            .find(|(name, argv)| *name == forced && present(argv[0]))
            .copied();
    }
    let mut order: Vec<_> = BACKENDS.to_vec();
    if let Some(winner) = winner {
        order.sort_by_key(|(name, _)| *name != winner);
    }
    order.into_iter().find(|(_, argv)| present(argv[0]))
}

/// The selected backend, logging once while none is available.
fn configured_backend() -> Option<(&'static str, &'static [&'static str])> {
    let mut winner = WINNER.lock().unwrap_or_else(|e| e.into_inner());
    let selected = select_backend(env_backend(), &which, *winner);
    let mut logged = NO_BACKEND_LOGGED.lock().unwrap_or_else(|e| e.into_inner());
    match selected {
        None => {
            if !*logged {
                *logged = true;
                tracing::warn!(
                    "No WebP encoding backend available for media conversion. You can Install ImageMagick or ffmpeg to enable image conversion."
                );
            }
            None
        }
        Some(backend) => {
            if env_backend().is_none() {
                *winner = Some(backend.0);
            }
            *logged = false;
            Some(backend)
        }
    }
}

/// `_webp_info`: the image size from a WebP header of at least 30 bytes.
pub fn webp_info(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 30 || &data[..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return None;
    }
    let le = |b: &[u8]| {
        b.iter()
            .rev()
            .fold(0u32, |acc, &x| (acc << 8) | u32::from(x))
    };
    let (width, height) = match &data[12..16] {
        b"VP8X" => (le(&data[24..27]) + 1, le(&data[27..30]) + 1),
        b"VP8 " => (le(&data[26..28]) & 0x3FFF, le(&data[28..30]) & 0x3FFF),
        b"VP8L" => {
            let bits = le(&data[21..25]);
            ((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1)
        }
        _ => return None,
    };
    (width > 0 && height > 0).then_some((width, height))
}

fn valid_webp(path: &Path) -> bool {
    let mut header = Vec::with_capacity(30);
    File::open(path)
        .and_then(|f| f.take(30).read_to_end(&mut header))
        .is_ok_and(|_| webp_info(&header).is_some())
}

fn terminate(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// A child process that is killed and reaped when dropped.
struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        terminate(&mut self.0);
    }
}

fn stderr_tail(child: &mut Child) -> String {
    let mut data = Vec::new();
    if let Some(stderr) = child.stderr.take() {
        let _ = stderr.take(1024).read_to_end(&mut data);
    }
    String::from_utf8_lossy(&data).trim().to_string()
}

/// Runs `work` on its own thread; `None` once `deadline` passes first. The
/// caller kills whatever the thread blocks on, so it does not outlive that.
fn within<T: Send + 'static>(
    deadline: Instant,
    work: impl FnOnce() -> T + Send + 'static,
) -> io::Result<Option<T>> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("rngit-media".into())
        .spawn(move || {
            let _ = tx.send(work());
        })?;
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(value) => Ok(Some(value)),
        Err(RecvTimeoutError::Timeout) => Ok(None),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::other("media relay stopped")),
    }
}

fn wait_until(child: &mut Child, deadline: Instant) -> io::Result<Option<ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[derive(Debug)]
enum RelayError {
    TooLarge,
    Io(io::Error),
}

impl From<io::Error> for RelayError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// `_pump`: `prefix` then the rest of `reader` into `writer`, which is closed
/// on return; refused once more than [`CONV_SIZE_MAX`] bytes are seen.
fn relay(prefix: &[u8], mut reader: impl Read, mut writer: impl Write) -> Result<u64, RelayError> {
    let mut written = prefix.len() as u64;
    if written > CONV_SIZE_MAX {
        return Err(RelayError::TooLarge);
    }
    writer.write_all(prefix)?;
    let mut buf = vec![0; RELAY_CHUNK];
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => return Ok(written),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        written += n as u64;
        if written > CONV_SIZE_MAX {
            return Err(RelayError::TooLarge);
        }
        writer.write_all(&buf[..n])?;
    }
}

/// Sniffs `reader`, then relays it to the encoder for the detected format
/// and waits for both processes, all before `deadline`.
fn encode<R: Read + Send + 'static>(
    (backend, backend_argv): (&str, &[&str]),
    reader: R,
    mut input: Option<Reaped>,
    output: File,
    options: &WebpOptions,
    deadline: Instant,
) -> io::Result<bool> {
    let timed_out = || {
        tracing::warn!(
            "Media conversion via {backend} timed out after {:?}",
            options.timeout
        );
        Ok(false)
    };
    let sniffed = within(deadline, move || {
        let mut reader = reader;
        let mut prefix = Vec::with_capacity(SNIFF_BYTES);
        reader
            .by_ref()
            .take(SNIFF_BYTES as u64)
            .read_to_end(&mut prefix)
            .map(|_| (reader, prefix))
    })?;
    let Some(sniffed) = sniffed else {
        return timed_out();
    };
    let (reader, prefix) = sniffed?;
    let Some(format) = detect_image_format(&prefix) else {
        tracing::debug!("Media conversion failed: Input format is not supported");
        return Ok(false);
    };

    let argv = encoder_argv(backend_argv, format, options.quality, options.max_dimension);
    let mut encoder = Reaped(
        Command::new(&argv[0])
            .args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(output)
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let stdin = encoder.0.stdin.take().expect("piped stdin");
    match within(deadline, move || relay(&prefix, reader, stdin))? {
        None => return timed_out(),
        Some(Err(RelayError::TooLarge)) => {
            tracing::debug!(
                "Media conversion failed: Input exceeded maximum size of {} MiB",
                CONV_SIZE_MAX / (1024 * 1024)
            );
            return Ok(false);
        }
        Some(Err(RelayError::Io(e))) => {
            tracing::debug!(
                "Media conversion via {backend} failed: Encoder exited before input was consumed ({e})"
            );
            return Ok(false);
        }
        Some(Ok(_)) => {}
    }

    let Some(status) = wait_until(&mut encoder.0, deadline)? else {
        return timed_out();
    };
    if let Some(input) = input.as_mut()
        && wait_until(&mut input.0, deadline)?.is_none()
    {
        return timed_out();
    }
    if !status.success() {
        let mut detail = String::new();
        let encoder_tail = stderr_tail(&mut encoder.0);
        let input_tail = input
            .as_mut()
            .map(|input| stderr_tail(&mut input.0))
            .unwrap_or_default();
        if !encoder_tail.is_empty() {
            detail.push_str(&format!(" Encoder: {encoder_tail}"));
        }
        if !input_tail.is_empty() {
            detail.push_str(&format!(" Input: {input_tail}"));
        }
        tracing::warn!("Media conversion via {backend} failed.{detail}");
        return Ok(false);
    }
    Ok(true)
}

fn convert_stream(
    backend: (&str, &[&str]),
    input_argv: &[&str],
    output_path: &Path,
    cwd: Option<&Path>,
    options: &WebpOptions,
) -> bool {
    let Some((program, args)) = input_argv.split_first() else {
        return false;
    };
    let deadline = Instant::now() + options.timeout;
    let result = (|| -> io::Result<bool> {
        let output = File::create(output_path)?;
        let mut input_cmd = Command::new(program);
        input_cmd
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(cwd) = cwd {
            input_cmd.current_dir(cwd);
        }
        let mut input = Reaped(input_cmd.spawn()?);
        let reader = input.0.stdout.take().expect("piped stdout");
        if !encode(backend, reader, Some(input), output, options, deadline)? {
            return Ok(false);
        }
        if !valid_webp(output_path) {
            tracing::warn!(
                "Media conversion via {} produced invalid WebP output",
                backend.0
            );
            return Ok(false);
        }
        tracing::debug!("Media converted to WebP with {}", backend.0);
        Ok(true)
    })()
    .unwrap_or_else(|e| {
        tracing::warn!("Error during media conversion: {e}");
        false
    });
    if !result {
        let _ = std::fs::remove_file(output_path);
    }
    result
}

/// `convert_to_webp`: `input_argv` writes the source image to stdout and the
/// encoder writes WebP to `output_path`, which is removed on failure. Both run
/// by argv, never through a shell; the input's content picks the decoder.
pub fn convert_to_webp(
    input_argv: &[&str],
    output_path: &Path,
    cwd: Option<&Path>,
    options: &WebpOptions,
) -> bool {
    configured_backend()
        .is_some_and(|backend| convert_stream(backend, input_argv, output_path, cwd, options))
}

fn convert_file(
    backend: (&str, &[&str]),
    source_path: &Path,
    options: &WebpOptions,
) -> Option<PathBuf> {
    let deadline = Instant::now() + options.timeout;
    if !source_path.is_file() {
        tracing::warn!(
            "Cannot convert media: Source file does not exist: {}",
            source_path.display()
        );
        return None;
    }
    let result = (|| -> io::Result<Option<PathBuf>> {
        let source = File::open(source_path)?;
        if source.metadata()?.len() > CONV_SIZE_MAX {
            tracing::debug!(
                "Cannot convert media: Source file exceeds maximum size of {} MiB",
                CONV_SIZE_MAX / (1024 * 1024)
            );
            return Ok(None);
        }
        let output = tempfile::Builder::new()
            .prefix("rns_media_")
            .suffix(".webp")
            .tempfile()?;
        let sink = output.as_file().try_clone()?;
        if !encode(backend, source, None, sink, options, deadline)? {
            return Ok(None);
        }
        if !valid_webp(output.path()) {
            tracing::warn!("Invalid media conversion output from {}", backend.0);
            return Ok(None);
        }
        tracing::debug!("Media converted to WebP with {}", backend.0);
        Ok(Some(output.into_temp_path().keep()?))
    })();
    result.unwrap_or_else(|e| {
        tracing::warn!("Error during media conversion: {e}");
        None
    })
}

/// `convert_file_to_webp`: the source file as WebP in a new temporary file,
/// which the caller then owns. Upstream's default quality is 85.
pub fn convert_file_to_webp(source_path: &Path, options: &WebpOptions) -> Option<PathBuf> {
    convert_file(configured_backend()?, source_path, options)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
    const VP8L: &[u8] = b"RIFF\x1e\0\0\0WEBPVP8L\x11\0\0\0\x2f\0\0\0\0\0\0\0\0\0";
    // A minimal VP8L header, as the octal escapes of a POSIX printf.
    const FAKE_WEBP: &str =
        r"RIFF\036\000\000\000WEBPVP8L\021\000\000\000\057\000\000\000\000\000\000\000\000\000";

    fn padded(head: &[u8]) -> Vec<u8> {
        let mut data = head.to_vec();
        data.resize(SNIFF_BYTES.max(head.len()), 0);
        data
    }

    fn bmp_header(dib_size: u32) -> Vec<u8> {
        let mut data = b"BM".to_vec();
        data.extend([0; 12]);
        data.extend(dib_size.to_le_bytes());
        padded(&data)
    }

    #[test]
    fn detects_each_signature() {
        let mut vp8x = b"RIFF\0\0\0\0WEBPVP8X".to_vec();
        vp8x.extend([0; 14]);
        let mut vp8 = b"RIFF\0\0\0\0WEBPVP8 ".to_vec();
        vp8.extend([0; 10]);
        vp8.extend([1, 0, 1, 0]);
        let cases: [(&[u8], ImageFormat); 10] = [
            (PNG, ImageFormat::Png),
            (b"\xff\xd8\xff\xe0", ImageFormat::Jpeg),
            (b"GIF87a", ImageFormat::Gif),
            (b"GIF89a", ImageFormat::Gif),
            (b"II*\x00", ImageFormat::Tiff),
            (b"MM\x00*", ImageFormat::Tiff),
            (&vp8x, ImageFormat::Webp),
            (&vp8, ImageFormat::Webp),
            (VP8L, ImageFormat::Webp),
            (&bmp_header(40), ImageFormat::Bmp),
        ];
        for (head, format) in cases {
            assert_eq!(detect_image_format(&padded(head)), Some(format), "{head:?}");
            assert_eq!(detect_image_format(head), Some(format), "{head:?} unpadded");
        }
        assert_eq!(ImageFormat::Jpeg.name(), "jpeg");
    }

    #[test]
    fn bmp_needs_a_known_dib_header_size() {
        for size in [12, 40, 52, 56, 64, 108, 124] {
            assert_eq!(
                detect_image_format(&bmp_header(size)),
                Some(ImageFormat::Bmp)
            );
        }
        for size in [0, 16, 41, 128, 0x0100_0028] {
            assert_eq!(detect_image_format(&bmp_header(size)), None, "{size}");
        }
        assert_eq!(detect_image_format(&bmp_header(40)[..17]), None);
    }

    #[test]
    fn unknown_content_is_refused() {
        let cases: [&[u8]; 9] = [
            b"",
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
            b"%!PS-Adobe-3.0",
            b"#EXTM3U\nfile:///etc/passwd",
            b"GIF88a",
            &PNG[..7],
            b"\xff\xd8",
            b"RIFF\0\0\0\0WAVEfmt ",
            b"RIFF\0\0\0\0WEBPVP8Z",
        ];
        for data in cases {
            assert_eq!(detect_image_format(&padded(data)), None, "{data:?}");
        }
        // Zero padding past a short WebP header leaves VP8 dimensions of zero.
        assert_eq!(detect_image_format(&padded(b"RIFF\0\0\0\0WEBPVP8 ")), None);
    }

    #[test]
    fn encoder_is_told_the_detected_format() {
        let argv = |backend: &str, format, quality, size| {
            let (_, base) = BACKENDS.iter().find(|(name, _)| *name == backend).unwrap();
            encoder_argv(base, format, quality, size).join(" ")
        };
        assert_eq!(
            argv("magick", ImageFormat::Png, None, None),
            "magick png:- webp:-"
        );
        assert_eq!(
            argv("convert", ImageFormat::Jpeg, None, None),
            "convert jpeg:- webp:-"
        );
        assert_eq!(
            argv("gm", ImageFormat::Tiff, Some(85), Some(640)),
            "gm convert tiff:- -quality 85 -resize 640x640> webp:-"
        );
        assert_eq!(
            argv("ffmpeg", ImageFormat::Gif, None, None),
            "ffmpeg -y -loglevel error -f gif -i - -f webp pipe:1"
        );
        assert_eq!(
            argv("avconv", ImageFormat::Bmp, None, None),
            "avconv -y -loglevel error -f bmp_pipe -i - -f webp pipe:1"
        );
        assert_eq!(
            argv("ffmpeg", ImageFormat::Webp, Some(0), Some(64)),
            "ffmpeg -y -loglevel error -f webp_pipe -i - -quality 1 \
             -vf scale='min(iw,64)':'min(ih,64)':force_original_aspect_ratio=decrease \
             -f webp pipe:1"
        );
        assert_eq!(
            argv("magick", ImageFormat::Png, Some(200), Some(0)),
            "magick png:- -quality 100 webp:-"
        );
    }

    #[test]
    fn content_decides_the_decoder_not_the_extension() {
        // A JPEG named .png decodes as JPEG; an SVG named .png is not decoded.
        let jpeg = padded(b"\xff\xd8\xff\xe0");
        let format = detect_image_format(&jpeg).unwrap();
        assert_eq!(
            encoder_argv(BACKENDS[0].1, format, None, None).join(" "),
            "magick jpeg:- webp:-"
        );
        assert_eq!(detect_image_format(&padded(b"<svg/>")), None);
    }

    #[test]
    fn relay_caps_input_size() {
        let prefix = padded(PNG);
        let rest = CONV_SIZE_MAX - prefix.len() as u64;
        let written = relay(&prefix, io::repeat(0).take(rest), io::sink()).unwrap();
        assert_eq!(written, CONV_SIZE_MAX);
        assert!(matches!(
            relay(&prefix, io::repeat(0).take(rest + 1), io::sink()),
            Err(RelayError::TooLarge)
        ));
        let mut out = Vec::new();
        assert!(matches!(
            relay(&prefix, io::repeat(0).take(rest + 1), &mut out),
            Err(RelayError::TooLarge)
        ));
        assert!(out.len() as u64 <= CONV_SIZE_MAX);
    }

    /// Process tests stand in a POSIX shell for the encoder.
    fn shell() -> bool {
        let present = which("sh");
        if !present {
            eprintln!("skipped: no sh on PATH");
        }
        present
    }

    fn fake_encoder(script: &str) -> Vec<&str> {
        vec!["sh", "-c", script]
    }

    fn consume_and_emit() -> String {
        format!("cat >/dev/null; printf '{FAKE_WEBP}'")
    }

    fn quick(timeout_ms: u64) -> WebpOptions {
        WebpOptions {
            timeout: Duration::from_millis(timeout_ms),
            ..WebpOptions::default()
        }
    }

    fn write_source(dir: &Path, name: &str, head: &[u8], len: u64) -> PathBuf {
        let path = dir.join(name);
        let mut file = File::create(&path).unwrap();
        file.write_all(head).unwrap();
        file.set_len(len).unwrap();
        path
    }

    #[test]
    fn streamed_input_is_capped() {
        if !shell() {
            return;
        }
        let script = consume_and_emit();
        let encoder = fake_encoder(&script);
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("out.webp");
        let emit = |zeros: u64| format!(r"printf '\211PNG\r\n\032\n'; head -c {zeros} /dev/zero");

        let small = emit(1024);
        let input = ["sh", "-c", small.as_str()];
        let options = WebpOptions::default();
        assert!(convert_stream(
            ("fake", &encoder),
            &input,
            &output,
            None,
            &options
        ));
        assert!(valid_webp(&output));

        let large = emit(CONV_SIZE_MAX - 7);
        let input = ["sh", "-c", large.as_str()];
        assert!(!convert_stream(
            ("fake", &encoder),
            &input,
            &output,
            None,
            &options
        ));
        assert!(!output.exists());
    }

    #[test]
    fn file_input_is_capped() {
        if !shell() {
            return;
        }
        let script = consume_and_emit();
        let encoder = fake_encoder(&script);
        let dir = tempfile::tempdir().unwrap();
        let options = WebpOptions::default();

        let at_cap = write_source(dir.path(), "at.png", PNG, CONV_SIZE_MAX);
        let converted = convert_file(("fake", &encoder), &at_cap, &options).unwrap();
        assert!(valid_webp(&converted));
        std::fs::remove_file(converted).unwrap();

        let over = write_source(dir.path(), "over.png", PNG, CONV_SIZE_MAX + 1);
        assert_eq!(convert_file(("fake", &encoder), &over, &options), None);
        assert_eq!(
            convert_file(
                ("fake", &encoder),
                &dir.path().join("missing.png"),
                &options
            ),
            None
        );
    }

    #[test]
    fn file_content_decides_what_converts() {
        if !shell() {
            return;
        }
        let script = consume_and_emit();
        let encoder = fake_encoder(&script);
        let dir = tempfile::tempdir().unwrap();
        let options = WebpOptions::default();

        let jpeg = write_source(dir.path(), "photo.png", b"\xff\xd8\xff\xe0", 512);
        let converted = convert_file(("fake", &encoder), &jpeg, &options).unwrap();
        std::fs::remove_file(converted).unwrap();

        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"x\"/></svg>";
        let svg = write_source(dir.path(), "image.png", svg, svg.len() as u64);
        assert_eq!(convert_file(("fake", &encoder), &svg, &options), None);
    }

    #[test]
    fn conversion_stops_at_the_deadline() {
        if !shell() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("out.webp");
        let script = consume_and_emit();
        let encoder = fake_encoder(&script);
        let bounded = |run: &dyn Fn() -> bool| {
            let started = Instant::now();
            assert!(!run());
            assert!(started.elapsed() < Duration::from_secs(3));
        };

        // The input never writes.
        let stalled = ["sh", "-c", "exec sleep 10"];
        bounded(&|| convert_stream(("fake", &encoder), &stalled, &output, None, &quick(300)));
        assert!(!output.exists());

        // The encoder never reads, so writing its input blocks.
        let source = write_source(dir.path(), "big.png", PNG, 4 * 1024 * 1024);
        let deaf = fake_encoder("exec sleep 10");
        bounded(&|| convert_file(("fake", &deaf), &source, &quick(300)).is_some());

        // The encoder reads everything but never exits.
        let hung = fake_encoder("cat >/dev/null; exec sleep 10");
        let input = ["sh", "-c", r"printf '\211PNG\r\n\032\n'"];
        bounded(&|| convert_stream(("fake", &hung), &input, &output, None, &quick(300)));
        assert!(!output.exists());
    }

    /// A 2x2 24-bit BMP.
    fn tiny_bmp() -> Vec<u8> {
        let pixels = [0u8; 16];
        let mut data = b"BM".to_vec();
        data.extend((54 + pixels.len() as u32).to_le_bytes());
        data.extend([0; 4]);
        data.extend(54u32.to_le_bytes());
        data.extend(40u32.to_le_bytes());
        data.extend(2i32.to_le_bytes());
        data.extend(2i32.to_le_bytes());
        data.extend(1u16.to_le_bytes());
        data.extend(24u16.to_le_bytes());
        data.extend([0; 24]);
        data.extend(pixels);
        data
    }

    fn encodes_webp(backend: &(&str, &[&str])) -> bool {
        if !which(backend.1[0]) {
            return false;
        }
        match backend.0 {
            "ffmpeg" | "avconv" => Command::new(backend.1[0])
                .args(["-hide_banner", "-encoders"])
                .output()
                .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).contains("libwebp")),
            _ => true,
        }
    }

    #[test]
    fn real_backend_converts_a_bmp() {
        let Some(backend) = BACKENDS.iter().find(|b| encodes_webp(b)) else {
            eprintln!("skipped: no WebP-capable ImageMagick, GraphicsMagick or ffmpeg");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let bmp = tiny_bmp();
        let source = write_source(dir.path(), "tiny.png", &bmp, bmp.len() as u64);
        let options = WebpOptions {
            quality: Some(85),
            ..WebpOptions::default()
        };
        let converted = convert_file(*backend, &source, &options).expect(backend.0);
        assert!(valid_webp(&converted));
        std::fs::remove_file(converted).unwrap();
    }
}
