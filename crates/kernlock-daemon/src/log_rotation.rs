//! Bounded rotating daemon log file (P14). Stdout/journal remains primary
//! under systemd; this file is a bounded local diagnostic copy so a long
//! running daemon can never fill the disk with logs.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct RotatingLogWriter {
    inner: Arc<Mutex<Inner>>,
}
struct Inner {
    path: PathBuf,
    file: File,
    written: u64,
    max_bytes: u64,
    max_files: usize,
}
impl RotatingLogWriter {
    pub fn open(path: &Path, max_bytes: u64, max_files: usize) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = open_append(path)?;
        let written = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                path: path.to_path_buf(),
                file,
                written,
                max_bytes: max_bytes.max(1024),
                max_files: max_files.max(1),
            })),
        })
    }
    fn rotate(inner: &mut Inner) -> io::Result<()> {
        inner.file.flush()?;
        // kernlock.log -> .1 -> .2 ... bounded by max_files, oldest dropped.
        for i in (1..inner.max_files).rev() {
            let src = rotated(&inner.path, i);
            if src.exists() {
                let _ = fs::rename(&src, rotated(&inner.path, i + 1));
            }
        }
        if inner.max_files >= 1 && inner.path.exists() {
            let _ = fs::rename(&inner.path, rotated(&inner.path, 1));
        }
        inner.file = open_append(&inner.path)?;
        inner.written = 0;
        Ok(())
    }
}
fn rotated(path: &Path, n: usize) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}
fn open_append(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}
impl Write for RotatingLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "log lock poisoned"))?;
        if inner.written > 0 && inner.written + buf.len() as u64 > inner.max_bytes {
            Self::rotate(&mut inner)?;
        }
        let n = inner.file.write(buf)?;
        inner.written += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "log lock poisoned"))?;
        inner.file.flush()
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RotatingLogWriter {
    type Writer = TeeWriter;
    fn make_writer(&'a self) -> Self::Writer {
        TeeWriter { file: self.clone() }
    }
}
/// Writes to stdout (journal under systemd) and the rotating file.
pub struct TeeWriter {
    file: RotatingLogWriter,
}
impl Write for TeeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = io::stdout().write_all(buf);
        self.file.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        let _ = io::stdout().flush();
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rotation_is_bounded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kernlock.log");
        let mut w = RotatingLogWriter::open(&path, 1024, 2).expect("open log");
        for _ in 0..50 {
            w.write_all(&[b'x'; 100]).expect("write");
        }
        w.flush().expect("flush");
        assert!(path.exists());
        assert!(rotated(&path, 1).exists());
        // max_files=2 keeps .1 and .2 at most; total bounded ~3*max.
        let total: u64 = [path.clone(), rotated(&path, 1), rotated(&path, 2)]
            .iter()
            .filter_map(|p| fs::metadata(p).ok())
            .map(|m| m.len())
            .sum();
        assert!(total <= 3 * 1024 + 100, "log total {total} unbounded");
    }
}
