//! All destinations are single names in the same directory. Fail closed if
//! the filesystem has no atomic no-replace operation.
use std::{
    fs::{File, Metadata, OpenOptions},
    io,
    path::Path,
    time::SystemTime,
};

#[derive(PartialEq, Eq)]
pub(super) struct Stamp {
    id: (u64, u64),
    size: u64,
    modified: SystemTime,
}

// Keeping a handle until undo is discarded prevents inode reuse on Unix.
pub(super) struct Selection {
    _handle: File,
    stamp: Stamp,
    parent_id: (u64, u64),
}

fn regular(metadata: &Metadata) -> io::Result<()> {
    if !metadata.is_file() {
        return Err(io::Error::other("Нужен обычный файл без ссылок"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        {
            return Err(io::Error::other(
                "Точки повторного анализа не поддерживаются",
            ));
        }
    }
    Ok(())
}

impl Selection {
    pub fn new(path: &Path) -> io::Result<Self> {
        regular(&path.symlink_metadata()?)?;
        let dir = path
            .parent()
            .ok_or_else(|| io::Error::other("Нет родительской папки"))?;
        let parent_id = identity(&open_directory(dir)?)?;
        let file = open(path, false)?;
        let stamp = stamp(&file)?;
        Ok(Self {
            _handle: file,
            stamp,
            parent_id,
        })
    }

    pub fn verify(&self, path: &Path) -> io::Result<()> {
        self.check(&open(path, false)?)
    }

    fn directory(&self, dir: &Path) -> io::Result<File> {
        let parent = open_directory(dir)?;
        if identity(&parent)? != self.parent_id {
            return Err(io::Error::other("Исходная папка заменена"));
        }
        Ok(parent)
    }

    fn check(&self, file: &File) -> io::Result<()> {
        if stamp(file)? != self.stamp {
            return Err(io::Error::other("Файл изменился или заменён"));
        }
        Ok(())
    }
}

fn stamp(file: &File) -> io::Result<Stamp> {
    let metadata = file.metadata()?;
    regular(&metadata)?;
    Ok(Stamp {
        id: identity(file)?,
        size: metadata.len(),
        modified: metadata.modified()?,
    })
}

fn identity(file: &File) -> io::Result<(u64, u64)> {
    #[cfg(unix)]
    let id = {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        (metadata.dev(), metadata.ino())
    };
    #[cfg(windows)]
    let id = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::*;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: file owns the live handle and info has the Win32 output layout.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        (
            u64::from(info.dwVolumeSerialNumber),
            u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow),
        )
    };
    Ok(id)
}

#[cfg(unix)]
fn open_directory(dir: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = libc::O_NOFOLLOW | libc::O_DIRECTORY;
    #[cfg(target_os = "linux")]
    let flags = flags | libc::O_PATH;
    OpenOptions::new().read(true).custom_flags(flags).open(dir)
}

#[cfg(windows)]
fn open_directory(dir: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::*;
    OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)
}

#[cfg(unix)]
fn open(path: &Path, _rename: bool) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
    #[cfg(target_os = "linux")]
    let flags = flags | libc::O_PATH;
    OpenOptions::new().read(true).custom_flags(flags).open(path)
}

#[cfg(unix)]
pub(super) fn apply(dir: &Path, from: &str, to: &str, selection: &Selection) -> io::Result<()> {
    use std::{
        ffi::CString,
        os::unix::io::{AsRawFd, FromRawFd},
    };
    let parent = selection.directory(dir)?;
    let fd = parent.as_raw_fd();
    let from = CString::new(from)?;
    let to = CString::new(to)?;
    let flags = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    #[cfg(target_os = "linux")]
    let flags = flags | libc::O_PATH;
    // SAFETY: fd stays open for this entire function. Both names are validated,
    // NUL-terminated single components. Open a fresh handle relative to the
    // same directory used by rename, and verify identity immediately before it.
    let src = unsafe { libc::openat(fd, from.as_ptr(), flags) };
    if src < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new descriptor, transferred exactly once.
    let file = unsafe { File::from_raw_fd(src) };
    selection.check(&file)?;
    // SAFETY: valid open directory and C strings as above. Neither call can
    // overwrite an existing destination, including a dangling symlink.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            fd,
            from.as_ptr(),
            fd,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    let result =
        unsafe { libc::renameatx_np(fd, from.as_ptr(), fd, to.as_ptr(), libc::RENAME_EXCL) };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let result = -1;
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn open(path: &Path, rename: bool) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::*;
    let mut options = OpenOptions::new();
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    if rename {
        options
            .access_mode(FILE_READ_ATTRIBUTES | DELETE)
            .share_mode(FILE_SHARE_READ);
    } else {
        options.access_mode(FILE_READ_ATTRIBUTES);
    }
    options.open(path)
}

#[cfg(windows)]
pub(super) fn apply(dir: &Path, from: &str, to: &str, selection: &Selection) -> io::Result<()> {
    use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::*;
    let _parent = selection.directory(dir)?;
    let src = open(&dir.join(from), true)?;
    selection.check(&src)?;
    let name: Vec<u16> = dir.join(to).as_os_str().encode_wide().collect();
    let bytes = size_of::<FILE_RENAME_INFO>() + 2 * name.len();
    let mut buffer = vec![0usize; bytes.div_ceil(size_of::<usize>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: pointer-sized alignment, capacity for the entire UTF-16 name
    // and trailing NUL. The zeroed union requests ReplaceIfExists = FALSE.
    unsafe {
        (*info).FileNameLength = (name.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
            name.len(),
        );
        if SetFileInformationByHandle(
            src.as_raw_handle(),
            FileRenameInfo,
            info.cast(),
            bytes as u32,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
