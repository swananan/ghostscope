use crate::proc_maps::is_filtered_module_prefix;
use anyhow::Result;
use memmap2::{Mmap, MmapOptions};
use object::read::elf::{FileHeader, ProgramHeader};
use object::{Object, ReadCache, ReadRef};
use std::fs::{self, OpenOptions};
use std::hash::{Hash, Hasher};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Absolute byte offset in an ELF file, used for uprobe attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileOffset(u64);

impl FileOffset {
    pub fn get(self) -> u64 {
        self.0
    }

    /// Resolve a PC using the same open descriptor that will be used for attachment.
    pub fn from_file(file: &fs::File, pc: u64) -> Option<Self> {
        Self::from_vaddr(&ReadCache::new(file), pc)
    }

    /// Only the file-backed prefix of a load segment can supply a uprobe offset.
    /// Read program headers only, so replay does not depend on section metadata.
    pub fn from_vaddr<'a>(data: impl ReadRef<'a>, pc: u64) -> Option<Self> {
        use object::{elf, Endianness, FileKind};
        match FileKind::parse(data).ok()? {
            FileKind::Elf32 => Self::from_elf::<elf::FileHeader32<Endianness>>(data, pc),
            FileKind::Elf64 => Self::from_elf::<elf::FileHeader64<Endianness>>(data, pc),
            _ => None,
        }
    }

    fn from_elf<'a, H: FileHeader>(data: impl ReadRef<'a>, pc: u64) -> Option<Self> {
        let header = H::parse(data).ok()?;
        let endian = header.endian().ok()?;
        let segments = header.program_headers(endian, data).ok()?;
        let len = data.len().ok()?;
        segments
            .iter()
            .filter(|s| s.p_type(endian) == object::elf::PT_LOAD)
            .find_map(|s| {
                Self::in_segment(
                    pc,
                    s.p_vaddr(endian).into(),
                    s.p_memsz(endian).into(),
                    s.file_range(endian),
                    len,
                )
            })
    }

    fn in_segment(
        pc: u64,
        start: u64,
        mem_size: u64,
        (offset, size): (u64, u64),
        len: u64,
    ) -> Option<Self> {
        let delta = pc.checked_sub(start)?;
        if delta >= mem_size || delta >= size {
            return None;
        }
        let byte = offset.checked_add(delta)?;
        (byte < len).then_some(Self(byte))
    }
}

impl std::fmt::LowerHex for FileOffset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::LowerHex::fmt(&self.0, f)
    }
}

/// Borrow a module path for APIs that use UTF-8 strings as file names or keys.
pub fn module_path_str(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| anyhow::anyhow!("module path is not valid UTF-8: {path:?}"))
}

#[derive(Debug)]
pub struct ModuleProbe {
    metadata_cookie: u64,
    metadata: fs::Metadata,
    mmap: Mmap,
}

impl ModuleProbe {
    pub fn open(module_path: &str) -> Result<Self> {
        let (probe, _) = Self::open_with_file(module_path)?;
        Ok(probe)
    }

    /// Retain the same readable descriptor used for the cookie and ELF mapping.
    pub fn open_with_file(path: &str) -> Result<(Self, fs::File)> {
        Self::from_validated_file(validate_module_path(path)?)
    }

    fn from_validated_file(validated: fs::File) -> Result<(Self, fs::File)> {
        // Reopen the retained O_PATH descriptor, not a canonicalized pathname:
        // resolving /proc/<pid>/root in userspace can select a host-side file
        // instead of the target's file in another mount namespace. The retained
        // descriptor also prevents replacement or symlink swaps after validation.
        let validated_metadata = validated.metadata()?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(format!("/proc/self/fd/{}", validated.as_raw_fd()))?;
        let meta = file.metadata()?;
        anyhow::ensure!(
            meta.file_type().is_file()
                && meta.dev() == validated_metadata.dev()
                && meta.ino() == validated_metadata.ino(),
            "module identity changed while reopening validated descriptor"
        );

        let dev = meta.dev();
        let ino = meta.ino();
        let metadata_cookie = ((dev & 0xffff_ffff) << 32) | (ino & 0xffff_ffff);

        // SAFETY: The descriptor is a validated read-only regular file. This code
        // only exposes the mapping immutably for object parsing; callers must not
        // concurrently modify the mapped file while the mapping is alive.
        let mmap = unsafe { MmapOptions::new().map(&file)? };

        Ok((
            Self {
                metadata_cookie,
                metadata: meta,
                mmap,
            },
            file,
        ))
    }

    /// Identity of the descriptor backing this mapping, not a later path lookup.
    pub fn metadata(&self) -> &fs::Metadata {
        &self.metadata
    }

    pub fn into_mmap(self) -> Mmap {
        self.mmap
    }

    pub fn object(&self) -> Result<object::File<'_>> {
        Ok(object::File::parse(&self.mmap[..])?)
    }

    pub fn cookie_for_object(&self, obj: &object::File<'_>) -> u64 {
        if let Ok(Some(build_id)) = obj.build_id() {
            return stable_hash(&build_id);
        }

        self.fallback_cookie()
    }

    pub fn cookie(&self) -> u64 {
        self.object()
            .map(|obj| self.cookie_for_object(&obj))
            .unwrap_or_else(|_| self.fallback_cookie())
    }

    fn fallback_cookie(&self) -> u64 {
        self.metadata_cookie
    }
}

pub fn cookie_for_path(module_path: &str) -> u64 {
    ModuleProbe::open(module_path)
        .map(|probe| probe.cookie())
        .unwrap_or_else(|_| stable_hash(&module_path.replace("/./", "/")))
}

fn validate_module_path(path: &str) -> Result<fs::File> {
    // `/proc/<pid>/maps` is not a trustworthy module list. Reject procfs/sysfs
    // paths up front. O_PATH follows launcher symlinks without opening devices
    // or blocking on FIFOs; inspect the retained object before reading any data.
    let input_is_proc_root = is_safe_proc_root_path(path);
    if is_filtered_module_prefix(path) && !input_is_proc_root {
        anyhow::bail!("refusing to read pseudo-filesystem path {path}");
    }

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        anyhow::bail!("refusing to read non-regular file {path}");
    }

    // Check the actual filesystem too: symlinks and proc-root paths can conceal
    // a procfs/sysfs file behind an otherwise ordinary pathname.
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: file owns a live descriptor and filesystem points to writable
    // storage of the exact type and size expected by fstatfs.
    if unsafe { libc::fstatfs(file.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful fstatfs initialized the entire output structure.
    let filesystem = unsafe { filesystem.assume_init() };
    if matches!(
        filesystem.f_type,
        libc::PROC_SUPER_MAGIC | libc::SYSFS_MAGIC
    ) {
        anyhow::bail!("refusing to read pseudo-filesystem path {path}");
    }

    Ok(file)
}

fn is_safe_proc_root_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/proc/") else {
        return false;
    };
    let Some((pid, path)) = rest.split_once('/') else {
        return false;
    };
    let Some(inner_path) = path.strip_prefix("root/") else {
        return false;
    };
    !pid.is_empty()
        && pid.bytes().all(|byte| byte.is_ascii_digit())
        && !matches!(inner_path, "proc" | "sys")
        && !inner_path.starts_with("proc/")
        && !inner_path.starts_with("sys/")
}

fn stable_hash<T: Hash + ?Sized>(value: &T) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn offsets_require_file_backed_bytes_inside_the_mapping() {
        let resolve = |pc| FileOffset::in_segment(pc, 0x4000, 0x200, (0x100, 0x80), 0x1000);
        assert_eq!(resolve(0x3fff), None);
        assert_eq!(resolve(0x4000), Some(FileOffset(0x100)));
        assert_eq!(resolve(0x407f), Some(FileOffset(0x17f)));
        assert_eq!(resolve(0x4080), None); // first zero-filled byte
        assert_eq!(FileOffset::in_segment(1, 0, 1, (0, 2), 2), None);
        assert_eq!(FileOffset::in_segment(1, 0, 2, (0, 2), 1), None);
        assert_eq!(
            FileOffset::in_segment(1, 0, 2, (u64::MAX, 2), u64::MAX),
            None
        );
    }

    #[test]
    fn explicit_module_paths_keep_literal_deleted_markers() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app"), b"other inode").unwrap();
        for name in ["app (deleted) test", "app (deleted)"] {
            let path = dir.path().join(name);
            std::fs::write(&path, b"literal name").unwrap();
            let path = path.to_str().unwrap();
            let (verified, _) = ModuleProbe::open_with_file(path).unwrap();
            assert_eq!(cookie_for_path(path), verified.cookie());
            assert_eq!(
                ModuleProbe::open(path).unwrap().metadata().ino(),
                verified.metadata().ino()
            );
        }
    }

    #[test]
    fn cookie_path_fallback_normalizes_equivalent_paths() {
        let a = cookie_for_path("/tmp/./ghostscope-missing-lib.so");
        let b = cookie_for_path("/tmp/ghostscope-missing-lib.so");
        assert_eq!(a, b);
    }

    #[test]
    fn rejects_pseudo_filesystem_paths() {
        let err = match ModuleProbe::open("/dev/null") {
            Ok(_) => panic!("expected /dev/null probe to be rejected"),
            Err(err) => err,
        };
        assert!(err
            .to_string()
            .contains("refusing to read non-regular file /dev/null"));

        let err = match ModuleProbe::open("/proc/self/maps") {
            Ok(_) => panic!("expected /proc/self/maps probe to be rejected"),
            Err(err) => err,
        };
        assert!(err
            .to_string()
            .contains("refusing to read pseudo-filesystem path /proc/self/maps"));

        let err = match ModuleProbe::open("/proc/self/root/proc/self/maps") {
            Ok(_) => panic!("expected /proc/self/root/proc/self/maps probe to be rejected"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("pseudo-filesystem path"));
    }

    #[test]
    fn allows_proc_root_regular_files() {
        let base = std::env::temp_dir().join(format!(
            "ghostscope-module-probe-proc-root-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&base, b"not an elf but still a regular file").unwrap();
        let pid = std::process::id();
        let proc_root_path = format!("/proc/{pid}/root{}", base.display());

        ModuleProbe::open(&proc_root_path).unwrap();

        let _ = std::fs::remove_file(&base);
    }

    #[test]
    fn allows_symlinked_regular_files() {
        let base = std::env::temp_dir().join(format!(
            "ghostscope-module-probe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let target = base.with_extension("so");
        let link = base.with_extension("link");
        std::fs::write(&target, b"not an elf but still a regular file").unwrap();
        symlink(&target, &link).unwrap();

        let target_cookie = cookie_for_path(target.to_str().unwrap());
        let link_cookie = cookie_for_path(link.to_str().unwrap());
        assert_eq!(link_cookie, target_cookie);
        ModuleProbe::open(link.to_str().unwrap()).unwrap();

        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn retains_validated_file_after_path_replacement() {
        let base = std::env::temp_dir().join(format!(
            "ghostscope-module-probe-replacement-{}",
            std::process::id()
        ));
        let replaced = base.with_extension("replaced");
        std::fs::write(&base, b"original module").unwrap();
        let validated = validate_module_path(base.to_str().unwrap()).unwrap();
        std::fs::rename(&base, &replaced).unwrap();
        std::fs::write(&base, b"replacement module").unwrap();

        let (probe, mut file) = ModuleProbe::from_validated_file(validated).unwrap();
        assert_eq!(
            std::io::read_to_string(&mut file).unwrap(),
            "original module"
        );
        assert_eq!(file.metadata().unwrap().ino(), probe.metadata().ino());
        assert_eq!(&probe.mmap[..], b"original module");
        assert_ne!(
            probe.metadata().ino(),
            std::fs::metadata(&base).unwrap().ino()
        );

        std::fs::remove_file(&base).unwrap();
        std::fs::remove_file(&replaced).unwrap();
    }

    #[test]
    fn rejects_symlinks_to_pseudo_filesystems() {
        let link = std::env::temp_dir().join(format!(
            "ghostscope-module-probe-proc-link-{}",
            std::process::id()
        ));
        symlink("/proc/self/maps", &link).unwrap();
        let err = ModuleProbe::open(link.to_str().unwrap()).unwrap_err();
        assert!(err.to_string().contains("pseudo-filesystem path"));
        std::fs::remove_file(&link).unwrap();
    }
}
