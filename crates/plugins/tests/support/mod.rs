//! Managed npm releases intentionally publish read-only files and directories.
use std::{fs, io, path::Path};
pub struct Fixture(tempfile::TempDir);
pub fn fixture() -> Fixture {
    Fixture(
        tempfile::Builder::new()
            .prefix("mailbridge-plugin-test-")
            .tempdir()
            .unwrap(),
    )
}
impl Fixture {
    pub fn path(&self) -> &Path {
        self.0.path()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fn writable(path: &Path) -> io::Result<()> {
            let metadata = fs::symlink_metadata(path)?;
            if metadata.is_symlink() {
                return Ok(());
            }
            let mut permissions = metadata.permissions();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                permissions
                    .set_mode(permissions.mode() | if metadata.is_dir() { 0o700 } else { 0o600 });
            }
            #[cfg(not(unix))]
            permissions.set_readonly(false);
            fs::set_permissions(path, permissions)?;
            if metadata.is_dir() {
                for child in fs::read_dir(path)? {
                    writable(&child?.path())?;
                }
            }
            Ok(())
        }
        // TempDir performs removal after this guard's Drop returns.
        let _ = writable(self.path());
    }
}
