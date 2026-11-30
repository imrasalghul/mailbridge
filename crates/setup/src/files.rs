//! Descriptor-based reads, atomic publication and RSA key ownership.
use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::{
    encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der},
    rand,
    rsa::{KeyPair, KeySize},
    signature::KeyPair as _,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub fn read(path: &Path, links: bool) -> Result<Option<String>> {
    Ok(mailbridge_env::read_optional(path, links)?)
}
pub fn mkdir(path: &Path, mode: u32) -> Result<()> {
    #[cfg(not(unix))]
    let _ = mode;
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(mode);
    }
    builder.create(path)?;
    Ok(())
}
pub fn write(path: &Path, data: &str, mode: u32, links: bool) -> Result<()> {
    #[cfg(not(unix))]
    let _ = mode;
    let path = if links {
        match path.canonicalize() {
            Ok(p) => p,
            Err(e) if e.kind() == ErrorKind::NotFound => path.to_owned(),
            Err(e) => return Err(e.into()),
        }
    } else {
        path.to_owned()
    };
    let mut tmp = NamedTempFile::new_in(path.parent().context("Missing parent directory")?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
    }
    tmp.write_all(data.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path)?;
    Ok(())
}
pub fn secret(len: usize) -> Result<String> {
    let mut bytes = Zeroizing::new(vec![0; len]);
    rand::fill(bytes.as_mut_slice())
        .map_err(|_| anyhow!("system random number generator unavailable"))?;
    Ok(STANDARD.encode(&*bytes))
}
fn public_pem(key: &KeyPair) -> Result<String> {
    let der: PublicKeyX509Der = key
        .public_key()
        .as_der()
        .map_err(|_| anyhow!("could not export public key"))?;
    Ok(pem::encode_config(
        &pem::Pem::new("PUBLIC KEY", der.as_ref()),
        pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
    ))
}
pub fn public_from(key: &Path, links: bool) -> Result<String> {
    let invalid = || {
        anyhow!(
            "Configured Mailbridge private key is missing, unreadable, or invalid; restore the pair before running setup"
        )
    };
    let contents = Zeroizing::new(
        read(key, links)
            .map_err(|_| invalid())?
            .ok_or_else(invalid)?,
    );
    mailbridge_keys::PrivateKey::from_pem(contents.as_bytes())
        .and_then(|key| key.public_pem())
        .map_err(|_| invalid())
}
pub fn load_pair(private: &Path, public: &Path, links: bool) -> Result<String> {
    let derived = public_from(private, links)?;
    let stored = read(public, links)?
        .context("Only one Mailbridge key file exists; restore the pair before running setup")?;
    let normalized = mailbridge_keys::normalize_public_pem(stored.as_bytes())?;
    if normalized != derived {
        bail!("Mailbridge key files do not match; restore the pair before running setup");
    }
    Ok(derived)
}
pub fn ensure_pair(dir: &Path, links: bool) -> Result<String> {
    mkdir(dir, 0o700)?;
    let private = dir.join("mailbridge-r2-private.pem");
    let public = dir.join("mailbridge-r2-public.pem");
    let open = |p: &Path, mode: u32| {
        #[cfg(not(unix))]
        let _ = mode;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        opts.open(p)
    };
    let mut first = match open(&private, 0o600) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            return load_pair(&private, &public, links);
        }
        Err(e) => return Err(e.into()),
    };
    let mut second = match open(&public, 0o644) {
        Ok(f) => f,
        Err(e) => {
            fs::remove_file(&private)?;
            return Err(e)
                .context("Could not create public key; restore the pair before running setup");
        }
    };
    let result = (|| {
        let pair = KeyPair::generate(KeySize::Rsa2048)
            .map_err(|_| anyhow!("RSA key generation failed"))?;
        let der: Pkcs8V1Der = pair
            .as_der()
            .map_err(|_| anyhow!("could not export RSA key"))?;
        let text = Zeroizing::new(pem::encode_config(
            &pem::Pem::new("PRIVATE KEY", der.as_ref()),
            pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
        ));
        let pubkey = public_pem(&pair)?;
        first.write_all(text.as_bytes())?;
        first.sync_all()?;
        second.write_all(pubkey.as_bytes())?;
        second.sync_all()?;
        Ok(pubkey)
    })();
    if result.is_err() {
        fs::remove_file(private)?;
        fs::remove_file(public)?;
    }
    result
}
pub fn host_path(cwd: &Path, raw: &str, system: bool) -> PathBuf {
    let normalized = raw.replace('\\', "/");
    let path = Path::new(&normalized);
    if !system {
        for (container, host) in [("/app/data", "data"), ("/app/secrets", "secrets")] {
            if let Ok(relative) = path.strip_prefix(container) {
                return clean(&cwd.join(host).join(relative));
            }
        }
    }
    clean(&cwd.join(raw))
}
fn clean(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            _ => normalized.push(component),
        }
    }
    normalized
}
