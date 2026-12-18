use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::cmp::Ordering;
use std::fs;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

use crate::config::SharedRoot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JailErrorKind {
    NotFound,
    Forbidden,
    BadRequest,
    Conflict,
}

#[derive(Debug)]
pub struct JailError {
    pub kind: JailErrorKind,
    pub message: String,
}

impl std::fmt::Display for JailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for JailError {}

impl JailError {
    fn new(kind: JailErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileEntry {
    pub name: String,
    pub rel_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_at: Option<String>,
    pub mime_type: Option<String>,
}

pub fn canonicalize_clean(path: &Path) -> Result<PathBuf> {
    let canon = fs::canonicalize(path)
        .with_context(|| format!("Não foi possível resolver o caminho {}", path.display()))?;
    Ok(strip_win_extended_prefix(&canon))
}

pub fn strip_win_extended_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc}"));
        }
        if let Some(local) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(local);
        }
    }
    path.to_path_buf()
}

pub fn validate_segment(segment: &str) -> std::result::Result<(), JailError> {
    if segment.is_empty() {
        return Err(JailError::new(
            JailErrorKind::BadRequest,
            "Segmento de caminho vazio não permitido.",
        ));
    }
    if segment == "." || segment == ".." {
        return Err(JailError::new(
            JailErrorKind::Forbidden,
            "Navegação relativa '.' ou '..' bloqueada.",
        ));
    }
    if segment.contains('\0')
        || segment.contains('\r')
        || segment.contains('\n')
        || segment.contains('\\')
        || segment.contains('/')
        || segment.contains(':')
    {
        return Err(JailError::new(
            JailErrorKind::BadRequest,
            "Nome de arquivo contém caracteres inválidos.",
        ));
    }
    if segment.len() > 255 {
        return Err(JailError::new(
            JailErrorKind::BadRequest,
            "Nome de arquivo excede 255 bytes.",
        ));
    }
    if is_windows_reserved_name(segment) {
        return Err(JailError::new(
            JailErrorKind::BadRequest,
            "Nome reservado do sistema não permitido.",
        ));
    }
    if segment.ends_with(' ') || segment.ends_with('.') {
        return Err(JailError::new(
            JailErrorKind::BadRequest,
            "Nome não pode terminar com espaço ou ponto.",
        ));
    }
    Ok(())
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn parse_rel_segments(rel_path: &str) -> std::result::Result<Vec<String>, JailError> {
    let trimmed = rel_path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if rel_path.starts_with('/') || rel_path.contains('\\') || rel_path.contains(':') || rel_path.contains('\0') {
        return Err(JailError::new(
            JailErrorKind::BadRequest,
            "Caminho relativo inválido.",
        ));
    }
    let mut segments = Vec::new();
    for raw in trimmed.split('/') {
        validate_segment(raw)?;
        segments.push(raw.to_string());
    }
    Ok(segments)
}

pub fn resolve_existing_path(
    root: &SharedRoot,
    rel_path: &str,
    allow_symlinks: bool,
) -> std::result::Result<PathBuf, JailError> {
    let segments = parse_rel_segments(rel_path)?;
    let canon_root = canonicalize_clean(&root.path).map_err(|_| {
        JailError::new(
            JailErrorKind::NotFound,
            "Pasta raiz configurada não encontrada no disco.",
        )
    })?;

    let mut current = canon_root.clone();
    for seg in &segments {
        current.push(seg);
        let meta = fs::symlink_metadata(&current).map_err(|_| {
            JailError::new(JailErrorKind::NotFound, "Arquivo ou pasta não encontrado.")
        })?;
        if !allow_symlinks && meta.file_type().is_symlink() {
            return Err(JailError::new(
                JailErrorKind::Forbidden,
                "Acesso a links simbólicos está bloqueado por segurança.",
            ));
        }
    }

    let canon_target = canonicalize_clean(&current).map_err(|_| {
        JailError::new(JailErrorKind::NotFound, "Arquivo ou pasta não encontrado.")
    })?;

    if !canon_target.starts_with(&canon_root) {
        return Err(JailError::new(
            JailErrorKind::Forbidden,
            "Tentativa de saída da pasta autorizada bloqueada.",
        ));
    }

    Ok(canon_target)
}

pub fn resolve_new_child_path(
    root: &SharedRoot,
    parent_rel_path: &str,
    child_name: &str,
    allow_symlinks: bool,
) -> std::result::Result<(PathBuf, String), JailError> {
    validate_segment(child_name)?;
    let parent_abs = resolve_existing_path(root, parent_rel_path, allow_symlinks)?;
    if !parent_abs.is_dir() {
        return Err(JailError::new(
            JailErrorKind::BadRequest,
            "O destino informado não é uma pasta.",
        ));
    }

    let target = parent_abs.join(child_name);
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if !allow_symlinks && meta.file_type().is_symlink() {
            return Err(JailError::new(
                JailErrorKind::Forbidden,
                "Não é permitido gravar sobre links simbólicos.",
            ));
        }
    }

    let parent_clean = parent_rel_path.trim_matches('/');
    let new_rel = if parent_clean.is_empty() {
        child_name.to_string()
    } else {
        format!("{parent_clean}/{child_name}")
    };

    Ok((target, new_rel))
}

pub fn sanitize_filename_only(raw_name: &str) -> std::result::Result<String, JailError> {
    let base = raw_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    validate_segment(&base)?;
    Ok(base)
}

pub fn list_directory(
    root: &SharedRoot,
    rel_path: &str,
    allow_symlinks: bool,
) -> std::result::Result<Vec<FileEntry>, JailError> {
    let dir_path = resolve_existing_path(root, rel_path, allow_symlinks)?;
    if !dir_path.is_dir() {
        return Err(JailError::new(
            JailErrorKind::BadRequest,
            "O caminho solicitado não é uma pasta.",
        ));
    }

    let base_rel = rel_path.trim_matches('/');
    let entries = fs::read_dir(&dir_path).map_err(|e| {
        JailError::new(
            JailErrorKind::Forbidden,
            format!("Sem permissão para listar pasta: {e}"),
        )
    })?;

    let mut result = Vec::new();
    for item in entries {
        let Ok(entry) = item else { continue };
        let file_name = entry.file_name().to_string_lossy().to_string();
        let Ok(sym_meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !allow_symlinks && sym_meta.file_type().is_symlink() {
            continue;
        }
        let Ok(meta) = fs::metadata(entry.path()) else {
            continue;
        };
        let is_dir = meta.is_dir();
        let size = if is_dir { 0 } else { meta.len() };
        let modified_at = meta.modified().ok().map(|t| {
            let dt: DateTime<Utc> = t.into();
            dt.to_rfc3339()
        });
        let child_rel = if base_rel.is_empty() {
            file_name.clone()
        } else {
            format!("{base_rel}/{file_name}")
        };
        let mime_type = if is_dir {
            None
        } else {
            Some(
                mime_guess::from_path(&file_name)
                    .first_or_octet_stream()
                    .essence_str()
                    .to_string(),
            )
        };

        result.push(FileEntry {
            name: file_name,
            rel_path: child_rel,
            is_dir,
            size,
            modified_at,
            mime_type,
        });
    }

    result.sort_by(|a, b| match (a.is_dir, b.is_dir) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
    });

    Ok(result)
}

pub fn search_in_root(
    root: &SharedRoot,
    rel_start: &str,
    query: &str,
    allow_symlinks: bool,
    limit: usize,
) -> std::result::Result<Vec<FileEntry>, JailError> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Err(JailError::new(
            JailErrorKind::BadRequest,
            "Informe um termo para busca.",
        ));
    }

    let start_abs = resolve_existing_path(root, rel_start, allow_symlinks)?;
    if !start_abs.is_dir() {
        return Err(JailError::new(
            JailErrorKind::BadRequest,
            "O ponto inicial da busca deve ser uma pasta.",
        ));
    }
    let canon_root = canonicalize_clean(&root.path).map_err(|_| {
        JailError::new(JailErrorKind::NotFound, "Pasta raiz não encontrada.")
    })?;

    let mut matches = Vec::new();
    let walker = WalkDir::new(&start_abs)
        .follow_links(false)
        .max_depth(12)
        .into_iter();

    for entry_res in walker {
        let Ok(entry) = entry_res else { continue };
        if entry.path() == start_abs {
            continue;
        }
        if !allow_symlinks && entry.file_type().is_symlink() {
            continue;
        }

        let name = entry.file_name().to_string_lossy().to_string();
        if !name.to_lowercase().contains(&q) {
            continue;
        }

        let Ok(rel) = entry.path().strip_prefix(&canon_root) else {
            continue;
        };
        let rel_posix = path_to_posix(rel);
        let Ok(meta) = entry.metadata() else { continue };
        let is_dir = meta.is_dir();
        let size = if is_dir { 0 } else { meta.len() };
        let modified_at = meta.modified().ok().map(|t| {
            let dt: DateTime<Utc> = t.into();
            dt.to_rfc3339()
        });
        let mime_type = if is_dir {
            None
        } else {
            Some(
                mime_guess::from_path(&name)
                    .first_or_octet_stream()
                    .essence_str()
                    .to_string(),
            )
        };

        matches.push(FileEntry {
            name,
            rel_path: rel_posix,
            is_dir,
            size,
            modified_at,
            mime_type,
        });

        if matches.len() >= limit {
            break;
        }
    }

    matches.sort_by(|a, b| match (a.is_dir, b.is_dir) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
    });

    Ok(matches)
}

pub fn path_to_posix(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub fn split_parent_rel(rel_path: &str) -> std::result::Result<(String, String), JailError> {
    let segs = parse_rel_segments(rel_path)?;
    if segs.is_empty() {
        return Err(JailError::new(
            JailErrorKind::BadRequest,
            "Não é possível operar na raiz diretamente.",
        ));
    }
    let name = segs.last().cloned().unwrap_or_default();
    let parent = segs[..segs.len() - 1].join("/");
    Ok((parent, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn blocks_traversal_and_reserved_names() {
        let tmp = TempDir::new().unwrap();
        let root_dir = tmp.path().join("shared");
        fs::create_dir_all(root_dir.join("sub")).unwrap();
        fs::write(root_dir.join("sub/hello.txt"), b"ok").unwrap();

        let root = SharedRoot {
            id: "docs".into(),
            name: "Docs".into(),
            path: root_dir,
            read_only: false,
        };

        assert!(resolve_existing_path(&root, "sub/hello.txt", false).is_ok());
        assert!(resolve_existing_path(&root, "../secret.txt", false).is_err());
        assert!(resolve_existing_path(&root, "sub/../../secret.txt", false).is_err());
        assert!(resolve_existing_path(&root, r"sub\hello.txt", false).is_err());
        assert!(resolve_existing_path(&root, "/etc/passwd", false).is_err());
        assert!(resolve_existing_path(&root, "C:/Windows", false).is_err());
        assert!(resolve_existing_path(&root, "file.txt:ads", false).is_err());
        assert!(validate_segment("CON").is_err());
        assert!(validate_segment("nul.txt").is_err());
        assert!(validate_segment("valid_name-1.pdf").is_ok());
    }
}
