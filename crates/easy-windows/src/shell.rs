use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr;

use windows_sys::core::GUID;
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::WindowsProgramming::{DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_LocalAppData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, SHGetKnownFolderPath,
    KF_FLAG_DONT_VERIFY,
};

use crate::WindowsError;

/// Resolves Explorer from the system Windows directory without consulting PATH.
pub fn system_explorer() -> Result<PathBuf, WindowsError> {
    let mut buffer = [0; 260];
    // SAFETY: The buffer is writable and its length matches the size passed to Win32.
    let length = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if length == 0 {
        return Err(WindowsError::from_last_error(
            "GetSystemWindowsDirectoryW",
            "",
        ));
    }
    let length = length as usize;
    if length >= buffer.len() {
        return Err(invalid("La ruta del Explorador supera el tamaño admitido."));
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..length])).join("explorer.exe"))
}

/// Reads the Chrome installation roots from Windows rather than inherited environment variables.
pub fn chrome_install_roots() -> impl Iterator<Item = PathBuf> {
    [
        FOLDERID_ProgramFiles,
        FOLDERID_ProgramFilesX86,
        FOLDERID_LocalAppData,
    ]
    .into_iter()
    .filter_map(|id| known_folder(&id))
}

fn known_folder(id: &GUID) -> Option<PathBuf> {
    let mut raw = ptr::null_mut();
    // SAFETY: The GUID and output pointer are valid. A returned string is owned by this caller.
    let result =
        unsafe { SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY as u32, ptr::null_mut(), &mut raw) };
    let path = if result >= 0 && !raw.is_null() {
        let mut length = 0;
        // SAFETY: On success, SHGetKnownFolderPath returns a null-terminated UTF-16 string.
        while unsafe { *raw.add(length) } != 0 {
            length += 1;
        }
        // SAFETY: The loop located the end of the string, which is still owned by this function.
        let wide = unsafe { std::slice::from_raw_parts(raw, length) };
        Some(PathBuf::from(OsString::from_wide(wide)))
    } else {
        None
    };
    // SAFETY: Win32 allocates the pointer with the COM task allocator, which also accepts null.
    unsafe { CoTaskMemFree(raw.cast()) };
    path
}

/// Selects a validated local folder, or the real parent of a validated local file.
pub fn local_project_folder(path: &Path) -> Result<PathBuf, WindowsError> {
    let (path, metadata) = checked_local_path(path)?;
    if metadata.is_dir() {
        Ok(path)
    } else if metadata.is_file() {
        path.parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| invalid("El archivo no tiene una carpeta local."))
    } else {
        Err(invalid(
            "El destino debe ser una carpeta o un archivo normal.",
        ))
    }
}

/// Resolves a regular executable file on a local disk without following directory redirects.
pub fn local_shell_executable(path: &Path) -> Result<PathBuf, WindowsError> {
    let (path, metadata) = checked_local_path(path)?;
    if !metadata.is_file() {
        return Err(invalid("El ejecutable debe ser un archivo local."));
    }
    Ok(path)
}

fn checked_local_path(path: &Path) -> Result<(PathBuf, fs::Metadata), WindowsError> {
    let letter = ordinary_drive_letter(path)?;
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: root is a null-terminated drive root, including the required trailing separator.
    let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
    if !matches!(kind, DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK) {
        return Err(invalid("La unidad del destino debe ser local."));
    }

    for ancestor in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let info = fs::symlink_metadata(ancestor)?;
        if info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid(
                "La ruta contiene un enlace o punto de redirección.",
            ));
        }
    }

    let canonical = dunce::canonicalize(path)?;
    if !ordinary_drive_letter(&canonical)?.eq_ignore_ascii_case(&letter) {
        return Err(invalid("El destino se resolvió en otra unidad."));
    }
    let metadata = fs::symlink_metadata(&canonical)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid("El destino es un punto de redirección."));
    }
    Ok((canonical, metadata))
}

fn ordinary_drive_letter(path: &Path) -> Result<u8, WindowsError> {
    let mut components = path.components();
    let letter = match components.next() {
        Some(Component::Prefix(prefix)) if path.has_root() => match prefix.kind() {
            Prefix::Disk(letter) => letter,
            _ => {
                return Err(invalid(
                    "Solo se admiten rutas absolutas con letra de unidad.",
                ))
            }
        },
        _ => {
            return Err(invalid(
                "Solo se admiten rutas absolutas con letra de unidad.",
            ))
        }
    };
    for component in components {
        match component {
            Component::RootDir => {}
            Component::Normal(name) if normal_name(name.to_str()) => {}
            _ => return Err(invalid("La ruta contiene nombres o caracteres especiales.")),
        }
    }
    Ok(letter)
}

fn normal_name(name: Option<&str>) -> bool {
    let Some(name) = name else { return false };
    if name.ends_with(['.', ' '])
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, ':' | '"' | '<' | '>' | '|' | '?' | '*'))
    {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "AUX" | "CON" | "NUL" | "PRN" | "CONIN$" | "CONOUT$"
    ) && !["COM", "LPT"].iter().any(|prefix| {
        matches!(
            stem.strip_prefix(prefix),
            Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        )
    })
}

fn invalid(message: &str) -> WindowsError {
    WindowsError::InvalidInput {
        message: message.to_string(),
    }
}
