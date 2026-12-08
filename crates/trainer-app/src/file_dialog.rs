//! 原生 Win32 打开/保存文件对话框封装（`.utt` 修改工程表与 `.utp` 指针扫描会话）。
//!
//! 关键细节：
//! - 始终附带 `OFN_NOCHANGEDIR`，防止系统文件对话框篡改进程当前工作目录（避免 `./tables/...` 相对路径漂移）；
//! - 将建议路径拆分为纯文件名（`lpstrFile`）与规范反斜杠父目录（`lpstrInitialDir`），避免因含正斜杠 `/` 触发 `FNERR_INVALIDFILENAME`。

use std::path::{Path, PathBuf};

use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
    OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows::core::{PCWSTR, PWSTR};

pub(crate) fn pick_open_utt(current_hint: &str) -> Option<PathBuf> {
    open_or_save_dialog(
        false,
        current_hint,
        "修改工程表 (*.utt)\0*.utt\0所有文件 (*.*)\0*.*\0\0",
        "utt",
        "导入游戏修改工程表 (.utt)",
    )
}

pub(crate) fn pick_save_utt(current_hint: &str) -> Option<PathBuf> {
    open_or_save_dialog(
        true,
        current_hint,
        "修改工程表 (*.utt)\0*.utt\0所有文件 (*.*)\0*.*\0\0",
        "utt",
        "导出游戏修改工程表 (.utt)",
    )
}

pub(crate) fn pick_open_utp(current_hint: &str) -> Option<PathBuf> {
    open_or_save_dialog(
        false,
        current_hint,
        "指针扫描会话 (*.utp)\0*.utp\0所有文件 (*.*)\0*.*\0\0",
        "utp",
        "载入指针扫描会话 (.utp)",
    )
}

pub(crate) fn pick_save_utp(current_hint: &str) -> Option<PathBuf> {
    open_or_save_dialog(
        true,
        current_hint,
        "指针扫描会话 (*.utp)\0*.utp\0所有文件 (*.*)\0*.*\0\0",
        "utp",
        "保存指针扫描会话 (.utp)",
    )
}

fn open_or_save_dialog(
    is_save: bool,
    current_hint: &str,
    filter_spec_nul2: &str,
    default_ext: &str,
    title: &str,
) -> Option<PathBuf> {
    let hint_path = Path::new(current_hint.trim());
    let mut file_buf = vec![0_u16; 1024];

    if is_save
        && let Some(fname) = hint_path.file_name().and_then(|n| n.to_str())
        && !fname.is_empty()
    {
        for (dst, src) in file_buf.iter_mut().take(260).zip(fname.encode_utf16()) {
            *dst = src;
        }
    }

    let init_dir_path = hint_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| {
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                std::env::current_dir().unwrap_or_default().join(p)
            }
        })
        .filter(|p| p.exists())
        .or_else(|| std::env::current_dir().ok());

    let init_dir_wide: Option<Vec<u16>> = init_dir_path.map(|p| {
        let mut s = p.to_string_lossy().replace('/', "\\");
        s.push('\0');
        s.encode_utf16().collect()
    });

    let filter_wide: Vec<u16> = filter_spec_nul2.encode_utf16().collect();
    let ext_wide: Vec<u16> = format!("{default_ext}\0").encode_utf16().collect();
    let title_wide: Vec<u16> = format!("{title}\0").encode_utf16().collect();

    let flags = if is_save {
        OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT
    } else {
        OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST
    };

    let mut ofn = OPENFILENAMEW {
        lStructSize: core::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(filter_wide.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrInitialDir: init_dir_wide
            .as_ref()
            .map_or(PCWSTR::null(), |v| PCWSTR(v.as_ptr())),
        lpstrTitle: PCWSTR(title_wide.as_ptr()),
        Flags: flags,
        lpstrDefExt: PCWSTR(ext_wide.as_ptr()),
        ..Default::default()
    };

    let accepted = unsafe {
        if is_save {
            GetSaveFileNameW(&mut ofn).as_bool()
        } else {
            GetOpenFileNameW(&mut ofn).as_bool()
        }
    };

    if !accepted {
        return None;
    }

    let len = file_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(file_buf.len());
    if len == 0 {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..len])))
}
