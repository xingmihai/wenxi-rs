//! Port of `lib/domain/file_types.dart`.

use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Folder,
    Image,
    Video,
    Audio,
    Text,
    Pdf,
    Archive,
    Android,
    Other,
}

fn text_languages() -> &'static HashMap<&'static str, &'static str> {
    static MAP: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| {
        HashMap::from([
            ("js", "javascript"),
            ("mjs", "javascript"),
            ("cjs", "javascript"),
            ("jsx", "javascript"),
            ("ts", "typescript"),
            ("tsx", "typescript"),
            ("py", "python"),
            ("pyw", "python"),
            ("sh", "bash"),
            ("bash", "bash"),
            ("zsh", "bash"),
            ("ps1", "powershell"),
            ("psm1", "powershell"),
            ("dart", "dart"),
            ("java", "java"),
            ("kt", "kotlin"),
            ("kts", "kotlin"),
            ("c", "c"),
            ("h", "c"),
            ("cpp", "cpp"),
            ("cc", "cpp"),
            ("hpp", "cpp"),
            ("cs", "csharp"),
            ("go", "go"),
            ("rs", "rust"),
            ("php", "php"),
            ("rb", "ruby"),
            ("lua", "lua"),
            ("swift", "swift"),
            ("sql", "sql"),
            ("json", "json"),
            ("jsonc", "json"),
            ("yaml", "yaml"),
            ("yml", "yaml"),
            ("xml", "xml"),
            ("html", "xml"),
            ("htm", "xml"),
            ("svg", "xml"),
            ("vue", "xml"),
            ("css", "css"),
            ("scss", "scss"),
            ("ini", "ini"),
            ("toml", "ini"),
            ("bat", "dos"),
            ("cmd", "dos"),
            ("md", "markdown"),
            ("markdown", "markdown"),
        ])
    })
}

fn plain_text_extensions() -> &'static [&'static str] {
    &[
        "txt", "text", "log", "csv", "tsv", "srt", "lrc", "conf", "config", "properties",
        "env", "vtt", "ass", "ssa", "gitignore", "gitattributes", "lock",
    ]
}

fn office_extensions() -> &'static [&'static str] {
    &[
        "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf",
    ]
}

fn text_name(name: &str) -> String {
    let value = name.replace('\\', "/");
    let last = value.rsplit('/').next().unwrap_or(&value).to_lowercase();
    if let Some(stripped) = last.strip_suffix(".zip") {
        stripped.to_string()
    } else {
        last
    }
}

pub fn file_kind(name: &str, directory: bool) -> FileKind {
    if directory {
        return FileKind::Folder;
    }
    let ext = name.rsplit('.').next().unwrap_or(name).to_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "bmp" | "avif" => FileKind::Image,
        "mp4" | "mkv" | "avi" | "mov" | "flv" | "ts" | "m3u8" | "m4v" | "webm" | "wmv" => {
            FileKind::Video
        }
        "mp3" | "m4a" | "aac" | "flac" | "wav" | "ogg" | "opus" => FileKind::Audio,
        _ if is_text_file(name) => FileKind::Text,
        "zip" | "rar" | "7z" | "gz" | "tar" | "iso" => FileKind::Archive,
        "apk" => FileKind::Android,
        "pdf" => FileKind::Pdf,
        _ => FileKind::Other,
    }
}

pub fn is_text_file(name: &str) -> bool {
    let value = text_name(name);
    let extension = value.rsplit('.').next().unwrap_or(&value);
    matches!(
        value.as_str(),
        "readme" | "license" | "licence" | "makefile" | "dockerfile" | ".bashrc" | ".zshrc"
    ) || plain_text_extensions().contains(&extension)
        || text_languages().contains_key(extension)
}

pub fn is_office_document(name: &str) -> bool {
    let value = name.replace('\\', "/").to_lowercase();
    let last = value.rsplit('/').next().unwrap_or(&value);
    let extension = last.rsplit('.').next().unwrap_or(last);
    office_extensions().contains(&extension)
}

pub fn text_file_language(name: &str) -> Option<&'static str> {
    let value = text_name(name);
    let extension = value.rsplit('.').next().unwrap_or(&value);
    text_languages().get(extension).copied()
}
