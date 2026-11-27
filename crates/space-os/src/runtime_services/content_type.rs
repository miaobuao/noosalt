#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentTypeInfo {
    pub mime: String,
    pub extension: String,
}

/// Extract a canonical lowercase extension (with leading dot) for content matching.
pub fn normalize_extension(file_name: &str) -> String {
    let trimmed = file_name.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "dockerfile" {
        return ".dockerfile".to_owned();
    }
    if lower == "makefile" {
        return ".makefile".to_owned();
    }
    if lower.starts_with('.') && !lower[1..].contains('.') {
        return lower;
    }
    match lower.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() => format!(".{ext}"),
        _ => String::new(),
    }
}

fn mime_from_extension(ext: &str) -> Option<&'static str> {
    match ext {
        ".txt" | ".log" | ".cfg" | ".conf" | ".ini" | ".env" | ".gitignore" | ".dockerfile"
        | ".makefile" => Some("text/plain"),
        ".md" | ".markdown" => Some("text/markdown"),
        ".csv" => Some("text/csv"),
        ".tsv" => Some("text/tab-separated-values"),
        ".html" | ".htm" => Some("text/html"),
        ".css" | ".scss" => Some("text/css"),
        ".sh" | ".bash" | ".zsh" => Some("text/x-shellscript"),
        ".rs" => Some("text/x-rust"),
        ".dart" => Some("text/x-dart"),
        ".py" => Some("text/x-python"),
        ".go" => Some("text/x-go"),
        ".c" | ".h" | ".cpp" | ".hpp" => Some("text/x-c"),
        ".java" | ".kt" | ".swift" | ".rb" | ".php" | ".lua" | ".sql" => Some("text/plain"),
        ".json" => Some("application/json"),
        ".toml" => Some("application/toml"),
        ".yaml" | ".yml" => Some("application/yaml"),
        ".xml" => Some("application/xml"),
        ".js" | ".mjs" | ".cjs" | ".ts" | ".tsx" | ".jsx" => Some("application/javascript"),
        ".svg" => Some("image/svg+xml"),
        ".png" => Some("image/png"),
        ".jpg" | ".jpeg" | ".jfif" => Some("image/jpeg"),
        ".gif" => Some("image/gif"),
        ".webp" => Some("image/webp"),
        ".avif" => Some("image/avif"),
        ".bmp" => Some("image/bmp"),
        ".ico" => Some("image/x-icon"),
        ".mp4" | ".m4v" => Some("video/mp4"),
        ".webm" => Some("video/webm"),
        ".mov" => Some("video/quicktime"),
        ".ogv" => Some("video/ogg"),
        ".mkv" => Some("video/x-matroska"),
        ".avi" => Some("video/x-msvideo"),
        ".mp3" => Some("audio/mpeg"),
        ".wav" => Some("audio/wav"),
        ".ogg" => Some("audio/ogg"),
        ".flac" => Some("audio/flac"),
        ".m4a" => Some("audio/mp4"),
        ".aac" => Some("audio/aac"),
        ".opus" => Some("audio/opus"),
        ".pdf" => Some("application/pdf"),
        ".zip" => Some("application/zip"),
        _ => None,
    }
}

fn is_valid_utf8_prefix(bytes: &[u8]) -> bool {
    if bytes.contains(&0) {
        return false;
    }
    match std::str::from_utf8(bytes) {
        Ok(_) => true,
        Err(err) => err.error_len().is_none() && bytes.len().saturating_sub(err.valid_up_to()) <= 3,
    }
}

/// Return whether `file_name` maps to an authoritative MIME type solely from its extension.
pub fn has_known_extension(file_name: &str) -> bool {
    mime_from_extension(&normalize_extension(file_name)).is_some()
}

/// Kernel-side authoritative content-type detection combining canonical extension
/// mapping and bounded prefix inspection (first 4 KiB). Never relies on caller-supplied MIME.
pub fn sniff_content_type(file_name: &str, prefix_bytes: &[u8]) -> ContentTypeInfo {
    let extension = normalize_extension(file_name);
    if let Some(mime) = mime_from_extension(&extension) {
        return ContentTypeInfo {
            mime: mime.to_owned(),
            extension,
        };
    }
    let sample = &prefix_bytes[..prefix_bytes.len().min(4096)];
    let mime = if sample.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if sample.starts_with(&[0xff, 0xd8, 0xff]) {
        "image/jpeg"
    } else if sample.starts_with(b"GIF87a") || sample.starts_with(b"GIF89a") {
        "image/gif"
    } else if sample.len() >= 12 && &sample[..4] == b"RIFF" && &sample[8..12] == b"WEBP" {
        "image/webp"
    } else if sample.len() >= 14 && sample.starts_with(b"BM") && sample[6..10] == [0, 0, 0, 0] {
        "image/bmp"
    } else if sample.len() >= 12 && &sample[4..8] == b"ftyp" {
        "video/mp4"
    } else if sample.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]) {
        "video/webm"
    } else if sample.starts_with(b"OggS") {
        "video/ogg"
    } else if sample.len() >= 12 && &sample[..4] == b"RIFF" && &sample[8..12] == b"AVI " {
        "video/x-msvideo"
    } else if sample.starts_with(b"%PDF-") {
        "application/pdf"
    } else if sample.starts_with(b"PK\x03\x04") {
        "application/zip"
    } else if is_valid_utf8_prefix(sample) {
        "text/plain"
    } else {
        "application/octet-stream"
    };
    ContentTypeInfo {
        mime: mime.to_owned(),
        extension,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_extensions_unknown_utf8_multibyte_boundaries_and_binary() {
        assert_eq!(sniff_content_type("notes.MD", b"").mime, "text/markdown");
        assert_eq!(
            sniff_content_type("config.json", b"").mime,
            "application/json"
        );
        assert_eq!(sniff_content_type("0754186.bmp", b"").mime, "image/bmp");
        assert_eq!(sniff_content_type("clip.mp4", b"").mime, "video/mp4");
        assert_eq!(sniff_content_type("voice.wav", b"").mime, "audio/wav");
        assert_eq!(sniff_content_type("README", b"hello\n").mime, "text/plain");
        assert_eq!(
            sniff_content_type("Makefile", b"all:\n\techo hi\n").extension,
            ".makefile"
        );
        assert_eq!(
            sniff_content_type("blob.dat", b"\x00\x01\xff").mime,
            "application/octet-stream"
        );
        assert_eq!(
            sniff_content_type("img.dat", b"\x89PNG\r\n\x1a\n\x00").mime,
            "image/png"
        );
        assert_eq!(
            sniff_content_type(
                "pic.dat",
                b"BM\x36\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00"
            )
            .mime,
            "image/bmp"
        );
        let mut buf = vec![b'a'; 4095];
        buf.extend_from_slice("你".as_bytes());
        assert_eq!(sniff_content_type("README", &buf).mime, "text/plain");
    }
}
