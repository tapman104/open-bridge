use super::{DetectionContext, DetectionResult, Detector, FileType, Confidence, match_bytes, match_bytes_at};

pub struct ArchiveDetector;

impl Detector for ArchiveDetector {
    fn name(&self) -> &'static str {
        "ArchiveDetector"
    }

    fn detect(&self, ctx: &DetectionContext) -> Option<DetectionResult> {
        let header = ctx.header;

        // RAR5: 52 61 72 21 1A 07 01 00
        if match_bytes(header, b"Rar!\x1A\x07\x01\x00") {
            return Some(DetectionResult {
                file_type: FileType::Archive,
                mime: "application/x-rar-compressed".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // RAR4: 52 61 72 21 1A 07 00
        if match_bytes(header, b"Rar!\x1A\x07\x00") {
            return Some(DetectionResult {
                file_type: FileType::Archive,
                mime: "application/x-rar-compressed".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // 7Z: 37 7A BC AF 27 1C
        if match_bytes(header, b"7z\xBC\xAF\x27\x1C") {
            return Some(DetectionResult {
                file_type: FileType::Archive,
                mime: "application/x-7z-compressed".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // XZ: FD 37 7A 58 5A 00
        if match_bytes(header, b"\xFD37zXZ\x00") {
            return Some(DetectionResult {
                file_type: FileType::Archive,
                mime: "application/x-xz".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // GZ: 1F 8B
        if match_bytes(header, b"\x1F\x8B") {
            return Some(DetectionResult {
                file_type: FileType::Archive,
                mime: "application/gzip".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // BZ2: 42 5A 68
        if match_bytes(header, b"BZh") {
            return Some(DetectionResult {
                file_type: FileType::Archive,
                mime: "application/x-bzip2".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // TAR: ustar at offset 257
        if match_bytes_at(header, 257, b"ustar") {
            return Some(DetectionResult {
                file_type: FileType::Archive,
                mime: "application/x-tar".to_string(),
                confidence: Confidence::HeaderHeuristic,
            });
        }

        // Extension fallback
        if let Some(name) = ctx.file_name {
            let lower = name.to_lowercase();
            if lower.ends_with(".rar") {
                return Some(DetectionResult {
                    file_type: FileType::Archive,
                    mime: "application/x-rar-compressed".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".7z") {
                return Some(DetectionResult {
                    file_type: FileType::Archive,
                    mime: "application/x-7z-compressed".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".tar.gz") || lower.ends_with(".gz") {
                return Some(DetectionResult {
                    file_type: FileType::Archive,
                    mime: "application/gzip".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".tar.bz2") || lower.ends_with(".bz2") {
                return Some(DetectionResult {
                    file_type: FileType::Archive,
                    mime: "application/x-bzip2".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".tar") {
                return Some(DetectionResult {
                    file_type: FileType::Archive,
                    mime: "application/x-tar".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".xz") {
                return Some(DetectionResult {
                    file_type: FileType::Archive,
                    mime: "application/x-xz".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wrong_magic_returns_none() {
        let detector = ArchiveDetector;
        let ctx = DetectionContext {
            header: b"random string data",
            file_name: None,
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }

    #[test]
    fn test_magic_hit_rar() {
        let detector = ArchiveDetector;
        let ctx = DetectionContext {
            header: b"Rar!\x1A\x07\x01\x00 some other data",
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Archive);
        assert_eq!(res.mime, "application/x-rar-compressed");
        assert_eq!(res.confidence, Confidence::Magic);
    }

    #[test]
    fn test_tar_heuristic() {
        let detector = ArchiveDetector;
        let mut header = vec![0u8; 512];
        // Offset 257 = 'u', 's', 't', 'a', 'r'
        header[257] = b'u';
        header[258] = b's';
        header[259] = b't';
        header[260] = b'a';
        header[261] = b'r';

        let ctx = DetectionContext {
            header: &header,
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Archive);
        assert_eq!(res.mime, "application/x-tar");
        assert_eq!(res.confidence, Confidence::HeaderHeuristic);
    }

    #[test]
    fn test_extension_fallback() {
        let detector = ArchiveDetector;
        let ctx = DetectionContext {
            header: b"unknown data",
            file_name: Some("test.7z"),
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Archive);
        assert_eq!(res.mime, "application/x-7z-compressed");
        assert_eq!(res.confidence, Confidence::ExtensionFallback);
    }
}
