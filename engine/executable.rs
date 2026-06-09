use super::{DetectionContext, DetectionResult, Detector, FileType, Confidence, match_bytes};

pub struct ExecutableDetector;

impl Detector for ExecutableDetector {
    fn name(&self) -> &'static str {
        "ExecutableDetector"
    }

    fn detect(&self, ctx: &DetectionContext) -> Option<DetectionResult> {
        let header = ctx.header;

        // EXE/DLL: MZ header
        if match_bytes(header, b"MZ") {
            if let Some(pe_slice) = header.get(0x3C..0x40) {
                let mut offset_bytes = [0; 4];
                offset_bytes.copy_from_slice(pe_slice);
                let pe_offset = u32::from_le_bytes(offset_bytes) as usize;

                if let Some(sig) = header.get(pe_offset..pe_offset + 2) {
                    if sig == b"PE" {
                        if let Some(chars_slice) = header.get(pe_offset + 0x16..pe_offset + 0x18) {
                            let mut chars_bytes = [0; 2];
                            chars_bytes.copy_from_slice(chars_slice);
                            let chars = u16::from_le_bytes(chars_bytes);
                            
                            let mime = if chars & 0x2000 != 0 {
                                "application/x-msdownload; type=dll"
                            } else {
                                "application/x-msdownload; type=exe"
                            };
                            return Some(DetectionResult {
                                file_type: FileType::Executable,
                                mime: mime.to_string(),
                                confidence: Confidence::Magic,
                            });
                        }
                    }
                }
            }

            return Some(DetectionResult {
                file_type: FileType::Executable,
                mime: "application/x-msdownload".to_string(),
                confidence: Confidence::HeaderHeuristic,
            });
        }

        // MSI
        if match_bytes(header, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
            return Some(DetectionResult {
                file_type: FileType::Executable,
                mime: "application/x-msi".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // ELF
        if match_bytes(header, b"\x7FELF") {
            return Some(DetectionResult {
                file_type: FileType::Executable,
                mime: "application/x-elf".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // Extension fallback
        if let Some(name) = ctx.file_name {
            let lower = name.to_lowercase();
            if lower.ends_with(".exe") || lower.ends_with(".dll") || lower.ends_with(".com") {
                return Some(DetectionResult {
                    file_type: FileType::Executable,
                    mime: "application/x-msdownload".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".msi") {
                return Some(DetectionResult {
                    file_type: FileType::Executable,
                    mime: "application/x-msi".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".elf") {
                return Some(DetectionResult {
                    file_type: FileType::Executable,
                    mime: "application/x-elf".to_string(),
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
        let detector = ExecutableDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: None,
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }

    #[test]
    fn test_extension_fallback() {
        let detector = ExecutableDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: Some("test.exe"),
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Executable);
        assert_eq!(res.mime, "application/x-msdownload");
        assert_eq!(res.confidence, Confidence::ExtensionFallback);
    }

    #[test]
    fn test_magic_hit_elf() {
        let detector = ExecutableDetector;
        let ctx = DetectionContext {
            header: b"\x7FELFsome data",
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Executable);
        assert_eq!(res.mime, "application/x-elf");
        assert_eq!(res.confidence, Confidence::Magic);
    }
}
