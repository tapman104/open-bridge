use super::{DetectionContext, DetectionResult, Detector, FileType, Confidence, match_bytes};

pub struct FontDetector;

impl Detector for FontDetector {
    fn name(&self) -> &'static str {
        "FontDetector"
    }

    fn detect(&self, ctx: &DetectionContext) -> Option<DetectionResult> {
        let header = ctx.header;

        // WOFF2: 77 4F 46 32
        if match_bytes(header, b"wOF2") {
            return Some(DetectionResult {
                file_type: FileType::Font,
                mime: "font/woff2".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // WOFF: 77 4F 46 46
        if match_bytes(header, b"wOFF") {
            return Some(DetectionResult {
                file_type: FileType::Font,
                mime: "font/woff".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // OTF: 4F 54 54 4F
        if match_bytes(header, b"OTTO") {
            return Some(DetectionResult {
                file_type: FileType::Font,
                mime: "font/otf".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // TTF: 00 01 00 00 00
        if match_bytes(header, &[0x00, 0x01, 0x00, 0x00, 0x00]) {
            return Some(DetectionResult {
                file_type: FileType::Font,
                mime: "font/ttf".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // Extension fallback
        if let Some(name) = ctx.file_name {
            let lower = name.to_lowercase();
            if lower.ends_with(".ttf") {
                return Some(DetectionResult {
                    file_type: FileType::Font,
                    mime: "font/ttf".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".otf") {
                return Some(DetectionResult {
                    file_type: FileType::Font,
                    mime: "font/otf".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".woff") {
                return Some(DetectionResult {
                    file_type: FileType::Font,
                    mime: "font/woff".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".woff2") {
                return Some(DetectionResult {
                    file_type: FileType::Font,
                    mime: "font/woff2".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".eot") {
                return Some(DetectionResult {
                    file_type: FileType::Font,
                    mime: "font/eot".to_string(),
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
        let detector = FontDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: None,
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }

    #[test]
    fn test_magic_hit() {
        let detector = FontDetector;
        let ctx = DetectionContext {
            header: b"wOF2...data",
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Font);
        assert_eq!(res.mime, "font/woff2");
        assert_eq!(res.confidence, Confidence::Magic);
    }

    #[test]
    fn test_extension_fallback() {
        let detector = FontDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: Some("test.ttf"),
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Font);
        assert_eq!(res.mime, "font/ttf");
        assert_eq!(res.confidence, Confidence::ExtensionFallback);
    }
}
