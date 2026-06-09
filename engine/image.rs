use super::{DetectionContext, DetectionResult, Detector, FileType, Confidence, match_bytes, match_bytes_at};

pub struct ImageDetector;

impl Detector for ImageDetector {
    fn name(&self) -> &'static str {
        "ImageDetector"
    }

    fn detect(&self, ctx: &DetectionContext) -> Option<DetectionResult> {
        let header = ctx.header;

        // PNG: 89 50 4E 47
        if match_bytes(header, b"\x89PNG") {
            return Some(DetectionResult {
                file_type: FileType::Image,
                mime: "image/png".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // JPEG: FF D8 FF
        if match_bytes(header, b"\xFF\xD8\xFF") {
            return Some(DetectionResult {
                file_type: FileType::Image,
                mime: "image/jpeg".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // GIF: GIF87a / GIF89a
        if match_bytes(header, b"GIF87a") || match_bytes(header, b"GIF89a") {
            return Some(DetectionResult {
                file_type: FileType::Image,
                mime: "image/gif".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // WebP: RIFF at 0 + WEBP at offset 8
        if match_bytes(header, b"RIFF") && match_bytes_at(header, 8, b"WEBP") {
            return Some(DetectionResult {
                file_type: FileType::Image,
                mime: "image/webp".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // BMP: 42 4D
        if match_bytes(header, b"BM") {
            return Some(DetectionResult {
                file_type: FileType::Image,
                mime: "image/bmp".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // Extension fallback
        if let Some(name) = ctx.file_name {
            let lower = name.to_lowercase();
            if lower.ends_with(".png") {
                return Some(DetectionResult {
                    file_type: FileType::Image,
                    mime: "image/png".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
                return Some(DetectionResult {
                    file_type: FileType::Image,
                    mime: "image/jpeg".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".gif") {
                return Some(DetectionResult {
                    file_type: FileType::Image,
                    mime: "image/gif".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".webp") {
                return Some(DetectionResult {
                    file_type: FileType::Image,
                    mime: "image/webp".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".bmp") {
                return Some(DetectionResult {
                    file_type: FileType::Image,
                    mime: "image/bmp".to_string(),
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
        let detector = ImageDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: None,
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }

    #[test]
    fn test_extension_fallback() {
        let detector = ImageDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: Some("test.png"),
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Image);
        assert_eq!(res.mime, "image/png");
        assert_eq!(res.confidence, Confidence::ExtensionFallback);
    }

    #[test]
    fn test_magic_hit_jpeg() {
        let detector = ImageDetector;
        let ctx = DetectionContext {
            header: b"\xFF\xD8\xFFsome data",
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Image);
        assert_eq!(res.mime, "image/jpeg");
        assert_eq!(res.confidence, Confidence::Magic);
    }
}
