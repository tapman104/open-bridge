use super::{DetectionContext, DetectionResult, Detector, FileType, Confidence, match_bytes};

pub struct DocumentDetector;

impl Detector for DocumentDetector {
    fn name(&self) -> &'static str {
        "DocumentDetector"
    }

    fn detect(&self, ctx: &DetectionContext) -> Option<DetectionResult> {
        let header = ctx.header;

        // PDF
        if match_bytes(header, b"%PDF") {
            return Some(DetectionResult {
                file_type: FileType::Document,
                mime: "application/pdf".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // RTF
        if match_bytes(header, b"{\\rtf") {
            return Some(DetectionResult {
                file_type: FileType::Document,
                mime: "application/rtf".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // Extension fallback
        if let Some(name) = ctx.file_name {
            let lower = name.to_lowercase();
            if lower.ends_with(".pdf") {
                return Some(DetectionResult {
                    file_type: FileType::Document,
                    mime: "application/pdf".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".rtf") {
                return Some(DetectionResult {
                    file_type: FileType::Document,
                    mime: "application/rtf".to_string(),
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
        let detector = DocumentDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: None,
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }

    #[test]
    fn test_extension_fallback() {
        let detector = DocumentDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: Some("test.pdf"),
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Document);
        assert_eq!(res.mime, "application/pdf");
        assert_eq!(res.confidence, Confidence::ExtensionFallback);
    }

    #[test]
    fn test_magic_hit_rtf() {
        let detector = DocumentDetector;
        let ctx = DetectionContext {
            header: b"{\\rtfsome data",
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Document);
        assert_eq!(res.mime, "application/rtf");
        assert_eq!(res.confidence, Confidence::Magic);
    }
}
