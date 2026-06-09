use super::{DetectionContext, DetectionResult, Detector, FileType, Confidence};

pub struct BinaryDetector;

impl Detector for BinaryDetector {
    fn name(&self) -> &'static str {
        "BinaryDetector"
    }

    fn detect(&self, ctx: &DetectionContext) -> Option<DetectionResult> {
        let header = ctx.header;
        let scan_len = std::cmp::min(header.len(), 512);
        if scan_len == 0 {
            return None;
        }

        if let Some(scan_area) = header.get(0..scan_len) {
            for &b in scan_area {
                if b == 0x00 {
                    let known_text_exts = [
                        ".txt", ".md", ".json", ".xml", ".html", ".css", ".js", ".ts",
                        ".csv", ".yaml", ".toml", ".ini", ".cfg", ".log", ".rs", ".py",
                        ".c", ".h", ".cpp"
                    ];
                    
                    let mut is_text_ext = false;
                    if let Some(name) = ctx.file_name {
                        let lower = name.to_lowercase();
                        for ext in &known_text_exts {
                            if lower.ends_with(ext) {
                                is_text_ext = true;
                                break;
                            }
                        }
                    }

                    if !is_text_ext {
                        return Some(DetectionResult {
                            file_type: FileType::Unknown,
                            mime: "application/octet-stream".to_string(),
                            confidence: Confidence::HeaderHeuristic,
                        });
                    }
                    break;
                }
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wrong_heuristic_returns_none() {
        let detector = BinaryDetector;
        let ctx = DetectionContext {
            header: b"plain text with no nulls",
            file_name: None,
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }

    #[test]
    fn test_heuristic_hit_binary() {
        let detector = BinaryDetector;
        let header = vec![0; 512]; // all nulls
        let ctx = DetectionContext {
            header: &header,
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Unknown);
        assert_eq!(res.mime, "application/octet-stream");
        assert_eq!(res.confidence, Confidence::HeaderHeuristic);
    }

    #[test]
    fn test_extension_fallback_ignored() {
        let detector = BinaryDetector;
        let header = vec![0; 512]; // all nulls
        let ctx = DetectionContext {
            header: &header,
            file_name: Some("test.txt"),
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }
}
