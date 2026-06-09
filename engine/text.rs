use super::{DetectionContext, DetectionResult, Detector, FileType, Confidence};

pub struct TextDetector;

impl Detector for TextDetector {
    fn name(&self) -> &'static str {
        "TextDetector"
    }

    fn detect(&self, ctx: &DetectionContext) -> Option<DetectionResult> {
        let header = ctx.header;

        if let Some(name) = ctx.file_name {
            let lower = name.to_lowercase();
            if lower.ends_with(".bat") || lower.ends_with(".cmd") || lower.ends_with(".ps1") || 
               lower.ends_with(".sh") || lower.ends_with(".py") || lower.ends_with(".rb") || 
               lower.ends_with(".pl") || lower.ends_with(".lua") || lower.ends_with(".js") || 
               lower.ends_with(".ts") {
                return None;
            }
        }

        if header.is_empty() {
            return None;
        }

        let scan_len = std::cmp::min(header.len(), 512);
        let scan_bytes = &header[..scan_len];

        let mut all_text = true;
        for &b in scan_bytes {
            if !((b >= 0x20 && b <= 0x7E) || b == 0x09 || b == 0x0A || b == 0x0D) {
                all_text = false;
                break;
            }
        }

        if all_text {
            let mut mime = "text/plain";
            if let Some(name) = ctx.file_name {
                let lower = name.to_lowercase();
                if lower.ends_with(".json") {
                    mime = "application/json";
                } else if lower.ends_with(".xml") {
                    mime = "text/xml";
                } else if lower.ends_with(".html") || lower.ends_with(".htm") {
                    mime = "text/html";
                } else if lower.ends_with(".css") {
                    mime = "text/css";
                } else if lower.ends_with(".csv") {
                    mime = "text/csv";
                } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
                    mime = "text/yaml";
                } else if lower.ends_with(".toml") {
                    mime = "text/toml";
                } else if lower.ends_with(".md") {
                    mime = "text/markdown";
                }
            }

            return Some(DetectionResult {
                file_type: FileType::Text,
                mime: mime.to_string(),
                confidence: Confidence::HeaderHeuristic,
            });
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_text_heuristic_fires() {
        let detector = TextDetector;
        let ctx = DetectionContext {
            header: b"Hello World!\nThis is a test.",
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Text);
        assert_eq!(res.mime, "text/plain");
        assert_eq!(res.confidence, Confidence::HeaderHeuristic);
    }

    #[test]
    fn test_text_heuristic_fails_on_binary() {
        let detector = TextDetector;
        let ctx = DetectionContext {
            header: b"Hello World!\x00\x01Binary",
            file_name: None,
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }

    #[test]
    fn test_text_extension_mapping() {
        let detector = TextDetector;
        let ctx = DetectionContext {
            header: b"{\"key\": \"value\"}",
            file_name: Some("data.json"),
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Text);
        assert_eq!(res.mime, "application/json");
        assert_eq!(res.confidence, Confidence::HeaderHeuristic);
    }

    #[test]
    fn test_script_exclusion() {
        let detector = TextDetector;
        let ctx = DetectionContext {
            header: b"echo hello world",
            file_name: Some("test.bat"),
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }
}
