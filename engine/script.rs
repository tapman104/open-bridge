use super::{DetectionContext, DetectionResult, Detector, FileType, Confidence};

pub struct ScriptDetector;

impl Detector for ScriptDetector {
    fn name(&self) -> &'static str {
        "ScriptDetector"
    }

    fn detect(&self, ctx: &DetectionContext) -> Option<DetectionResult> {
        let header = ctx.header;
        
        let header_str = String::from_utf8_lossy(header);

        // BAT/CMD
        if header_str.starts_with("@echo") || header_str.starts_with("@ECHO") || header_str.starts_with("rem ") || header_str.starts_with("REM ") {
            return Some(DetectionResult {
                file_type: FileType::Script,
                mime: "application/x-bat".to_string(),
                confidence: Confidence::HeaderHeuristic,
            });
        }

        // PowerShell
        if header_str.contains("param(") || header_str.contains("$PSVersionTable") || header_str.contains("#requires") {
            return Some(DetectionResult {
                file_type: FileType::Script,
                mime: "application/x-powershell".to_string(),
                confidence: Confidence::HeaderHeuristic,
            });
        }

        // Shell / Python
        if header_str.starts_with("#!/") {
            let first_line = header_str.lines().next().unwrap_or("");
            if first_line.contains("python") {
                return Some(DetectionResult {
                    file_type: FileType::Script,
                    mime: "text/x-python".to_string(),
                    confidence: Confidence::HeaderHeuristic,
                });
            } else if first_line.contains("bash") || first_line.contains("sh") {
                return Some(DetectionResult {
                    file_type: FileType::Script,
                    mime: "application/x-sh".to_string(),
                    confidence: Confidence::HeaderHeuristic,
                });
            }
        }

        // Extension fallback
        if let Some(name) = ctx.file_name {
            let lower = name.to_lowercase();
            if lower.ends_with(".bat") || lower.ends_with(".cmd") {
                return Some(DetectionResult {
                    file_type: FileType::Script,
                    mime: "application/x-bat".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".ps1") {
                return Some(DetectionResult {
                    file_type: FileType::Script,
                    mime: "application/x-powershell".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".sh") {
                return Some(DetectionResult {
                    file_type: FileType::Script,
                    mime: "application/x-sh".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".py") {
                return Some(DetectionResult {
                    file_type: FileType::Script,
                    mime: "text/x-python".to_string(),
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
    fn test_wrong_heuristic_returns_none() {
        let detector = ScriptDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: None,
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }

    #[test]
    fn test_extension_fallback() {
        let detector = ScriptDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: Some("test.ps1"),
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Script);
        assert_eq!(res.mime, "application/x-powershell");
        assert_eq!(res.confidence, Confidence::ExtensionFallback);
    }

    #[test]
    fn test_heuristic_hit_bash() {
        let detector = ScriptDetector;
        let ctx = DetectionContext {
            header: b"#!/bin/bash\necho hello",
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Script);
        assert_eq!(res.mime, "application/x-sh");
        assert_eq!(res.confidence, Confidence::HeaderHeuristic);
    }
}
