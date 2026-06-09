use super::{DetectionContext, DetectionResult, Detector, FileType, Confidence, match_bytes_at};

pub struct VideoDetector;

impl Detector for VideoDetector {
    fn name(&self) -> &'static str {
        "VideoDetector"
    }

    fn detect(&self, ctx: &DetectionContext) -> Option<DetectionResult> {
        let header = ctx.header;
        
        // MP4 / MOV variants
        if match_bytes_at(header, 4, b"ftyp") {
            let mut is_mp4 = true;
            if match_bytes_at(header, 8, b"qt  ") || match_bytes_at(header, 8, b"M4V ") {
                is_mp4 = false;
            }
            if is_mp4 {
                return Some(DetectionResult {
                    file_type: FileType::Video,
                    mime: "video/mp4".to_string(),
                    confidence: Confidence::Magic,
                });
            } else {
                return Some(DetectionResult {
                    file_type: FileType::Video,
                    mime: "video/quicktime".to_string(),
                    confidence: Confidence::Magic,
                });
            }
        }

        // AVI
        if super::match_bytes(header, b"RIFF") && match_bytes_at(header, 8, b"AVI ") {
            return Some(DetectionResult {
                file_type: FileType::Video,
                mime: "video/x-msvideo".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // MKV / WebM
        if super::match_bytes(header, b"\x1A\x45\xDF\xA3") {
            let search_len = std::cmp::min(header.len(), 4096);
            if let Some(search_area) = header.get(0..search_len) {
                if search_area.windows(4).any(|window| window == b"webm") {
                    return Some(DetectionResult {
                        file_type: FileType::Video,
                        mime: "video/webm".to_string(),
                        confidence: Confidence::HeaderHeuristic,
                    });
                }
                if find_subsequence(search_area, b"matroska").is_some() {
                    return Some(DetectionResult {
                        file_type: FileType::Video,
                        mime: "video/x-matroska".to_string(),
                        confidence: Confidence::Magic,
                    });
                }
            }
            
            return Some(DetectionResult {
                file_type: FileType::Video,
                mime: "video/x-matroska".to_string(),
                confidence: Confidence::HeaderHeuristic,
            });
        }

        // Extension fallback
        if let Some(name) = ctx.file_name {
            let lower = name.to_lowercase();
            if lower.ends_with(".mp4") {
                return Some(DetectionResult {
                    file_type: FileType::Video,
                    mime: "video/mp4".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".mkv") {
                return Some(DetectionResult {
                    file_type: FileType::Video,
                    mime: "video/x-matroska".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".webm") {
                return Some(DetectionResult {
                    file_type: FileType::Video,
                    mime: "video/webm".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".avi") {
                return Some(DetectionResult {
                    file_type: FileType::Video,
                    mime: "video/x-msvideo".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".mov") {
                return Some(DetectionResult {
                    file_type: FileType::Video,
                    mime: "video/quicktime".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            }
        }

        None
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wrong_magic_returns_none() {
        let detector = VideoDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: None,
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }

    #[test]
    fn test_extension_fallback() {
        let detector = VideoDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: Some("test.mp4"),
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Video);
        assert_eq!(res.mime, "video/mp4");
        assert_eq!(res.confidence, Confidence::ExtensionFallback);
    }

    #[test]
    fn test_magic_hit_mp4() {
        let detector = VideoDetector;
        let mut header = vec![0; 12];
        header[4..8].copy_from_slice(b"ftyp");
        header[8..12].copy_from_slice(b"isom");
        let ctx = DetectionContext {
            header: &header,
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Video);
        assert_eq!(res.mime, "video/mp4");
        assert_eq!(res.confidence, Confidence::Magic);
    }
}
