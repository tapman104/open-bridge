use super::{DetectionContext, DetectionResult, Detector, FileType, Confidence, match_bytes, match_bytes_at};

pub struct AudioDetector;

impl Detector for AudioDetector {
    fn name(&self) -> &'static str {
        "AudioDetector"
    }

    fn detect(&self, ctx: &DetectionContext) -> Option<DetectionResult> {
        let header = ctx.header;

        // MP3: ID3 tag
        if match_bytes(header, b"ID3") {
            return Some(DetectionResult {
                file_type: FileType::Audio,
                mime: "audio/mpeg".to_string(),
                confidence: Confidence::Magic,
            });
        }
        // MP3: Sync bytes
        if let Some(sync_slice) = header.get(0..2) {
            let b0 = sync_slice[0];
            let b1 = sync_slice[1];
            if b0 == 0xFF && (b1 == 0xFB || b1 == 0xF3 || b1 == 0xF2) {
                return Some(DetectionResult {
                    file_type: FileType::Audio,
                    mime: "audio/mpeg".to_string(),
                    confidence: Confidence::Magic,
                });
            }
        }

        // FLAC
        if match_bytes(header, b"fLaC") {
            return Some(DetectionResult {
                file_type: FileType::Audio,
                mime: "audio/flac".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // OGG
        if match_bytes(header, b"OggS") {
            let scan_len = std::cmp::min(header.len(), 1024);
            if let Some(scan_bytes) = header.get(..scan_len) {
                let contains = |needle: &[u8]| -> bool {
                    scan_bytes.windows(needle.len()).any(|w| w == needle)
                };

                if contains(b"theora") {
                    return Some(DetectionResult {
                        file_type: FileType::Video,
                        mime: "video/ogg".to_string(),
                        confidence: Confidence::HeaderHeuristic,
                    });
                } else if contains(b"OpusHead") {
                    return Some(DetectionResult {
                        file_type: FileType::Audio,
                        mime: "audio/opus".to_string(),
                        confidence: Confidence::HeaderHeuristic,
                    });
                }
            }

            return Some(DetectionResult {
                file_type: FileType::Audio,
                mime: "audio/ogg".to_string(),
                confidence: Confidence::HeaderHeuristic,
            });
        }

        // WAV
        if match_bytes(header, b"RIFF") && match_bytes_at(header, 8, b"WAVE") {
            return Some(DetectionResult {
                file_type: FileType::Audio,
                mime: "audio/wav".to_string(),
                confidence: Confidence::Magic,
            });
        }

        // AAC
        if let Some(sync_slice) = header.get(0..2) {
            let b0 = sync_slice[0];
            let b1 = sync_slice[1];
            if b0 == 0xFF && (b1 == 0xF1 || b1 == 0xF9) {
                return Some(DetectionResult {
                    file_type: FileType::Audio,
                    mime: "audio/aac".to_string(),
                    confidence: Confidence::Magic,
                });
            }
        }

        // Extension fallback
        if let Some(name) = ctx.file_name {
            let lower = name.to_lowercase();
            if lower.ends_with(".mp3") {
                return Some(DetectionResult {
                    file_type: FileType::Audio,
                    mime: "audio/mpeg".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".flac") {
                return Some(DetectionResult {
                    file_type: FileType::Audio,
                    mime: "audio/flac".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".ogg") {
                return Some(DetectionResult {
                    file_type: FileType::Audio,
                    mime: "audio/ogg".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".wav") {
                return Some(DetectionResult {
                    file_type: FileType::Audio,
                    mime: "audio/wav".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".aac") {
                return Some(DetectionResult {
                    file_type: FileType::Audio,
                    mime: "audio/aac".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".m4a") {
                return Some(DetectionResult {
                    file_type: FileType::Audio,
                    mime: "audio/mp4".to_string(),
                    confidence: Confidence::ExtensionFallback,
                });
            } else if lower.ends_with(".opus") {
                return Some(DetectionResult {
                    file_type: FileType::Audio,
                    mime: "audio/opus".to_string(),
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
        let detector = AudioDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: None,
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }

    #[test]
    fn test_extension_fallback() {
        let detector = AudioDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: Some("test.flac"),
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Audio);
        assert_eq!(res.mime, "audio/flac");
        assert_eq!(res.confidence, Confidence::ExtensionFallback);
    }

    #[test]
    fn test_magic_hit_wav() {
        let detector = AudioDetector;
        let mut header = vec![0; 12];
        header[0..4].copy_from_slice(b"RIFF");
        header[8..12].copy_from_slice(b"WAVE");
        let ctx = DetectionContext {
            header: &header,
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Audio);
        assert_eq!(res.mime, "audio/wav");
        assert_eq!(res.confidence, Confidence::Magic);
    }

    #[test]
    fn test_ogg_theora_is_video() {
        let detector = AudioDetector;
        let mut header = vec![0; 1024];
        if let Some(h) = header.get_mut(0..4) { h.copy_from_slice(b"OggS"); }
        if let Some(h) = header.get_mut(10..16) { h.copy_from_slice(b"theora"); }
        let ctx = DetectionContext {
            header: &header,
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Video);
        assert_eq!(res.mime, "video/ogg");
        assert_eq!(res.confidence, Confidence::HeaderHeuristic);
    }
}
