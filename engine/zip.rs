use super::{DetectionContext, DetectionResult, Detector, FileType, Confidence, match_bytes};

pub struct ZipDetector;

impl Detector for ZipDetector {
    fn name(&self) -> &'static str {
        "ZipDetector"
    }

    fn detect(&self, ctx: &DetectionContext) -> Option<DetectionResult> {
        if !match_bytes(ctx.header, b"PK\x03\x04") {
            if let Some(name) = ctx.file_name {
                let lower = name.to_lowercase();
                if lower.ends_with(".apk") {
                    return Some(DetectionResult {
                        file_type: FileType::Archive,
                        mime: "application/vnd.android.package-archive".to_string(),
                        confidence: Confidence::ExtensionFallback,
                    });
                } else if lower.ends_with(".epub") {
                    return Some(DetectionResult {
                        file_type: FileType::Document,
                        mime: "application/epub+zip".to_string(),
                        confidence: Confidence::ExtensionFallback,
                    });
                } else if lower.ends_with(".docx") {
                    return Some(DetectionResult {
                        file_type: FileType::Document,
                        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_string(),
                        confidence: Confidence::ExtensionFallback,
                    });
                } else if lower.ends_with(".xlsx") {
                    return Some(DetectionResult {
                        file_type: FileType::Document,
                        mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_string(),
                        confidence: Confidence::ExtensionFallback,
                    });
                } else if lower.ends_with(".pptx") {
                    return Some(DetectionResult {
                        file_type: FileType::Document,
                        mime: "application/vnd.openxmlformats-officedocument.presentationml.presentation".to_string(),
                        confidence: Confidence::ExtensionFallback,
                    });
                } else if lower.ends_with(".zip") {
                    return Some(DetectionResult {
                        file_type: FileType::Archive,
                        mime: "application/zip".to_string(),
                        confidence: Confidence::ExtensionFallback,
                    });
                }
            }
            return None;
        }

        if let Some(ref factory) = ctx.stream_factory {
            if let Ok(stream) = factory() {
                if let Ok(mut archive) = zip::ZipArchive::new(stream) {
                    let len = std::cmp::min(30, archive.len());
                    let mut has_manifest = false;
                    let mut has_content_types = false;
                    for i in 0..len {
                        if let Ok(file) = archive.by_index(i) {
                            let name = file.name();
                            if name == "AndroidManifest.xml" {
                                has_manifest = true;
                            } else if name == "mimetype" {
                                return Some(DetectionResult {
                                    file_type: FileType::Document,
                                    mime: "application/epub+zip".to_string(),
                                    confidence: Confidence::Magic,
                                });
                            } else if name == "[Content_Types].xml" {
                                has_content_types = true;
                            }
                        }
                    }
                    if has_manifest {
                        return Some(DetectionResult {
                            file_type: FileType::Archive,
                            mime: "application/vnd.android.package-archive".to_string(),
                            confidence: Confidence::Magic,
                        });
                    }
                    if has_content_types {
                        let mut mime = "application/vnd.openxmlformats-officedocument".to_string();
                        if let Some(name) = ctx.file_name {
                            let lower = name.to_lowercase();
                            if lower.ends_with(".docx") {
                                mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_string();
                            } else if lower.ends_with(".xlsx") {
                                mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_string();
                            } else if lower.ends_with(".pptx") {
                                mime = "application/vnd.openxmlformats-officedocument.presentationml.presentation".to_string();
                            }
                        }
                        return Some(DetectionResult {
                            file_type: FileType::Document,
                            mime,
                            confidence: Confidence::Magic,
                        });
                    }
                }
            }
        }

        if super::match_bytes_at(ctx.header, 30, b"mimetype") {
            return Some(DetectionResult {
                file_type: FileType::Document,
                mime: "application/epub+zip".to_string(),
                confidence: Confidence::HeaderHeuristic,
            });
        }
        if super::match_bytes_at(ctx.header, 30, b"[Content_Types].xml") || super::match_bytes_at(ctx.header, 30, b"[Content_Types]") {
            let mut mime = "application/vnd.openxmlformats-officedocument".to_string();
            if let Some(name) = ctx.file_name {
                let lower = name.to_lowercase();
                if lower.ends_with(".docx") {
                    mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_string();
                } else if lower.ends_with(".xlsx") {
                    mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_string();
                } else if lower.ends_with(".pptx") {
                    mime = "application/vnd.openxmlformats-officedocument.presentationml.presentation".to_string();
                }
            }
            return Some(DetectionResult {
                file_type: FileType::Document,
                mime,
                confidence: Confidence::HeaderHeuristic,
            });
        }

        Some(DetectionResult {
            file_type: FileType::Archive,
            mime: "application/zip".to_string(),
            confidence: Confidence::Magic,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wrong_magic_returns_none() {
        let detector = ZipDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: None,
            stream_factory: None,
        };
        assert!(detector.detect(&ctx).is_none());
    }

    #[test]
    fn test_extension_fallback() {
        let detector = ZipDetector;
        let ctx = DetectionContext {
            header: b"random data",
            file_name: Some("test.apk"),
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Archive);
        assert_eq!(res.mime, "application/vnd.android.package-archive");
        assert_eq!(res.confidence, Confidence::ExtensionFallback);
    }

    #[test]
    fn test_magic_hit_plain_zip() {
        let detector = ZipDetector;
        let ctx = DetectionContext {
            header: b"PK\x03\x04some data",
            file_name: None,
            stream_factory: None,
        };
        let res = detector.detect(&ctx).unwrap();
        assert_eq!(res.file_type, FileType::Archive);
        assert_eq!(res.mime, "application/zip");
        assert_eq!(res.confidence, Confidence::Magic);
    }
}
