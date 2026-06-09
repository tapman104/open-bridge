use std::io::{self, Read, Seek};

#[derive(Debug, Clone, PartialEq)]
pub enum FileType {
    Video,
    Audio,
    Image,
    Document,
    Archive,
    Executable,
    Script,
    Font,
    Text,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Magic,
    HeaderHeuristic,
    ExtensionFallback,
}

#[derive(Debug, Clone)]
pub struct DetectionResult {
    pub file_type: FileType,
    pub mime: String,
    pub confidence: Confidence,
}

pub struct DetectionContext<'a> {
    pub header: &'a [u8],
    pub file_name: Option<&'a str>,
    pub stream_factory: Option<Box<dyn Fn() -> io::Result<Box<dyn ReadSeek>> + 'a>>,
}

pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

pub trait Detector {
    fn name(&self) -> &'static str;
    fn detect(&self, ctx: &DetectionContext) -> Option<DetectionResult>;
}

pub struct MimeEngine {
    detectors: Vec<Box<dyn Detector>>,
}

impl MimeEngine {
    pub fn new() -> Self {
        Self {
            detectors: Vec::new(),
        }
    }

    pub fn with_defaults() -> Self {
        let mut engine = Self::new();
        engine.register(Box::new(super::engine::zip::ZipDetector));
        engine.register(Box::new(super::engine::executable::ExecutableDetector));
        engine.register(Box::new(super::engine::archive::ArchiveDetector));
        engine.register(Box::new(super::engine::document::DocumentDetector));
        engine.register(Box::new(super::engine::font::FontDetector));
        engine.register(Box::new(super::engine::video::VideoDetector));
        engine.register(Box::new(super::engine::audio::AudioDetector));
        engine.register(Box::new(super::engine::image::ImageDetector));
        engine.register(Box::new(super::engine::text::TextDetector));
        engine.register(Box::new(super::engine::script::ScriptDetector));
        engine.register(Box::new(super::engine::binary::BinaryDetector));
        engine
    }

    pub fn register(&mut self, detector: Box<dyn Detector>) {
        self.detectors.push(detector);
    }

    pub fn detect_from_header(&self, header: &[u8], file_name: Option<&str>) -> DetectionResult {
        let ctx = DetectionContext {
            header,
            file_name,
            stream_factory: None,
        };

        for detector in &self.detectors {
            if let Some(result) = detector.detect(&ctx) {
                return result;
            }
        }

        DetectionResult {
            file_type: FileType::Unknown,
            mime: "application/octet-stream".to_string(),
            confidence: Confidence::ExtensionFallback,
        }
    }

    pub fn detect_from_path(&self, path: &std::path::Path) -> io::Result<DetectionResult> {
        let mut file = std::fs::File::open(path)?;
        let mut header = vec![0; 33 * 1024]; // 33KB
        let n = file.read(&mut header)?;
        header.truncate(n);

        let file_name = path.file_name().and_then(|n| n.to_str());

        let path_buf = path.to_path_buf();
        let stream_factory: Option<Box<dyn Fn() -> io::Result<Box<dyn ReadSeek>>>> = Some(Box::new(move || {
            let f = std::fs::File::open(&path_buf)?;
            Ok(Box::new(f))
        }));

        let ctx = DetectionContext {
            header: &header,
            file_name,
            stream_factory,
        };

        for detector in &self.detectors {
            if let Some(result) = detector.detect(&ctx) {
                return Ok(result);
            }
        }

        Ok(DetectionResult {
            file_type: FileType::Unknown,
            mime: "application/octet-stream".to_string(),
            confidence: Confidence::HeaderHeuristic,
        })
    }

    pub fn detect_all(&self, path: &std::path::Path) -> io::Result<Vec<DetectionResult>> {
        let mut file = std::fs::File::open(path)?;
        let mut header = vec![0; 33 * 1024]; // 33KB
        let n = file.read(&mut header)?;
        header.truncate(n);

        let file_name = path.file_name().and_then(|n| n.to_str());

        let path_buf = path.to_path_buf();
        let stream_factory: Option<Box<dyn Fn() -> io::Result<Box<dyn ReadSeek>>>> = Some(Box::new(move || {
            let f = std::fs::File::open(&path_buf)?;
            Ok(Box::new(f))
        }));

        let ctx = DetectionContext {
            header: &header,
            file_name,
            stream_factory,
        };

        let mut results = Vec::new();
        for detector in &self.detectors {
            if let Some(res) = detector.detect(&ctx) {
                results.push(res);
            }
        }

        results.sort_by(|a, b| a.confidence.cmp(&b.confidence));

        Ok(results)
    }
}

// Shared private utils
pub(crate) fn match_bytes(header: &[u8], bytes: &[u8]) -> bool {
    header.starts_with(bytes)
}

pub(crate) fn match_bytes_at(header: &[u8], offset: usize, bytes: &[u8]) -> bool {
    if header.len() < offset + bytes.len() {
        return false;
    }
    &header[offset..offset + bytes.len()] == bytes
}

pub mod zip;
pub mod video;
pub mod image;
pub mod audio;
pub mod executable;
pub mod document;
pub mod script;
pub mod binary;
pub mod archive;
pub mod font;
pub mod text;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_all_returns_sorted_by_confidence() {
        let engine = MimeEngine::with_defaults();
        
        // ID3 magic byte prefix hits AudioDetector with Magic confidence
        // .mp4 extension hits VideoDetector with ExtensionFallback confidence
        let test_file_path = std::env::temp_dir().join("test_file.mp4");
        std::fs::write(&test_file_path, b"ID3\x03\x00\x00\x00\x00\x00\x00").unwrap();

        let results = engine.detect_all(&test_file_path).unwrap();
        std::fs::remove_file(&test_file_path).unwrap();

        assert!(!results.is_empty());
        // Since Magic > HeaderHeuristic > ExtensionFallback, the first item should be Magic
        assert_eq!(results[0].confidence, Confidence::Magic);
    }
}
