pub mod engine;

pub use engine::{
    MimeEngine,
    DetectionResult,
    DetectionContext,
    FileType,
    Confidence,
    Detector,
};

use std::path::Path;
use std::io;

pub fn detect(path: &Path) -> io::Result<DetectionResult> {
    MimeEngine::with_defaults().detect_from_path(path)
}

pub fn detect_bytes<'a>(header: &'a [u8], file_name: Option<&'a str>) -> DetectionResult {
    MimeEngine::with_defaults().detect_from_header(header, file_name)
}

pub fn detect_all(path: &Path) -> io::Result<Vec<DetectionResult>> {
    MimeEngine::with_defaults().detect_all(path)
}
