mod engine;

use engine::MimeEngine;
use std::io::Write;

fn main() {
    let mut engine = MimeEngine::with_defaults();
    
    // Create a dummy sample file for quick smoke test
    let sample_path = "sample_test.jpg";
    if let Ok(mut f) = std::fs::File::create(sample_path) {
        let _ = f.write_all(b"\xFF\xD8\xFFtestdata");
    }

    match engine.detect_from_path(std::path::Path::new(sample_path)) {
        Ok(result) => {
            println!("Smoke test passed! Detected: {:?}", result);
        }
        Err(e) => {
            println!("Smoke test failed with error: {}", e);
        }
    }

    // cleanup
    let _ = std::fs::remove_file(sample_path);
}
