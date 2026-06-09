use mime_engine::{detect, detect_all};
use std::env;
use std::fs;
use std::path::Path;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_help();
        process::exit(1);
    }

    let command = args[1].as_str();
    match command {
        "detect" => {
            if args.len() < 3 {
                eprintln!("Usage: mime-engine detect <file1> [file2...]");
                process::exit(1);
            }
            let mut has_error = false;
            for file_path in &args[2..] {
                match detect(Path::new(file_path)) {
                    Ok(result) => {
                        println!("{}\t{:?}\t{:?}", result.mime, result.confidence, result.file_type);
                    }
                    Err(e) => {
                        eprintln!("Error detecting {}: {}", file_path, e);
                        has_error = true;
                    }
                }
            }
            if has_error {
                process::exit(1);
            }
        }
        "detect-all" => {
            if args.len() != 3 {
                eprintln!("Usage: mime-engine detect-all <file>");
                process::exit(1);
            }
            match detect_all(Path::new(&args[2])) {
                Ok(results) => {
                    for result in results {
                        println!("{}\t{:?}\t{:?}", result.mime, result.confidence, result.file_type);
                    }
                }
                Err(e) => {
                    eprintln!("Error detecting {}: {}", args[2], e);
                    process::exit(1);
                }
            }
        }
        "batch" => {
            if args.len() != 3 {
                eprintln!("Usage: mime-engine batch <folder>");
                process::exit(1);
            }
            let folder = Path::new(&args[2]);
            if !folder.is_dir() {
                eprintln!("Error: {} is not a directory", args[2]);
                process::exit(1);
            }
            let entries = match fs::read_dir(folder) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("Error reading directory: {}", e);
                    process::exit(1);
                }
            };

            let mut has_error = false;
            println!("filename\tmime\tconfidence\tfile_type");
            for entry in entries {
                if let Ok(entry) = entry {
                    let path = entry.path();
                    if path.is_file() {
                        let filename = path.file_name().unwrap_or_default().to_string_lossy();
                        match detect(&path) {
                            Ok(res) => {
                                println!("{}\t{}\t{:?}\t{:?}", filename, res.mime, res.confidence, res.file_type);
                            }
                            Err(e) => {
                                eprintln!("Error processing {}: {}", path.display(), e);
                                has_error = true;
                            }
                        }
                    }
                }
            }
            if has_error {
                process::exit(1);
            }
        }
        "--help" | "-h" | "help" => {
            print_help();
        }
        _ => {
            eprintln!("Unknown command: {}", command);
            print_help();
            process::exit(1);
        }
    }
}

fn print_help() {
    println!("mime-engine CLI");
    println!("Commands:");
    println!("  mime-engine detect <file1> [file2...]");
    println!("  mime-engine detect-all <file>");
    println!("  mime-engine batch <folder>");
    println!("  mime-engine --help");
}
