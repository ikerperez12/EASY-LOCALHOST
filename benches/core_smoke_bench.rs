use std::time::Instant;

use easy_core::{
    evaluate_ai_signature_match, load_embedded_ai_signatures, ProcessFingerprintContext,
};

fn main() {
    let config = match load_embedded_ai_signatures() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("benchmark setup failed: {err}");
            std::process::exit(1);
        }
    };

    let ctx = ProcessFingerprintContext {
        exe_name: "node.exe".to_string(),
        exe_path: Some(r"C:\Program Files\nodejs\node.exe".to_string()),
        command_line: Some("node.exe cli.js --claude-code".to_string()),
        env_keys: vec!["CLAUDECODE".to_string()],
        ..Default::default()
    };

    let started = Instant::now();
    let mut matches = 0usize;
    for _ in 0..1_000 {
        for rule in &config.signatures {
            if evaluate_ai_signature_match(rule, &ctx).is_some() {
                matches += 1;
            }
        }
    }
    let elapsed = started.elapsed();
    println!(
        "core_smoke_bench: 1000x rule sweeps ({} matches) in {:?}",
        matches, elapsed
    );
}
