use std::error::Error;
use std::fs;
use std::process::ExitCode;

use serde_json::json;
use traffic_router::compile::compile;
use traffic_router::model::WireConfig;
use traffic_router::request_match::Request;

fn inspect() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [config, request] = args.as_slice() else {
        return Err("usage: inspect-model CR_CONFIG_JSON REQUEST_JSON".into());
    };
    let config_bytes = fs::read(config)?;
    let wire = WireConfig::from_slice(&config_bytes)?;
    let model = compile(wire)?;
    let request = Request::from_json(&serde_json::from_slice(&fs::read(request)?)?)?;
    let decision = model.matches.decide(&request);
    println!(
        "{}",
        json!({
            "generation": model.generation,
            "service": decision.service,
            "matcher_index": decision.matcher_index,
            "reason": decision.reason.as_str(),
        })
    );
    Ok(())
}

fn main() -> ExitCode {
    if let Err(error) = inspect() {
        eprintln!("{error}");
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}
