use std::error::Error;
use std::time::Instant;

use easy_core::{EasyResult, NetworkProvider, PortHealthProbe, RawListeningSocket, SystemClock};
use easy_localhost::LocalhostPipeline;
use easy_windows::{WindowsNetworkProvider, WindowsProcessProvider};
use serde_json::json;
use tokio_util::sync::CancellationToken;

struct FixtureNetwork {
    pid: u32,
    network: WindowsNetworkProvider,
}

impl NetworkProvider for FixtureNetwork {
    fn list_listening_sockets(&self) -> EasyResult<Vec<RawListeningSocket>> {
        if self.pid == 0 {
            return Ok(Vec::new());
        }
        let mut sockets = self.network.list_listening_sockets()?;
        sockets.retain(|socket| socket.pid == self.pid);
        Ok(sockets)
    }

    fn probe_localhost_health(&self, port: u16, timeout_ms: u64) -> EasyResult<PortHealthProbe> {
        self.network.probe_localhost_health(port, timeout_ms)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [pid, trials] = args.as_slice() else {
        return Err("Usage: isolated_scan <fixture-pid-or-0> <trials>".into());
    };
    let network = FixtureNetwork {
        pid: pid.parse()?,
        network: WindowsNetworkProvider::new(),
    };
    let trials: usize = trials.parse()?;
    let pipeline = LocalhostPipeline::new();
    let processes = WindowsProcessProvider::new();
    let clock = SystemClock::new();
    let cancel = CancellationToken::new();
    let mut samples = Vec::with_capacity(trials);
    for iteration in 0..=trials {
        let started = Instant::now();
        let output = pipeline
            .run_async(&processes, &network, None, &clock, &cancel)
            .await?;
        if iteration > 0 {
            samples.push((
                started.elapsed().as_secs_f64() * 1_000.0,
                output.ports.len(),
            ));
        }
    }
    println!("{}", json!(samples));
    Ok(())
}
