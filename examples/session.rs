//! A monitor that stays connected: interrogation on every (re)connect and every 15 minutes,
//! reconnects with jittered backoff, every event printed.
//!
//! ```text
//! cargo run --features tokio --example session -- 10.0.0.5:2404   # a real outstation, until stopped
//! cargo run --features tokio --example session                    # a demo outstation, one interrogation
//! ```

use std::time::Duration;

use iec60870::prelude::*;
use iec60870::{AsyncServer, Session, SessionEvent};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let given = std::env::args().nth(1);
    let addr = match &given {
        Some(addr) => addr.clone(),
        None => demo_outstation().await?,
    };

    let (_session, mut events) = Session::builder(addr).interrogate(CommonAddress(1)).interrogation_period(Duration::from_secs(900)).spawn();
    while let Some(event) = events.next().await {
        println!("{event}");
        if given.is_none() && matches!(event, SessionEvent::Station(Event::InterrogationComplete { .. })) {
            break;
        }
    }
    Ok(())
}

/// Serves two points on the loopback interface; returns its address.
async fn demo_outstation() -> std::io::Result<String> {
    let mut db = Database::new();
    db.insert(CommonAddress(1), Ioa(100), true);
    db.insert(CommonAddress(1), Ioa(200), 21.5f32);
    let server = AsyncServer::bind("127.0.0.1:0", db).await?;
    let addr = server.local_addr().to_string();
    tokio::spawn(server.run(iec60870::station::RefuseCommands));
    Ok(addr)
}
