//! Evaluate one configured simulator policy against its initial image.
use super::{Config, Mode, Options, runtime};
use iec60870::prelude::*;
use serde_json::json;
use std::io::{self, Write};

fn input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(super) fn run(o: &Options, args: &[String], config: &Config, json_output: bool, out: &mut impl Write) -> io::Result<bool> {
    let [address, kind, value] = args else { return Err(input("--preview requires IOA KIND VALUE")) };
    let ioa = address.parse::<u32>().ok().filter(|a| *a <= 0xff_ffff).ok_or_else(|| input("preview IOA must be in 0..16777215"))?;
    let command = crate::client::parse_command(kind, value)?;
    let ca = o.ca.unwrap_or(1);
    let station = config.station.iter().find(|s| *s.ca.get_ref() == ca);
    let policy = station.and_then(|s| s.command.iter().find(|c| *c.ioa.get_ref() == ioa));
    let direct = o.direct || matches!(command, Command::Bitstring(_));
    let mode = if direct { "direct" } else { "sbo" };
    let reason = match policy {
        None if station.is_none() => Some("unknown station"),
        None => Some("unknown command point"),
        Some(c) if command.kind() != c.kind.into() => Some("command kind mismatch"),
        Some(c) if matches!((direct, c.effective_mode()), (true, Mode::Sbo) | (false, Mode::Direct)) => Some("mode refused"),
        Some(c) if !c.accept.unwrap_or(true) => Some("policy refused"),
        _ => None,
    };
    let mut feedback = None;
    if reason.is_none()
        && let (Some(s), Some(c)) = (station, policy)
        && let Some(status) = &c.status
        && let Some(p) = s.point.iter().find(|p| p.ioa.get_ref() == status.get_ref())
    {
        let before = runtime::initial(p.kind, p.value.get_ref())?;
        if let Some(after) = runtime::feedback_value(command, Some(before), c.step_range.as_ref().map(|r| *r.get_ref())) {
            feedback = Some((*status.get_ref(), before, after));
        }
    }
    let decision = if reason.is_none() { "accepted" } else { "refused" };
    if json_output {
        let status =
            feedback.map(|(ioa, before, after)| json!({"ioa":ioa,"before":crate::render::value_json(before),"after":crate::render::value_json(after)}));
        writeln!(
            out,
            "{}",
            json!({"kind":"command_preview","ca":ca,"ioa":ioa,"command_kind":kind,"command":command.to_string(),"mode":mode,"decision":decision,"reason":reason,"feedback":status})
        )?;
    } else {
        write!(out, "Preview CA {ca} IOA {ioa} {command} ({mode}): {decision}")?;
        if let Some(why) = reason {
            write!(out, " ({why})")?;
        }
        if let Some((status, before, after)) = feedback {
            write!(out, ", status IOA {status}: {before} → {after}")?;
        }
        writeln!(out)?;
    }
    Ok(true)
}
