//! The gateway as `@ws` events: the engine sees each dispatch as it does on the desktop
//! (`phoecord-loader/src/hooks/gateway.rs`), before Rust gets it.

use crate::dispatch::Edit;
use crate::wire::{self, Frame, Reader};
use crate::{Bridge, Invoke};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use phoecord_core::Val;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::io::{Read, Write};

/// What a dropped dispatch becomes, as on the desktop (`hooks/gateway.rs`): a name the client does
/// not know, with the same sequence number, so its session misses none.
const DROPPED_EVENT: &str = "PHOECORD_DROPPED";

/// Arguments longer than this are none of a gateway message: it has six short fields at most.
const MAX_ARGS: usize = 1024;

/// A gateway message whose data is not read yet.
#[derive(Deserialize)]
struct Message<'a> {
    op: i64,
    t: Option<String>,
    #[serde(borrow)]
    s: Option<&'a RawValue>,
    #[serde(borrow)]
    d: Option<&'a RawValue>,
}

#[derive(Serialize)]
struct Dispatch<'a> {
    t: &'a str,
    s: Option<&'a RawValue>,
    op: i64,
    d: &'a Val,
}

impl Dispatch<'_> {
    fn text(t: &str, s: Option<&RawValue>, d: &Val) -> Option<Vec<u8>> {
        serde_json::to_vec(&Dispatch { t, s, op: 0, d }).ok()
    }
}

/// The connection and what happened on it.
pub fn read_args<'a>(bridge: &Bridge, args: &'a [u8]) -> Option<(u32, &'a str)> {
    let (mut id, mut event) = (None, None);
    Reader(args).record(|field, value| {
        if field == bridge.names.id {
            id = Some(value.number_u32()?);
        } else if field == bridge.names.event {
            event = Some(value.str()?);
        } else {
            value.skip()?;
        }
        Some(())
    })?;
    Some((id?, event?))
}

/// An `@ws` event. `None`: pass it.
pub fn on_event(bridge: &Bridge, guest: i64, frame: &Frame<'_>) -> Option<Edit> {
    if frame.args.len() > MAX_ARGS {
        return None;
    }
    let (socket, event) = read_args(bridge, frame.args)?;
    match event {
        // Java says "binary" of what it has inflated, JSON or not.
        "text" | "binary" => {}
        "open" | "close" | "error" => {
            bridge.guests.socket_gone(guest, socket);
            return None;
        }
        _ => return None,
    }
    if frame.body.first() != Some(&b'{') || !bridge.engine.wants_gateway() {
        return None;
    }
    let message: Message<'_> = serde_json::from_slice(frame.body).ok()?;
    // Only the main gateway sends op 0 and a name: on a voice or stream connection op 0 is the
    // client's own IDENTIFY. That is how its connection is known.
    let name = message.t.filter(|_| message.op == 0)?;
    let d: Val = match message.d {
        Some(d) => serde_json::from_str(d.get()).ok()?,
        None => Val::Null,
    };
    let ready = (name == "READY")
        .then(|| d.id_at(&["user", "id"]))
        .flatten();
    let account = bridge.guests.dispatch(guest, socket, frame.args, ready);

    let before = bridge.take_events(guest);
    // Without `s`, as on the desktop: a plugin that copies the payload must not repeat it.
    let mut payload = Val::map();
    payload.set("op", Val::Int(0));
    payload.set("t", Val::Str(name.clone()));
    payload.set("d", d);
    let result = bridge.engine.on_dispatch_as(account, payload);
    let body = if result.drop {
        Dispatch::text(DROPPED_EVENT, message.s, &Val::map())
    } else if result.changed {
        let name = result.payload.str_at(&["t"]).unwrap_or(&name);
        let d = result.payload.get("d").unwrap_or(&Val::Null);
        Dispatch::text(name, message.s, d)
    } else {
        None
    };
    let queued = bridge.engine.chain_queued_as(account, result.sends);
    bridge.lose_frames(queued.frames.len());
    if !result.drop {
        bridge.later.note(guest, &result.payload);
    }
    let after = result.extra.into_iter().chain(queued.locals);
    let after = after.filter_map(|local| {
        bridge.later.note(guest, &local);
        event_of(bridge, frame.args, local)
    });
    Some(Edit {
        before,
        body,
        after: after.collect(),
        held: false,
    })
}

/// A payload a plugin made for the client, as an `@ws` event of the connection `args` are from.
/// `None`: it is not a dispatch, or no longer holds.
pub fn event_of(bridge: &Bridge, args: &[u8], mut payload: Val) -> Option<Vec<u8>> {
    if !bridge.engine.local_goes_out(&mut payload) {
        return None;
    }
    let body = Dispatch::text(payload.str_at(&["t"])?, None, payload.get("d")?)?;
    Frame {
        kind: wire::EVENT,
        module: 0,
        method: bridge.names.ws,
        call_id: 0,
        args,
        body: &body,
    }
    .encode()
}

/// Maximum outbound gateway payload size we inspect (2 MB).
const MAX_SEND_BODY: usize = 2 << 20;

/// An outbound `WebSocket.sendText` or `WebSocket.sendBinary` call from Phoenix Rust to Java.
/// Supports JSON, zlib-compressed JSON/ETF, and raw Erlang Term Format (ETF, 0x83) payloads,
/// whether carried in `frame.body` or in a string field of `frame.args`.
pub fn on_send(
    bridge: &Bridge,
    guest: Option<i64>,
    raw_frame: &[u8],
    binary: bool,
) -> Option<Invoke> {
    if !bridge.engine.wants_gateway() {
        return None;
    }
    let frame = Frame::parse(raw_frame)?;
    if frame.body.len() > MAX_SEND_BODY || frame.args.len() > MAX_SEND_BODY {
        return None;
    }

    // Extract socket id if present in args (optional; plugins like FakeDeafen work either way).
    let mut socket = None;
    let _ = Reader(frame.args).record(|field, value| {
        if field == bridge.names.id {
            socket = value.number_u32();
        } else {
            value.skip()?;
        }
        Some(())
    });
    let _ = (guest, socket);
    let account = None;

    // Layout A: payload is in `frame.body`.
    if !frame.body.is_empty() {
        let rewritten = rewrite_payload(bridge, account, frame.body, binary)?;
        let out = Frame {
            kind: frame.kind,
            module: frame.module,
            method: frame.method,
            call_id: frame.call_id,
            args: frame.args,
            body: &rewritten,
        }
        .encode()?;
        return Some(Invoke::Replace(out));
    }

    // Layout B: `frame.body` is empty and the JSON/ETF payload is a string field inside `frame.args`.
    let mut fields: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut changed = false;
    Reader(frame.args).record(|field, value| {
        let mut probe = value.clone();
        if !changed
            && let Some(s) = probe.str()
            && s.starts_with('{')
            && let Some(rewritten) = rewrite_payload(bridge, account, s.as_bytes(), false)
            && let Ok(new_str) = String::from_utf8(rewritten)
        {
            let mut encoded = Vec::with_capacity(5 + new_str.len());
            encoded.push(6); // wire::STRING
            encoded.extend_from_slice(&(new_str.len() as u32).to_le_bytes());
            encoded.extend_from_slice(new_str.as_bytes());
            fields.push((field, encoded));
            value.skip()?;
            changed = true;
            return Some(());
        }
        fields.push((field, value.raw()?.to_vec()));
        Some(())
    })?;

    if !changed {
        return None;
    }

    // Rebuild the args record with the rewritten string field.
    let mut new_args = Vec::with_capacity(frame.args.len() + 32);
    new_args.push(8); // wire::RECORD
    new_args.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    for (field, raw) in fields {
        new_args.extend_from_slice(&field.to_le_bytes());
        new_args.extend_from_slice(&raw);
    }

    let out = Frame {
        kind: frame.kind,
        module: frame.module,
        method: frame.method,
        call_id: frame.call_id,
        args: &new_args,
        body: frame.body,
    }
    .encode()?;
    Some(Invoke::Replace(out))
}

/// Decodes JSON, zlib-compressed JSON/ETF, or raw ETF, runs `Engine::on_send_as`,
/// and re-encodes in the same wire format when a plugin modified the payload.
fn rewrite_payload(
    bridge: &Bridge,
    account: Option<u64>,
    bytes: &[u8],
    binary: bool,
) -> Option<Vec<u8>> {
    match bytes.first().copied()? {
        b'{' => {
            let mut val: Val = serde_json::from_slice(bytes).ok()?;
            let res = bridge.engine.on_send_as(account, &mut val);
            if !res.changed {
                return None;
            }
            serde_json::to_vec(&val).ok()
        }
        0x83 if binary => {
            let mut val = phoecord_core::etf::decode(bytes).ok()?;
            let res = bridge.engine.on_send_as(account, &mut val);
            if !res.changed {
                return None;
            }
            Some(phoecord_core::etf::encode(&val))
        }
        0x78 if binary => {
            let mut dec = ZlibDecoder::new(bytes);
            let mut inflated = Vec::new();
            dec.by_ref()
                .take((MAX_SEND_BODY + 1) as u64)
                .read_to_end(&mut inflated)
                .ok()?;
            if inflated.len() > MAX_SEND_BODY {
                return None;
            }
            let inner = rewrite_payload(bridge, account, &inflated, true)?;
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(&inner).ok()?;
            enc.finish().ok()
        }
        _ => None,
    }
}
