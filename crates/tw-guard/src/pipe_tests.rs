// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

use std::io::ErrorKind;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use serde_json::json;

use super::*;

fn lines(text: impl Read + Send + 'static) -> Vec<Line> {
    let (give, take) = channel();
    read(text, move |line| give.send(line).is_ok()).unwrap();
    take.iter().collect()
}

#[test]
fn each_line_is_a_message_or_broken_and_then_comes_the_end() {
    let found = lines(&b"{\"a\":1}\nhello\n[2]"[..]);
    let expected = [
        Line::Message(json!({"a": 1})),
        Line::Broken,
        Line::Message(json!([2])),
        Line::End,
    ];
    assert_eq!(found, expected);
}

#[test]
fn a_line_without_an_end_ends_the_session() {
    assert_eq!(lines(std::io::repeat(b'x')), [Line::End]);
}

#[test]
fn a_reader_stops_when_nobody_listens() {
    let (give, take) = channel();
    read(std::io::repeat(b'\n'), move |line| give.send(line).is_ok()).unwrap();
    assert_eq!(take.recv(), Ok(Line::Broken));
}

/// A side that never reads.
struct Stuck;

impl Write for Stuck {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        std::thread::sleep(Duration::from_secs(600));
        Ok(0)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_side_that_does_not_read_never_stops_the_guard() {
    let writer = Writer::new(Stuck).unwrap();
    let start = Instant::now();
    let sent = (0..=MAX_WAIT + 1)
        .take_while(|_| writer.send(json!(1)))
        .count();
    assert!(sent <= MAX_WAIT + 1 && start.elapsed() < Duration::from_secs(60));
    assert!(!writer.is_done());
}

/// A side that is gone.
struct Gone;

impl Write for Gone {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_side_that_is_gone_is_noticed_and_nothing_goes_out_after_the_close() {
    let mut writer = Writer::new(Gone).unwrap();
    while writer.send(json!(1)) {}
    writer.close();
    assert!(!writer.send(json!(1)));
    while !writer.is_done() {
        std::thread::yield_now();
    }
}
