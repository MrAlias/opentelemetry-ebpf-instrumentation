// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

mod scoring;

use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;
use std::{env, thread};

const READ_TIMEOUT: Duration = Duration::from_secs(5);

fn main() -> io::Result<()> {
    let port = env::var("PORT").unwrap_or_else(|_| "18088".to_string());
    let listener = TcpListener::bind(format!("0.0.0.0:{port}"))?;
    println!("Rust fraud service listening on {port}");

    for stream in listener.incoming().flatten() {
        thread::spawn(move || {
            if let Err(error) = serve(stream) {
                eprintln!("request failed: {error}");
            }
        });
    }
    Ok(())
}

fn serve(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    let mut lines = BufReader::new(&stream).lines();
    let request = lines.next().transpose()?.unwrap_or_default();
    for header in lines {
        if header?.is_empty() {
            break;
        }
    }

    let (status, body) = respond(&request);
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())
}

fn respond(request: &str) -> (&'static str, String) {
    let target = request.split(' ').nth(1).unwrap_or_default();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match path {
        "/healthz" => ("204 No Content", String::new()),
        "/score" => score(query),
        _ => ("404 Not Found", String::new()),
    }
}

fn score(query: &str) -> (&'static str, String) {
    let method = query_value(query, "payment_method");
    let total = query_value(query, "total_cents").and_then(|value| value.parse().ok());
    let (Some(method), Some(total)) = (method, total) else {
        return ("400 Bad Request", String::new());
    };
    let risk = scoring::risk_score(method, total);
    ("200 OK", format!("{{\"risk\":{risk}}}"))
}

fn query_value<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|part| part.split_once('='))
        .find_map(|(key, value)| (key == name).then_some(value))
}
