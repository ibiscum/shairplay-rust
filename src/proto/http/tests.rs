use super::*;

fn parse_fragmented(wire: &[u8]) -> HttpRequest {
    let mut request = HttpRequest::new();
    for byte in wire {
        request.add_data(std::slice::from_ref(byte)).unwrap();
    }
    assert!(request.is_complete());
    request
}

#[test]
fn translates_only_the_request_line_version() {
    for protocol in ["HTTP/1.0", "HTTP/1.1", "RTSP/1.0"] {
        for newline in ["\r\n", "\n"] {
            let wire = format!(
                "{newline}POST /RTSP/1.0 {protocol}{newline}X-Version: RTSP/1.0{newline}Content-Length: 8{newline}{newline}RTSP/1.0"
            );
            let request = parse_fragmented(wire.as_bytes());
            assert_eq!(request.url(), Some("/RTSP/1.0"));
            assert_eq!(request.header("x-version"), Some("RTSP/1.0"));
            assert_eq!(request.data(), Some(b"RTSP/1.0".as_slice()));
        }
    }
    for protocol in ["RTSP/1.1", "RTSP/2.0", "HTTP/2.0", "R", "RTSP/1.00"] {
        let wire = format!("GET /RTSP/1.0 {protocol}\r\nX: RTSP/1.0\r\n\r\n");
        assert!(HttpRequest::new().add_data(wire.as_bytes()).is_err());
    }
}

#[test]
fn rejects_ambiguous_body_framing_and_latches_failure() {
    for headers in [
        "Content-Length: nope",
        "Content-Length:",
        "Content-Length: +1",
        "Content-Length: -1",
        "Content-Length: 1 0",
        "Content-Length: 1, 1",
        "Content-Length: 999999999999999999999999999999999999999",
        "Content-Length: 1\r\ncOnTeNt-LeNgTh: 1",
        "Content-Length: 1\r\nContent-Length: 2",
        "Transfer-Encoding: chunked",
        "Transfer-Encoding: identity\r\nContent-Length: 1",
        "Content-Type: a\r\nCONTENT-TYPE: b",
    ] {
        let wire = format!("POST /test RTSP/1.0\r\n{headers}\r\n\r\nx");
        for split in 0..=wire.len() {
            let mut request = HttpRequest::new();
            let first = request.add_data(&wire.as_bytes()[..split]);
            assert!(
                first.is_err() || request.add_data(&wire.as_bytes()[split..]).is_err(),
                "{headers}, split {split}"
            );
            let retained = request.buffer.len();
            assert!(request.add_data(b"OPTIONS * RTSP/1.0\r\n\r\n").is_err());
            assert_eq!(request.buffer.len(), retained);
            assert!(!request.is_complete());
            assert!(request.data().is_none());
        }
    }
}

#[test]
fn policy_runs_once_before_coalesced_body_allocation() {
    let mut wire = b"POST /small RTSP/1.0\r\nContent-Length: 1048576\r\n\r\n".to_vec();
    wire.resize(wire.len() + 1024 * 1024, 0x55);
    let mut request = HttpRequest::new();
    let result = request.add_data_with_body_limit(&wire, |headers| {
        assert!(headers.headers_complete());
        assert_eq!(headers.buffer.len(), 0);
        assert!(headers.data().is_none());
        Ok(33)
    });
    assert!(result.is_err());
    assert_eq!(request.buffer.len(), 0);
    assert!(request.buffer.capacity() <= MAX_HEADER_BYTES);

    let mut request = HttpRequest::new();
    request
        .add_data_with_body_limit(
            b"POST /small RTSP/1.0\r\nContent-Length: 3\r\n\r\na",
            |_| Ok(3),
        )
        .unwrap();
    request
        .add_data_with_body_limit(b"bc", |_| panic!("policy must not run twice"))
        .unwrap();
    assert_eq!(request.data(), Some(b"abc".as_slice()));
}

#[test]
fn policy_can_require_length_without_breaking_bodyless_requests() {
    let wire = b"OPTIONS * RTSP/1.0\r\n\r\n";
    assert!(parse_fragmented(wire).data().is_none());
    let mut request = HttpRequest::new();
    let result = request.add_data_with_body_limit(wire, |headers| {
        headers
            .header("content-length")
            .ok_or_else(|| ProtocolError::InvalidRtsp("length required".into()))?;
        Ok(33)
    });
    assert!(result.is_err());
    assert!(!request.is_complete());
}

#[test]
fn policy_failure_latches_and_blocks_followup_data() {
    let mut request = HttpRequest::new();
    let first = request.add_data_with_body_limit(b"OPTIONS * RTSP/1.0\r\n\r\n", |_| {
        Err(ProtocolError::InvalidRtsp("policy denied".into()))
    });
    assert!(first.is_err());
    assert!(!request.is_complete());
    assert!(request.data().is_none());
    assert_eq!(request.take_leftover().len(), 0);

    // The parser must stay latched in failure state and reject new input.
    let second = request.add_data_with_body_limit(b"OPTIONS * RTSP/1.0\r\n\r\n", |_| {
        panic!("policy callback must not run after failure latch")
    });
    assert!(second.is_err());
    assert!(!request.is_complete());
    assert!(request.data().is_none());
}

#[test]
fn preserves_pipelined_bytes_and_takes_them_once() {
    let next = b"OPTIONS * RTSP/1.0\r\n\r\n";
    let mut wire = b"POST /small RTSP/1.0\r\nContent-Length: 3\r\n\r\nabc".to_vec();
    wire.extend_from_slice(next);
    let mut request = HttpRequest::new();
    request.add_data_with_body_limit(&wire, |_| Ok(3)).unwrap();
    assert_eq!(request.data(), Some(b"abc".as_slice()));
    assert_eq!(request.take_leftover(), next);
    assert_eq!(request.take_leftover().len(), 0);
}

#[test]
fn bytes_after_completion_are_retained_as_leftover() {
    let mut request = HttpRequest::new();
    request
        .add_data_with_body_limit(
            b"POST /small RTSP/1.0\r\nContent-Length: 1\r\n\r\na",
            |_| Ok(1),
        )
        .unwrap();
    assert!(request.is_complete());
    assert_eq!(request.data(), Some(b"a".as_slice()));

    request.add_data(b"OPTIONS * RTSP/1.0\r\n\r\n").unwrap();
    assert_eq!(request.take_leftover(), b"OPTIONS * RTSP/1.0\r\n\r\n");
    assert_eq!(request.take_leftover().len(), 0);
}

#[test]
fn zero_length_body_completes_immediately_and_preserves_pipeline_bytes() {
    let mut request = HttpRequest::new();
    request
        .add_data_with_body_limit(
            b"POST /small RTSP/1.0\r\nContent-Length: 0\r\n\r\nOPTIONS * RTSP/1.0\r\n\r\n",
            |_| Ok(0),
        )
        .unwrap();
    assert!(request.headers_complete());
    assert!(request.is_complete());
    assert!(request.data().is_none());
    assert_eq!(request.take_leftover(), b"OPTIONS * RTSP/1.0\r\n\r\n");
}

#[test]
fn header_limits_exclude_coalesced_bodies_and_include_terminators() {
    let prefix = b"GET / RTSP/1.0\r\nX: ";
    for extra in [0, 1] {
        let mut wire = prefix.to_vec();
        wire.resize(MAX_HEADER_BYTES - 4 + extra, 0x55);
        wire.extend_from_slice(b"\r\n\r\n");
        let mut request = HttpRequest::new();
        assert_eq!(request.add_data(&wire).is_ok(), extra == 0);
        assert!(request.buffer.len() <= MAX_HEADER_BYTES);
    }
    let size = MAX_HEADER_BYTES + 1;
    let mut wire = format!("POST /large RTSP/1.0\r\nContent-Length: {size}\r\n\r\n").into_bytes();
    wire.resize(wire.len() + size, 0x55);
    let mut request = HttpRequest::new();
    request.add_data(&wire).unwrap();
    assert_eq!(request.data().unwrap().len(), size);
}

#[test]
fn global_body_and_header_count_limits_cannot_be_widened() {
    for size in [MAX_BODY_BYTES, MAX_BODY_BYTES + 1] {
        let wire = format!("POST /large RTSP/1.0\r\nContent-Length: {size}\r\n\r\n");
        let mut request = HttpRequest::new();
        assert_eq!(
            request
                .add_data_with_body_limit(wire.as_bytes(), |_| Ok(usize::MAX))
                .is_ok(),
            size == MAX_BODY_BYTES
        );
        assert!(!request.is_complete());
    }
    for count in [MAX_HEADER_COUNT, MAX_HEADER_COUNT + 1] {
        let wire = format!("GET / RTSP/1.0\r\n{}\r\n", "X: x\r\n".repeat(count));
        assert_eq!(
            HttpRequest::new().add_data(wire.as_bytes()).is_ok(),
            count == MAX_HEADER_COUNT
        );
    }
    let request = parse_fragmented(b"POST / RTSP/1.0\r\nContent-Length: \t003 \t\r\n\r\nabc");
    assert_eq!(request.data(), Some(b"abc".as_slice()));
}

#[test]
fn policy_runs_only_after_headers_are_complete() {
    let mut request = HttpRequest::new();
    let mut policy_calls = 0usize;

    request
        .add_data_with_body_limit(b"POST /small RTSP/1.0\r\nContent-Length: 3\r\n", |_| {
            policy_calls += 1;
            Ok(3)
        })
        .unwrap();
    assert_eq!(policy_calls, 0, "policy ran before header terminator");
    assert!(!request.headers_complete());

    request
        .add_data_with_body_limit(b"\r\nab", |_| {
            policy_calls += 1;
            Ok(3)
        })
        .unwrap();
    assert_eq!(policy_calls, 1, "policy should run exactly once");
    assert!(request.headers_complete());
    assert!(!request.is_complete());

    request
        .add_data_with_body_limit(b"c", |_| {
            policy_calls += 1;
            Ok(3)
        })
        .unwrap();
    assert_eq!(policy_calls, 1, "policy must not run again after headers");
    assert!(request.is_complete());
    assert_eq!(request.data(), Some(b"abc".as_slice()));
}

#[test]
fn response_finish_includes_body_length_only_for_non_empty_bodies() {
    let mut with_body = HttpResponse::new("RTSP/1.0", 200, "OK");
    with_body.add_header("CSeq", "1");
    with_body.finish(Some(b"abc"));
    let with_body = String::from_utf8(with_body.get_data().to_vec()).unwrap();
    assert!(with_body.contains("Content-Length: 3\r\n\r\nabc"));

    let mut empty_body = HttpResponse::new("RTSP/1.0", 200, "OK");
    empty_body.add_header("CSeq", "1");
    empty_body.finish(Some(b""));
    let empty_body = String::from_utf8(empty_body.get_data().to_vec()).unwrap();
    assert!(!empty_body.contains("Content-Length:"));
    assert!(empty_body.ends_with("\r\n\r\n"));

    let mut absent_body = HttpResponse::new("RTSP/1.0", 200, "OK");
    absent_body.add_header("CSeq", "1");
    absent_body.finish(None);
    let absent_body = String::from_utf8(absent_body.get_data().to_vec()).unwrap();
    assert_eq!(empty_body, absent_body);
}
