#![no_main]
use libfuzzer_sys::fuzz_target;
use shairplay::proto::sdp::Sdp;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let parsed = Sdp::parse(s);
        let baseline = summary(&parsed);

        let with_trailing_newline = format!("{s}\n");
        assert_eq!(baseline, summary(&Sdp::parse(&with_trailing_newline)));

        if !s.contains('\r') {
            let crlf = s.replace('\n', "\r\n");
            assert_eq!(baseline, summary(&Sdp::parse(&crlf)));
        }
    } else {
        let lossy = String::from_utf8_lossy(data);
        let _ = Sdp::parse(&lossy);
    }
});

fn summary(sdp: &Sdp) -> [Option<String>; 8] {
    [
        sdp.version().map(str::to_owned),
        sdp.connection().map(str::to_owned),
        sdp.rtpmap().map(str::to_owned),
        sdp.fmtp().map(str::to_owned),
        sdp.rsaaeskey().map(str::to_owned),
        sdp.fpaeskey().map(str::to_owned),
        sdp.aesiv().map(str::to_owned),
        sdp.min_latency().map(str::to_owned),
    ]
}
