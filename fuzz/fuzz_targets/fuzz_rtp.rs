#![no_main]
use libfuzzer_sys::fuzz_target;
use shairplay::raop::buffer::RaopBuffer;

fuzz_target!(|data: &[u8]| {
    if data.len() < 12 {
        return;
    }
    let (key, iv) = derive_key_iv(data);

    // AP1/ALAC path with AES state configured.
    let Some(mut alac_buf) =
        RaopBuffer::new("96 352", "96 352 0 16 40 10 14 2 255 0 0 44100", &key, &iv)
    else {
        return;
    };
    fuzz_buffer(&mut alac_buf, data);

    // Raw PCM path used by some senders/paths.
    let Some(mut pcm_buf) = RaopBuffer::new_unencrypted("96 L16/44100/2", "") else {
        return;
    };
    fuzz_buffer(&mut pcm_buf, data);
});

fn derive_key_iv(data: &[u8]) -> ([u8; 16], [u8; 16]) {
    let mut key = [0u8; 16];
    let mut iv = [0u8; 16];

    if data.is_empty() {
        for (i, dst) in key.iter_mut().enumerate() {
            *dst = (i as u8).wrapping_mul(17);
        }
        for (i, dst) in iv.iter_mut().enumerate() {
            *dst = (i as u8).wrapping_mul(31);
        }
        return (key, iv);
    }

    for (i, dst) in key.iter_mut().enumerate() {
        *dst = data[i % data.len()] ^ ((i as u8).wrapping_mul(17));
    }
    for (i, dst) in iv.iter_mut().enumerate() {
        *dst = data[(i + 16) % data.len()] ^ ((i as u8).wrapping_mul(31));
    }

    (key, iv)
}

fn fuzz_buffer(buf: &mut RaopBuffer, data: &[u8]) {
    let mut next = data.to_vec();
    if next.len() >= 4 {
        let seq = u16::from_be_bytes([next[2], next[3]]).wrapping_add(1);
        next[2..4].copy_from_slice(&seq.to_be_bytes());
    }

    for use_seqnum in [true, false] {
        let r1 = buf.queue(data, use_seqnum);
        debug_assert!((-1..=1).contains(&r1));
        let r2 = buf.queue(&next, use_seqnum);
        debug_assert!((-1..=1).contains(&r2));

        for no_resend in [false, true] {
            if let Some(frame) = buf.dequeue(no_resend) {
                for sample in frame {
                    debug_assert!(sample.is_finite());
                }
            }
        }
    }
}
