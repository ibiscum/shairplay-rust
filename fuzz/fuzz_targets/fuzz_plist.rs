#![no_main]
use libfuzzer_sys::fuzz_target;
use plist::Value;

const MAX_ASCII_PLIST_NESTING: usize = 512;

// Fuzz the REAL attacker-facing plist path. The server parses RTSP request bodies
// with `plist::from_bytes::<plist::Value>` and then walks the result with these
// accessors (see raop::handlers_ap2::handle_setup and friends). Mirror that here so
// any panic in parse-or-traverse on malformed peer input is caught.
fuzz_target!(|data: &[u8]| {
    if exceeds_ascii_plist_nesting(data) {
        return;
    }
    if let Ok(val) = plist::from_bytes::<Value>(data) {
        walk(&val);
    }
});

fn exceeds_ascii_plist_nesting(data: &[u8]) -> bool {
    let mut depth = 0usize;
    for &byte in data {
        match byte {
            b'(' | b'{' => {
                depth += 1;
                if depth > MAX_ASCII_PLIST_NESTING {
                    return true;
                }
            }
            b')' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

fn walk(val: &Value) {
    let mut stack = vec![val];
    while let Some(current) = stack.pop() {
        let _ = current.as_boolean();
        let _ = current.as_unsigned_integer();
        let _ = current.as_signed_integer();
        let _ = current.as_real();
        let _ = current.as_string();
        let _ = current.as_data();
        if let Some(arr) = current.as_array() {
            stack.extend(arr.iter());
        }
        if let Some(dict) = current.as_dictionary() {
            stack.extend(dict.values());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_ASCII_PLIST_NESTING, exceeds_ascii_plist_nesting};

    #[test]
    fn allows_reasonable_nesting() {
        let payload = vec![b'('; MAX_ASCII_PLIST_NESTING];
        assert!(!exceeds_ascii_plist_nesting(&payload));
    }

    #[test]
    fn rejects_excessive_nesting() {
        let payload = vec![b'('; MAX_ASCII_PLIST_NESTING + 1];
        assert!(exceeds_ascii_plist_nesting(&payload));
    }
}
