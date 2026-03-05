use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD, URL_SAFE};
use base64::Engine;

/// Base64 encode data. If `url_safe` is true, uses URL-safe encoding without padding.
/// Otherwise uses standard encoding with padding.
pub fn b64_encode(data: &[u8], url_safe: bool) -> String {
    if url_safe {
        URL_SAFE_NO_PAD.encode(data)
    } else {
        STANDARD.encode(data)
    }
}

/// Base64 decode a string. If `url_safe` is true, tries URL-safe decoding
/// (both with and without padding). Otherwise uses standard decoding.
pub fn b64_decode(s: &str, url_safe: bool) -> anyhow::Result<Vec<u8>> {
    if url_safe {
        // Try without padding first, then with padding
        URL_SAFE_NO_PAD
            .decode(s)
            .or_else(|_| URL_SAFE.decode(s))
            .map_err(|e| anyhow::anyhow!("base64 URL-safe decode error: {}", e))
    } else {
        STANDARD
            .decode(s)
            .map_err(|e| anyhow::anyhow!("base64 standard decode error: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_standard_roundtrip() {
        let data = b"hello world";
        let encoded = b64_encode(data, false);
        let decoded = b64_decode(&encoded, false).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_url_safe_roundtrip() {
        let data = b"\xff\xfe\xfd\xfc";
        let encoded = b64_encode(data, true);
        let decoded = b64_decode(&encoded, true).unwrap();
        assert_eq!(decoded, data);
        // URL-safe should not contain + or /
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        // No padding
        assert!(!encoded.contains('='));
    }

    #[test]
    fn test_url_safe_with_padding_accepted() {
        let data = b"test";
        let with_padding = URL_SAFE.encode(data);
        let decoded = b64_decode(&with_padding, true).unwrap();
        assert_eq!(decoded, data);
    }
}
