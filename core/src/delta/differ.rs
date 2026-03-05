/// Compute a character-level delta (patch text) between old and new text.
pub fn compute_delta(old_text: &str, new_text: &str) -> String {
    let dmp = dmp::new();
    let patches = dmp.patch_make1(old_text, new_text);
    dmp.patch_to_text(&patches)
}

/// Apply a delta (patch text) to old text, returning the new text.
pub fn apply_delta(old_text: &str, delta: &str) -> anyhow::Result<String> {
    let dmp = dmp::new();
    let patches = dmp
        .patch_from_text(delta.to_string())
        .map_err(|e| anyhow::anyhow!("failed to parse delta patches: {:?}", e))?;
    let (result_chars, results) = dmp
        .patch_apply(&patches, old_text)
        .map_err(|e| anyhow::anyhow!("failed to apply delta patches: {:?}", e))?;
    // Check all patches applied successfully
    if results.iter().any(|&ok| !ok) {
        anyhow::bail!("failed to apply some delta patches");
    }
    Ok(result_chars.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_delta_roundtrip() {
        let old = "hello world";
        let new = "hello brave new world";
        let delta = compute_delta(old, new);
        let result = apply_delta(old, &delta).unwrap();
        assert_eq!(result, new);
    }

    #[test]
    fn test_delta_empty_to_content() {
        let old = "";
        let new = "some content";
        let delta = compute_delta(old, new);
        let result = apply_delta(old, &delta).unwrap();
        assert_eq!(result, new);
    }

    #[test]
    fn test_delta_content_to_empty() {
        let old = "some content";
        let new = "";
        let delta = compute_delta(old, new);
        let result = apply_delta(old, &delta).unwrap();
        assert_eq!(result, new);
    }

    #[test]
    fn test_delta_no_change() {
        let text = "unchanged";
        let delta = compute_delta(text, text);
        let result = apply_delta(text, &delta).unwrap();
        assert_eq!(result, text);
    }

    #[test]
    fn test_delta_unicode() {
        let old = "hello 世界";
        let new = "hello 🌍 世界!";
        let delta = compute_delta(old, new);
        let result = apply_delta(old, &delta).unwrap();
        assert_eq!(result, new);
    }
}
