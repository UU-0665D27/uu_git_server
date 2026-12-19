pub mod create_bare_repo;
pub mod default_branch;
pub mod fork;
pub mod pull_merge;
pub mod transfer;
use bytes::Bytes;
#[must_use]
pub fn pkt_line_err(msg: &str) -> Bytes {
    let payload = format!("ERR {msg}\n");
    let len = payload.len() + 4; // +4 за сам префикс длины
    Bytes::from(format!("{len:04x}{payload}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkt_line_err_frames_payload_with_length() {
        let line = pkt_line_err("Repository not found");
        let text = std::str::from_utf8(&line).unwrap();
        // payload "ERR Repository not found\n" = 25 bytes, prefix 4 -> 29 = 0x1d
        assert_eq!(text, "001dERR Repository not found\n");
    }
}
