//! Fake NTP server for the `ntp` probe. It runs inside the probe's sandbox (loopback
//! only), answers every client request with a time in NTP era 1 (after
//! 2036-02-07T06:28:16Z) and starts the client as its child.

use std::net::UdpSocket;
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

/// Seconds between 1900-01-01 (NTP epoch) and 1970-01-01 (Unix epoch).
pub const NTP_UNIX_OFFSET: i64 = 2_208_988_800;

/// First second of NTP era 1 as Unix time: 2036-02-07T06:28:16Z.
pub const ERA1_START: i64 = (1i64 << 32) - NTP_UNIX_OFFSET;

/// NTP 64-bit timestamp (32.32 fixed point, modulo 2^32 seconds) of a Unix time.
pub fn ntp_timestamp(unix_secs: i64, nanos: u32) -> [u8; 8] {
    let secs = (unix_secs + NTP_UNIX_OFFSET).rem_euclid(1 << 32) as u32;
    let frac = ((u64::from(nanos) << 32) / 1_000_000_000) as u32;
    let mut b = [0u8; 8];
    b[..4].copy_from_slice(&secs.to_be_bytes());
    b[4..].copy_from_slice(&frac.to_be_bytes());
    b
}

/// The server's answer to one client packet, or `None` for anything that is not an
/// NTP client request (mode 3, at least 48 bytes).
pub fn reply(request: &[u8], unix_secs: i64, nanos: u32) -> Option<[u8; 48]> {
    if request.len() < 48 {
        return None;
    }
    let mode = request[0] & 0x07;
    let version = (request[0] >> 3) & 0x07;
    if mode != 3 || !(1..=4).contains(&version) {
        return None;
    }
    let mut r = [0u8; 48];
    r[0] = (version << 3) | 4; // leap 0, client's version, mode 4 (server)
    r[1] = 1; // stratum 1
    r[2] = request[2]; // poll
    r[3] = (-20i8) as u8; // precision about 1 microsecond
    r[8..12].copy_from_slice(&[0, 0, 0, 0x10]); // root dispersion 1/4096 s
    r[12..16].copy_from_slice(b"GPS\0");
    let ts = ntp_timestamp(unix_secs, nanos);
    r[16..24].copy_from_slice(&ts); // reference
    r[24..32].copy_from_slice(&request[40..48]); // origin = client's transmit
    r[32..40].copy_from_slice(&ts); // receive
    r[40..48].copy_from_slice(&ts); // transmit
    Some(r)
}

/// What the server saw.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServeReport {
    pub requests: u64,
    pub replies: u64,
}

/// Binds `127.0.0.1:port`, starts `child`, answers requests with `serve_at` (Unix seconds
/// at the start, advancing with real time) until the child exits or `limit` passes, then
/// kills the child if needed. Returns the child's status (`None` when it was killed).
pub fn serve_and_run(
    port: u16,
    serve_at: i64,
    limit: Duration,
    mut child: Command,
) -> std::io::Result<(Option<ExitStatus>, ServeReport)> {
    let sock = UdpSocket::bind(("127.0.0.1", port))?;
    sock.set_read_timeout(Some(Duration::from_millis(100)))?;
    let start = Instant::now();
    let mut proc = child.spawn()?;
    let mut rep = ServeReport::default();
    let mut buf = [0u8; 512];
    loop {
        if let Some(st) = proc.try_wait()? {
            return Ok((Some(st), rep));
        }
        if start.elapsed() >= limit {
            let _ = proc.kill();
            let _ = proc.wait();
            return Ok((None, rep));
        }
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                rep.requests += 1;
                let e = start.elapsed();
                let now = serve_at + e.as_secs() as i64;
                if let Some(r) = reply(&buf[..n], now, e.subsec_nanos()) {
                    if sock.send_to(&r, from).is_ok() {
                        rep.replies += 1;
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn era_one_wraps_the_seconds() {
        assert_eq!(ERA1_START, 2_085_978_496);
        assert_eq!(ntp_timestamp(ERA1_START, 0)[..4], [0, 0, 0, 0]);
        assert_eq!(
            ntp_timestamp(ERA1_START + 600, 0)[..4],
            600u32.to_be_bytes()
        );
        assert_eq!(ntp_timestamp(0, 0)[..4], 2_208_988_800u32.to_be_bytes());
        assert_eq!(
            ntp_timestamp(0, 500_000_000)[4..],
            0x8000_0000u32.to_be_bytes()
        );
    }

    #[test]
    fn replies_only_to_client_requests() {
        let mut req = [0u8; 48];
        req[0] = (4 << 3) | 3;
        req[40..48].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let r = reply(&req, ERA1_START + 10, 0).unwrap();
        assert_eq!(r[0], (4 << 3) | 4);
        assert_eq!(&r[24..32], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&r[40..44], &10u32.to_be_bytes());
        req[0] = (4 << 3) | 4;
        assert!(reply(&req, 0, 0).is_none());
        assert!(reply(&req[..40], 0, 0).is_none());
    }
}
