//! OS-agnostic raw L3 packet injection contract and error definitions.

/// Standard IP address enum for IPv4/IPv6 dispatch.
use std::net::IpAddr;

/// Typed error enum for raw socket setup and transmission failures.
#[derive(Debug, thiserror::Error)]
pub enum RawSendError
{
    /// Underlying OS socket, `setsockopt`, or `sendto` system call failed.
    #[error("Raw socket I/O failed: {0}")]
    SocketIo(#[from] std::io::Error),

    /// Outgoing interface name contained an interior NUL byte and could not be passed to `SO_BINDTODEVICE`.
    #[error("Invalid outgoing interface name: {0}")]
    InvalidInterfaceName(String),

    /// Destination address family was neither IPv4 nor IPv6.
    #[error("Unsupported destination address family")]
    UnsupportedAddressFamily,
}

/// Trait abstracting raw L3 packet injection so Lua bindings and desync logic can be tested without `CAP_NET_RAW`.
pub trait PacketSender
{
    /// Sends a single raw IPv4 or IPv6 packet toward `dst` with firewall mark `fwmark` and optional `ifout`.
    fn send(
        &mut self,
        dst: IpAddr,
        fwmark: u32,
        ifout: Option<&str>,
        packet: &[u8],
    ) -> Result<(), RawSendError>;

    /// Sends `packet` `repeats` consecutive times with identical routing metadata.
    fn send_repeat(
        &mut self,
        repeats: usize,
        dst: IpAddr,
        fwmark: u32,
        ifout: Option<&str>,
        packet: &[u8],
    ) -> Result<(), RawSendError>
    {
        for _ in 0..repeats
        {
            self.send(dst, fwmark, ifout, packet)?;
        }
        Ok(())
    }
}
