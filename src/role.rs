use core::fmt;

/// Which end of a connection a station is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The controlling station (master). On 104 the TCP client, which starts and stops data
    /// transfer; on a balanced 101 link it sends DIR = 1.
    Controlling,
    /// The controlled station (outstation). On 104 the TCP server; on a balanced 101 link it
    /// sends DIR = 0.
    Controlled,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Role::Controlling => "controlling",
            Role::Controlled => "controlled",
        })
    }
}
