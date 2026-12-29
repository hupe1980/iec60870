# Security policy

## Report a vulnerability

Report privately through [GitHub security advisories](https://github.com/hupe1980/iec60870/security/advisories/new). Do not open a public issue.

Include the version, the enabled features, the station role and the octets or steps that trigger the problem. Confirmed problems are fixed in a new release and described in an advisory.

## Supported versions

Before 1.0, only the latest minor release gets fixes.

## What the crate defends

IEC 60870-5-101 and -104 have no authentication of their own: whoever reaches the port can send commands. Restrict the network and use [mutual TLS](https://hupe1980.github.io/iec60870/docs/tls/).

In scope, whatever a peer sends:

- a panic, unbounded memory or a hang in the codec, the links, the stations or the runners;
- one peer stopping a server from serving the others, below its connection limits;
- a command that reaches the handler without the required select, a command sent after it was reported as failed, or one reported as done that the outstation did not confirm;
- a TLS connection accepted from a peer the trust anchors or revocation lists do not permit.

Out of scope: IEC 62351-5 application authentication, which the crate does not implement; network floods; and a command from a peer your `CommandHandler` accepts.
