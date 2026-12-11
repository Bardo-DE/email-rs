# email-rs

What an email client needs after the parse. [mail-parser](https://crates.io/crates/mail-parser)
turns a message into its parts; these crates tell you what to do with them.

| Crate | What it does |
|---|---|
| [`email-headers`](crates/email-headers) | What a message's headers mean: whether the sender checked out, how to unsubscribe, whether a read receipt is asked for. |
| [`email-crypto`](crates/email-crypto) | Encrypted and signed email, in OpenPGP and S/MIME. |
| [`email-sanitize`](crates/email-sanitize) | Email HTML made safe to show. |
| [`email-quote`](crates/email-quote) | Where the quoted part of a reply begins. |
| [`bimi`](crates/bimi) | Whether a message may show its sender's logo. |

None of them touch the network, the disk or the clock, and all of them are built to read mail
from strangers.

## License

MIT or Apache-2.0, at your option.
