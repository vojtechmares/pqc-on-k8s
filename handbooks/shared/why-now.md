## Why now

On 2 December 2026 the US Office of the National Cyber Director, the NSA and CISA published a
[joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities):
American "SI companies have disclosed discoveries that impact the security of some cryptography
currently in use". The current assessment is that these advances "do not present an immediate and
widespread threat", and industry and government should "work together to expeditiously upgrade our
digital infrastructure". Anthropic and OpenAI
[followed](https://www.anthropic.com/news/joint-statement-cryptography): the findings do not affect
NIST's post-quantum standards, and both are bringing the migration of their own systems forward to
the first half of 2027. Nine companies, from Amazon to Oracle,
[back the call](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography) to move to
the NIST post-quantum standards as soon as possible.

The statements name no affected algorithms, and the CISA statement has no checklist or deadline, so
this handbook rests on the stable, public parts: the NIST standards, an inventory of your keys and
hybrid key exchange.

## Key exchange first

Traffic recorded today can be decrypted later if its key exchange is broken, so data that must stay
confidential for years needs a hybrid key exchange now. `X25519MLKEM768` runs the classical X25519
and the post-quantum ML-KEM-768 (FIPS 203) side by side, and the connection stays secure if either
holds. It needs TLS 1.3. Certificate signatures only authenticate a connection while it is set up,
so a later break cannot be used against traffic that was already protected. Better certificate
keys, such as ECDSA P-384, are hygiene and preparation, not a post-quantum fix.
