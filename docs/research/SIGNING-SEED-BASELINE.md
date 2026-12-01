# Initial signing CA targets

Six CA DER fingerprints recomputed from local originals on 2026-12-01. No user document, leaf certificate, serial or private identity is included. These are research targets, not inventory, trust anchors, approved redistribution or publication. The static site exposes only target metadata in pkg/sources/signing-seed-targets.json. The two Rapid CA objects were extracted from a local CMS signature; independent official source byte comparison still required.

| Target | Acquisition lead / observation |
|---|---|
| NRCAC ROOTCA | Public technical PEM sample; independent official root distribution byte comparison required |
| SHECA SM2 | User-supplied bytes from http://ldap2.sheca.com/root/shecasm2sub.der |
| UCA Rapid Root | Embedded CA; http://ldap2.sheca.com/root/ucarapidroot.der is an acquisition lead, not an observed download |
| SHECA Rapid | Embedded CA; http://ldap2.sheca.com/root/shecarapid.der is an acquisition lead, not an observed download |
| UCA Root G2 | User-supplied bytes from http://ldap2.sheca.com/root/ucag2root.der |
| SHECA G2 | User-supplied bytes from http://ldap2.sheca.com/cag2.cer |

Compare source bytes using SHA-256, confirm permitted redistribution, preserve original transport as HTTP where applicable, then import using an explicitly migrated provenance schema. Never substitute a fabricated HTTPS source. Prior local sample experiments reported issuer signature matches; this commit does not independently validate path signatures, authorization, revocation or trusted time. UI grouping is illustrative, not a verified graph. Source metadata is not granted trust. Store exact original DER in ordinary Git only after source/publication requirements are satisfied.
