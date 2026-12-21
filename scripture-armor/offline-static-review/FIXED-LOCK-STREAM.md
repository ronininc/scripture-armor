# Fixed npm package-lock distribution declaration stream (private opt-in)

`reviewFrozenLockStream` accepts only the exact leaf `package-lock.json` in the
private owner-frozen directory. It checks only the existing v2/v3 rule for a
literal HTTP distribution URL in a valid installed package declaration. It
checks the exact matching root name/version and same nested/scoped path rules.
Workspace paths require a matching declaration, direct installed link and
workspace package entry as in the legacy check. These relations are independent
of member order. URL parsing never opens a socket. This does not validate the
entire lockfile, inspect package contents or retrieve dependencies.

The chosen streaming profile rejects duplicate keys, non-UTF-8 or non-JSON, and
caps depth at 64, normal object keys at 128 per object (256 code units each),
package keys at 4096 (2048 code units each), workspace string entries at 4096,
tokens at 16384 code units, and the compact join state at 1048576 retained
budget units. The join keeps only relevant scalar fields and package record
presence. Values that are irrelevant to the legacy rule are not retained.
Whitespace and incremental arrays have no total file cap. Limit violations and
unsupported root declarations return `npm_lock_not_scanned`, never a clean
verdict. The worker still reads all bytes to EOF and verifies count/digest
against the enclosing immutable-FD wrapper.

The fixed private receipt contains byte count, EOF and SHA-256 plus only the
existing fixed rule at the document anchor (line 1), if found. No path, URL,
package name or input text is emitted. Not integrated with legacy review,
publication or report export. All actual reading in the worker is from the
fixed pipe; the preceding version retains its defaults unmodified.
