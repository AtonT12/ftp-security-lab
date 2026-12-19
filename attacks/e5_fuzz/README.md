# E5 — Parser / state-machine fuzzing (optional, not yet designed)

Goal: distinguish "protocol is fine, this implementation has a bug"
from "the protocol itself has no answer for this input" -- e.g. RFC
959 doesn't bound command line length or specify behavior for
malformed PORT arguments beyond "appropriate error reply."

## To design before implementing

- an input corpus: overlong lines, missing CRLF, embedded NUL bytes,
  out-of-range PORT octets, commands sent out of state order
- whether to use a real fuzzer (e.g. boofuzz) or a small custom
  mutator -- custom is probably enough for the MVP's command set
- how to classify each crash/hang: protocol-level ambiguity vs.
  implementation bug (this distinction is the point of the
  experiment, not just finding crashes)

Left out of the MVP per spec section 7. The baseline server already
has basic guards (NFR-4: max command line length) precisely so this
experiment has something non-trivial to test against.
