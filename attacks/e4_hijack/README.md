# E4 — Data connection hijacking (optional, not yet designed)

Design root: the PASV listener accepts whatever connects to it first;
there is no token or check binding the data connection to the control
session that requested it.

## To design before implementing

- how the attacker (A2, on-path) wins the race against the legitimate
  client to connect to the PASV port first
- how to measure the race window reliably inside Docker (timing is
  host-dependent)
- success criterion: attacker's connection receives the LIST/RETR
  payload intended for the legitimate client

Left out of the MVP per spec section 7 (I4 is a design sketch only
for now). Revisit if time remains after E1-E3 and I1-I3 are solid.
