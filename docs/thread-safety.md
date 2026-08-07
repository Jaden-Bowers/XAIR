# Ownership and thread safety

This document is normative for the public XA IR objects introduced through
Phase 1.

- A frozen `xair_module`, frozen `xair_cfg`, or compiled `xair_sym_program` is
  immutable and may be shared by any number of threads.
- `xair_builder`, `xair_cfg_builder`, binary loader result construction, and
  mutable execution state are single-owner. They must not be mutated by two
  threads at once.
- `xair_sym_context` and every state created from it are thread-confined.
  Parallel exploration creates isolated contexts and states; only the terminal
  callback is serialized.
- `xair_cancel_token` (and its compatibility alias
  `xair_sym_cancel_token`) is thread-safe. Request, reset, and observation use
  the platform atomic layer.
- The internal mutex, condition-variable, thread, atomic-boolean, and once-only
  wrappers use Windows synchronization and interlocked operations on MSVC and
  C11 primitives on compatible GCC/Clang systems.
- Zydis decoder instances are initialized with once-only execution. Concurrent
  first use is supported and covered by a stress test.

Destroying an object while another thread reads or uses it is never safe. A
caller must join workers or otherwise establish that no references remain.
