# Diagnostics, budgets, and completion

`xair_diagnostic` records a status, pipeline stage, address, instruction,
block, operation, and owned message buffer. Extended loader, lifting, CFG, and
symbolic entry points accept a diagnostic and return structured detail without
printing from library code. Legacy entry points remain source compatible.

`xair_analysis_options` supplies common byte, object-count, IR-value, memory,
wall-time, cancellation, and progress controls. A zero field means that the
specific common limit is disabled; subsystem defaults such as CFG block caps
still apply. `max_wall_time` is measured in milliseconds.

`xair_analysis_result.state` is always one of `complete`, `partial`, `limited`,
`canceled`, or `failed`. Reaching a configured budget yields
`XAIR_ERR_RESOURCE_LIMIT`; observing cancellation yields `XAIR_ERR_CANCELED`.
Neither is reported as indistinguishable success. An explicitly unsupported
instruction produces a partial lift plus an unsupported-instruction
diagnostic. Solver timeout and unknown are distinct symbolic statuses.

Progress callbacks execute synchronously on the analysis worker. They must be
fast, must not re-enter the mutable object reporting progress, and may request
cancellation through the shared token.
