# Third-party notices

XA IR release builds include or link the following source-built dependencies.
The release SBOM records the exact source revisions used by each build.

## Zydis

- Project: Zydis
- Upstream: https://github.com/zyantific/zydis
- Configured release: 5.0.0
- License: MIT
- Copyright: Florian Bernd, Joel Höner, and contributors
- Local license: `../kb/zydis/LICENSE`

## Zycore

- Project: Zycore
- Upstream: https://github.com/zyantific/zycore
- Configured release: 1.5.2 plus the Zydis 5.0.0 pinned commit
- License: MIT
- Copyright: Zyantific contributors
- Local license: `../kb/zydis/dependencies/zycore/LICENSE`

## Z3

- Project: Z3 Theorem Prover
- Upstream: https://github.com/Z3Prover/z3
- Configured release: 5.0.0
- License: MIT
- Copyright: Microsoft Corporation and contributors
- Local license: `../vendor/z3/LICENSE.txt`

These notices do not change the license of XA IR, XA IR CFG, or XA IR
Symbolic. Binary redistribution must retain the dependency license texts.
