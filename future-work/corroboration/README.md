# Future Work: Build Track Corroboration

This directory contains work that is **out of scope** for the current paper,
which covers **SLSA Source Track** and delegation evidence only.

## What's here

- [`corroborate.yml`](corroborate.yml) — A GitHub Actions workflow implementing
  two-independent-builder corroboration (the "Mini Shai-Hulud mitigation").
  It emits a signed `build-corroboration/v0` predicate.

## Why it's here

Build Track corroboration requires a different threat model and a separate
predicate type. Mixing it into the Source Track paper would blur the paper's
central claim: that the **delegation contract** between a human and an AI
execution mechanism is the right abstraction for Source Track attestation.

## When to revisit

Revisit this when:
1. The Source Track predicate schema is stable.
2. A Build Track threat model for AI-assisted pipelines is scoped.
3. The `build-corroboration/v0` predicate is ready for a proper specification.
