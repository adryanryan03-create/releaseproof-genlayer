# ReleaseProof — Two-Source Software Release Attestation

A GenLayer Intelligent Contract that attests a claimed software
version against two independent public pages, with the version
comparison done deterministically in contract code — the LLM only
extracts, it never decides.

## Live deployment (StudioNet)

- Contract: `0xbe3E49A37FF2c8C1f56eA8105Eb98f1c6d2B3E9e`
- Explorer: https://explorer-studio.genlayer.com/address/0xbe3E49A37FF2c8C1f56eA8105Eb98f1c6d2B3E9e
- Deploy tx: `0x873deef44957b8e42339b25775a743015895919670ce1d40fcdda90ff64c07c9`

## Why

"Version X is out" is asserted in release posts, changelogs and
package registries, and the three routinely disagree: a tag is
pushed before binaries exist, a registry shows a version the docs
never mention, a mirror lags a week behind. ReleaseProof turns a
version claim into a public on-chain record: this project, this
version, corroborated by two independent hosts on this date, and
open to dispute for a challenge window.

## Mechanism

1. **Register.** `register_release(project, claimed_version,
   release_url, mirror_url)` parses the claimed version
   deterministically (2–3 numeric dot-separated parts, optional `v`
   prefix) and enforces in code that the two source URLs are on
   **different hosts** — two pages on one host are one source.
2. **Verify.** `verify_release(id)` renders both pages
   (`gl.nondet.web.render`, text mode). Validators extract, per
   page, the version written for the project and its release date
   (`gl.nondet.exec_prompt`); the extraction is canonicalized in
   code (version reduced to digits/dots, date validated as
   yyyy-mm-dd) and must match exactly across validators
   (`gl.eq_principle.strict_eq`). No free text enters consensus.
3. **Deterministic verdict.** A found version matches the claim if
   it is equal or extends it at a dot boundary (`3.13` matches
   `3.13.0`). Both sources match → `PENDING` with a challenge
   deadline; one matches and the other names a different version →
   `CONFLICTED`; otherwise → `NOT_FOUND`. The comparison is pure
   contract code.
4. **Challenge.** While `PENDING`, anyone may
   `challenge_release(id, counter_url)` with a third host; if that
   page names a non-matching version for the project, the record
   flips to `OVERTURNED`. After the deadline anyone may
   `finalize_release(id)` → `CONFIRMED_FINAL`.

## Live seed

Release `0`: Python `3.13`, corroborated by
https://www.python.org/downloads/release/python-3130/ and
https://docs.python.org/3.13/whatsnew/3.13.html — read it back with
`get_release("0")`.

## Calling it

Write: `register_release`, `verify_release`, `challenge_release`,
`finalize_release`. View: `get_release(id)`, `get_release_count()`,
`list_releases(offset, limit)`, `get_release_checks(id)`,
`get_check_count()`, `get_challenge_window_seconds()`. Ids are
strings.

## Source

`release_proof.py` — the exact code deployed above.
