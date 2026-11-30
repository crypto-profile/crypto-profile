## Summary

<!-- What this change does and why. Link the issue it closes. -->

## AI assistance (required)

AI assistance used: <!-- yes / no -->

If yes, which tools, and for what:

<!-- For example: "an AI coding assistant drafted the tests in tls.rs; I reviewed and rewrote the assertions." -->

## Checklist

- [ ] Every commit carries a DCO `Signed-off-by` matching its author (`git commit -s`).
- [ ] I ran the gates in `CONTRIBUTING.md` section 2 locally, including coverage, mutation testing and both linkages.
- [ ] Every capability cell I added or changed cites its security policy and table (with the page, for an approval); or, for a module with no published security policy, is `AlgorithmTested`, citing one CAVP certificate under decision 0004; or is `Unverified`.
- [ ] Every policy condition on the calling application that a changed cell depends on is in `capability::handling`, with a test that fails if the crate stops meeting it, or the construction that meets it named in decision 0020 §7.
- [ ] No product or vendor names in compatibility text.
