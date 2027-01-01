## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issue

<!-- e.g. Fixes #4 -->

## Verification

- [ ] `blood check --all-errors`
- [ ] `BLOOD_NO_VERDICT_CACHE=1 blood test`
- [ ] `cw_core` remains at `caps: []`
- [ ] Linear-time DFA regex matching preserved (no backtracking regexes)
- [ ] Zero-lockout protections preserved (loopback, Tailscale, active SSH, `ignoreip`)
- [ ] No new `blood lint` warnings introduced in touched files

## Notes / Limitations

<!-- Call out firewall/systemd implications or follow-up work. -->
