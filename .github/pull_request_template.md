## Summary

- 

## Verification

- [ ] `python3 -m unittest discover -s tests`
- [ ] `assetscan --help`
- [ ] `assetscan -t 192.168.1.10 --mode safe --dry-run -o /tmp/assetscan-pr-smoke --reset-state`

## Safety Check

- [ ] No exploit, brute-force, destructive, or unauthorized scanning behavior was added.
- [ ] Generated `output/`, `logs/`, and command output files are not committed.
- [ ] Documentation was updated for user-facing CLI or report changes.
