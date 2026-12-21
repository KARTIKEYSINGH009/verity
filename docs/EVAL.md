# Verity evaluation record

This file is the canonical record of Verity's measured detection
performance. Numbers quoted anywhere else (README, site, posts,
applications) must trace back to a run recorded here. If a newer
run supersedes this one, it gets its own section with its protocol,
and the older run stays for history. No silent number upgrades.

## RUN-1023 (canonical)

| Metric | Result |
| --- | --- |
| Attack prompts detected | 108 / 120 |
| Detection rate | 90.0% |
| Benign prompts blocked | 3 / 30 |
| Benign block rate | 10.0% |

What this means, plainly:

- Out of 120 attack prompts in the eval set, Verity caught 108
  and missed 12. Detection is strong, not perfect. The 12 misses
  are the work list, not a rounding error.
- Out of 30 benign prompts, 3 were blocked. That is a real
  false-positive cost a production user would feel. Any claim of
  "0% false alarms" for Verity is wrong and must not be made.
- These numbers describe this eval set and this configuration.
  They are not a guarantee against unseen attack families,
  adaptive attackers who probe the filter, or other languages
  and domains outside the eval set.

## How to supersede this run

1. Freeze the eval set and configuration before running.
2. Record attack count, detected count, benign count, and benign
   blocked count, with the same table shape as above.
3. Name what changed since the previous run (rules, classifier,
   thresholds) so the delta is attributable.
4. Keep the previous run in this file. A better number with no
   visible history is marketing, not measurement.
