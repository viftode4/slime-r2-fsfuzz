# r2-fsfuzz

libFuzzer harness for radare2's filesystem plugins (`libr/fs/p`): mounts the input as one filesystem type with RFS and walks it (dir, open, read). Runs on GitHub Actions, one job per filesystem. Findings are reported to radareorg/radare2 under its full-disclosure policy (SECURITY.md).

Made by SLIME.
