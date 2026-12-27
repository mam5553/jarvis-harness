# Recovery
Stage 0 has no runtime migration. Stop using the temporary candidate and continue with unchanged dev. Check the three source digests and the protected file metadata from the gate. If changed, halt and investigate before any restore. Review candidate.diff under the printed TEMP candidate folder.

For a documentation rollback compare the adjacent timestamped backup with the current file using git diff --no-index. Preserve a fresh backup before any approved restore. Do not run git clean, reset the workspace, delete test artifacts or restore over operational data. The local repository covers only the scaffold. Keep the previous offline recovery procedure for the live installation.
