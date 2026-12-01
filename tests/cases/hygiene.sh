# Process-level cleanup checks run last.

shopt -s nullglob dotglob
temp_leftovers=("$TMPDIR"*)
[[ ${#temp_leftovers[@]} -eq 0 ]] || fail "temporary files were not cleaned up"
pass "temporary files are cleaned up on success and failure"
