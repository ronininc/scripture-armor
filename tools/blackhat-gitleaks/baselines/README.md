# Gitleaks reviewed baselines

Put reviewed, redacted Gitleaks JSON reports here. A person must review each
finding before it goes into a baseline. Pass the file name with `baseline` to
`local_gitleaks_scan` or `armor_bughunt_folder`. Set `GITLEAKS_BASELINE_DIR`
to use a different trusted folder. Never put live secrets in this folder.
