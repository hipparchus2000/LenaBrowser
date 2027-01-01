# Top-50 smoke, 1 Jan 2027

Basis: headless screenshot per site, pass = non-empty page
title rendered. That is a smoke basis, not "site works".
Result: 27 pass, 23 fail of 50 (results.tsv).

Fast failures (BBC, Guardian, Tesco, Argos etc, 1-2s) are
the VM egress proxy answering CONNECT 403 for those hosts,
verified in the BBC log — network restriction of this VM,
not a browser rendering failure. Facebook and ai.lounge
timed out at 90s (JS-heavy). Re-run on an unrestricted
network before quoting these numbers publicly.
