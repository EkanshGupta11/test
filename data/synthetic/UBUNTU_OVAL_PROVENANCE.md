# Ubuntu package inventory provenance

Package names, release applicability and fixed-version thresholds are extracted from Canonical Ubuntu CVE OVAL feeds for Focal, Jammy and Noble.

The inventory uses deterministic workload profiles for web, database, identity, application and operations servers. The profile assignment is synthetic and is not a claim about a real host's installed software.

For each package, the synthetic installed version is derived as the earliest applicable OVAL fixed version followed by `~vpe1`. This sorts below that fix threshold under Debian version ordering. It is explicitly a synthetic pre-fix baseline, not a published Ubuntu package version.

Only the package names selected for an asset's workload profile are used to generate Ubuntu findings. Uncertain OVAL rules without an explicit fixed version are excluded.
