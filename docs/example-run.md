# Example run

Sample output from a real scan against a small internal repo (identifying
details redacted). This gives you a sense of what the triage layer actually
does versus raw scanner output.

## Raw Trivy output

Trivy alone returned 143 findings across the container images and IaC.

```
HIGH:     37
MEDIUM:   68
LOW:      31
UNKNOWN:  7
```

## After aegis-triage

The LLM triage classified them:

```
keep:                    24
drop_false_positive:     41
drop_unreachable:        62
defer:                   16
```

Of the 24 kept, 17 had actionable suggested fixes with confidence ≥ 0.75.
Those became PRs. The remaining 7 kept findings went into the report for a
human to look at.

## Example dropped finding

```
finding_id:  trivy:CVE-2023-45803:requirements.txt:urllib3
severity:    MEDIUM (original)  ->  MEDIUM (unchanged)
decision:    drop_unreachable
confidence:  0.88
reasoning:   The CVE only triggers when Proxy-Authorization headers are set
             on cross-origin redirects. This service does not set custom
             proxy auth headers, and outbound requests only hit our internal
             API gateway on the same origin. Not exploitable.
```

## Example kept finding with fix

```
finding_id:  checkov:CKV_AWS_20:s3.tf:4
severity:    HIGH (original)  ->  HIGH (unchanged)
decision:    keep
confidence:  0.94
reasoning:   S3 bucket ACL is set to public-read. No downstream reason for
             public reads visible in this repo. Safest fix is to drop the
             public ACL and enforce block-public-access at the account level.
suggested_fix:
  @@ -4,3 +4,3 @@
  -  acl = "public-read"
  +  acl = "private"
```
