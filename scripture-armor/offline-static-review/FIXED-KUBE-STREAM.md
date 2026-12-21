# Fixed Kubernetes declaration stream (private opt-in)

`reviewFrozenKubeStream` admits one authorized frozen regular `.json` file
through the same fixed anonymous pipe and macOS Seatbelt profile generator as
the fixed-text stream. It has no target, Kubernetes API, YAML, decompression,
plugins, execution of the file, or report-release consumer. Existing file review
and legacy report formats are unchanged.

The worker checks only whether an apps/v1 Deployment-shaped document declares
an explicit Boolean `true` for ordinary or init-container
`securityContext.privileged`. This is not Kubernetes API validation, an admission
test, or a finding of effective runtime privilege. It applies the established
structural checks for name, image, selector, and pod-template shapes. It permits
other JSON fields without evaluating their application meaning.

Supported JSON is one strict UTF-8 object without BOM or duplicate object keys.
Resource limits are 64 open object/array levels, 128 keys per object, 256 UTF-16
code units per decoded key, and 16,384 UTF-16 code units per token. Whitespace
runs and array length have no configured file-size cap. Token and shape failures
produce `kube_json_not_scanned`, with zero findings, and are never treated as a
clean scan. Even after a rejected token, the worker reads, counts and hashes all
remaining bytes. Parent and child digests, exact byte length and stable file
identity must agree for a receipt. Receipt reports only the checked declaration
or unscanned status, hash/bytes/EOF, and, if present, the fixed rule at the
document anchor (line 1). The content digest is private receipt metadata, not
approved external report content.
