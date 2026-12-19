# Digital-twin sequential posture scan

Authorized defensive static analysis of a digital twin, in fixed order:

1. `hardware`
2. `firmware`
3. `software`

```
node twin-scan.mjs <twin-dir-or-manifest>
node twin-scan.mjs --help
```

Programmatic:

```js
import { scanTwin } from './lib/twin-scan.mjs';
const report = scanTwin('./path/to/twin');
```

A twin is a directory with `twin.json` (schema `scripture-armor.digital-twin/1`)
or a conventional layout: `hardware/hardware.json`, `firmware/firmware.json`,
and `software/`.

The scanner reads descriptors and source as data. It does not execute twin
payloads, open the network, invoke Ghidra, or decompile firmware binaries.
Firmware images are hashed and inventoried only. Secret values are redacted
from findings.

Each run emits one JSON report (`scripture-armor.twin-scan/1`) with stage
receipts, per-stage verdicts, unified findings (`stage`, `ruleId`, `severity`,
`evidence`, `remediation`), and an overall verdict. Invalid or missing input
fails closed with verdict `refused`.
