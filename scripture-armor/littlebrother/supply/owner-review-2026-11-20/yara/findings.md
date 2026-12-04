# yara 4.6.0 (darwin-arm64) — Run 2

Verdict: PASS yara: gate quarantined releasable true scans {"not-applicable":107,"pass":231,"warn":9,"unscanned-engine-error":37} checksum verified sigs git-tag-signature:verified findings-to-ack 120 fixture exceptions 37 criticals 0 (new vs record 0) | {"tool":"yara","gate":"quarantined","scans":{"not-applicable":107,"pass":231,"warn":9,"unscanned-engine-error":37},"checksum":"verified","signatures":["git-tag-signature:verified"]}

Artifact sha256 61ab80084e3f83e1b73a95057058e2ae1db5f87f291e32654e191d410297f0e5; checksum verified; signatures git-tag-signature:verified

Findings to acknowledge: 120. Gate: quarantined, releasable true.

## Criticals (0), each named


## Named exceptions (37), each listed

- fuzz-corpus-exception: yara-4.6.0/tests/data/33fc70f99be6d2833ae48852d611c8048d0c053ed0b2c626db4dbe902832a08b — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/data/authenticode_short_digest — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/data/bad_dotnet_pe — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/dotnet_fuzzer_corpus/buggy_stream_names — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/dotnet_fuzzer_corpus/clusterfuzz-testcase-minimized-dotnet_fuzzer-5105966966636544 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/dotnet_fuzzer_corpus/clusterfuzz-testcase-minimized-dotnet_fuzzer-5195285818507264 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/dotnet_fuzzer_corpus/clusterfuzz-testcase-minimized-dotnet_fuzzer-5636481138556928 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/dotnet_fuzzer_corpus/clusterfuzz-testcase-minimized-dotnet_fuzzer-5725060321509376 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/dotnet_fuzzer_corpus/clusterfuzz-testcase-minimized-dotnet_fuzzer-5880393521430528 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-03bca75466ee42801a8bff280de04afc3d1a3637 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-086300bbce1c6537573057336a343a82d483e2c0 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-2cafe4de66d87a83d83aaf65d8e4cea48f2c1144 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-370485c5b087f780a2447a03d775f7188e323d31 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-49bb55d669fda0683f945b89396a6bd458caf2d8 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-49d00b6b033eaeb07cd39809dbc1d7ba2df196ec — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-723296cdc1c0dba83ea767d69286429e608c46c3 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-7dc27920ae1cb85333e7f2735a45014488134673 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-7e945ce5f43f515ea078c558a2e3205089d414e5 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-a809561e75b94bd5d4d8cf7488d9e2663fc1ccdc — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-a8715a38a94161c9509309f5dbb5a7936aba8376 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-aee928239444a7b039500d4499035e6d30cb89da — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-c4002396c52065d21fe1c1f05f8937aab8d59c18 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-c610b3036f195ad7fb05248a530278aad37b438d — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-c6569e6e28f0a18bb2f3bf49c982333a359bed67 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-cc6844f44825a785de1b079c88f728e1c0f779fb — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/poc-6bf54fca69bb5029676d747b12c74b597dd8c5939343ea8f2cbfea9e666dd6b1 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/poc-939e9cd87b0d80834210fbf54edc66341aebf416d7509f6633f1d49766978b22 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/poc-fa8bbacb5a12f057a0ed3999c37d78b4991e6b201bda4dc9a75a7c7970c7690d — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/1443c3cfb47c5eb41022a7063c24ab1bc9e45bfc31e98d5e6d3aa8377599b983 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/589f7b0e30d885ed91229646e58ccc7615007d2fab06451fef8785c6126adba7 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/5eefacbe52990526e4953802249447dd8c0a4b537459ca41e005a7173ca46138 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/678d89b32eecd7d01390aaaf3507935b27854f4f3a7055e3f6b1b0ccf0ca5072 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/797d1d450421b771482c0cc03f472e4eccbc9e4f544b6c12c1d4f070dec3c381 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/85494d8cb5753f1ad09be39428135feb35eb4ef44f39d6e1e75e2ad30d93e158 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/b225048e85b14f08a43dd4752b9bb4b20840f5a8726eac0ff765d45c9e619828 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/pe_fuzzer_corpus/clusterfuzz-testcase-minimized-5211130361282560 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree
- fuzz-corpus-exception: yara-4.6.0/tests/oss-fuzz/pe_fuzzer_corpus/clusterfuzz-testcase-minimized-pe_fuzzer-5741846293643264 — fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree

## Licence

Proposal carried over from the Nov 18 review (same artifact bytes): BSD-3-Clause — yes. Signing admission.UNSIGNED.json records redistribution 'yes' with that evidence.
