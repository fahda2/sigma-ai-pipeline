# sigma-ai-pipeline

AI-assisted Sigma rule generator with validation and testing. **Prototype** tested on public sample logs, not a production system.

A MITRE ATT&CK technique ID goes in. The pipeline fetches reference text from an allowlist of trusted sites and asks a free LLM API to draft a Sigma rule. It then validates the rule, converts it to Splunk SPL, and tests it with Chainsaw against public attack and benign Windows event logs, measuring true and false positive rates. A human reviews every final rule.

> Work in progress. Setup steps, architecture, measured results and limitations will be added as each milestone is completed.
