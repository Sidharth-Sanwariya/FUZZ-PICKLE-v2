# FuzzPickle V2 — AI Model Scanner Auditor

Audits the scanners that guard the AI supply chain (PickleScan, ModelScan,
Fickling). Generates real-world attack payloads, runs them through the
scanners, proves execution in a sandbox, and emits threat-intel reports.

## Install

    git clone <your-repo-url> fuzzpickle && cd fuzzpickle
    bash install.sh
    source .venv/bin/activate

`install.sh` installs Rust (if missing), builds the Cisco `pickle-fuzzer`
binary into `pickle-fuzzer/target/release/`, and installs Python deps.

## Usage (run from repo root)

    python3 fuzzpickle.py --help
    python3 fuzzpickle.py scan --samples 10 --mutators 5
    python3 fuzzpickle.py attack --technique all
    python3 fuzzpickle.py benign --corpus /path/to/benign_corpus --fail-on-finding
    python3 fuzzpickle.py surface --mode agent --target examples/mcp_tools.json
    python3 fuzzpickle.py signed --model /path/to/signed_model
    python3 fuzzpickle.py report-cve --target ModelScan

## Benign corpus

The 62-file benign corpus (~588 MB of real model files) is **not shipped**
in this repo. The manifest (`benign_corpus/manifest.json`) and the 7 malicious
PoCs (`benign_corpus/malicious_pocs/`) are included. Regenerate the corpus with:

    pip install -r requirements-dev.txt
    python3 corpus_fetcher.py

or point `--corpus` at your own directory.

## License

MIT — see LICENSE.
